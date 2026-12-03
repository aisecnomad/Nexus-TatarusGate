package revocation_test

import (
	"errors"
	"testing"
	"time"

	tcrypto "github.com/aisecnomad/Nexus-TatarusGate/pkg/crypto"
	"github.com/aisecnomad/Nexus-TatarusGate/pkg/revocation"
)

func TestRevocationPushLadderClockSkewAndPartition(t *testing.T) {
	const revSvcID = "spiffe://prod.corp/ns/tatarus/sa/revocation"
	const gwID = "spiffe://prod.corp/ns/tatarus/sa/gateway"

	km, err := tcrypto.NewHSMKeyManager(true, "HSM", map[tcrypto.RootKeyClass][]string{
		tcrypto.RootRevocation: {revSvcID},
		tcrypto.RootFreshness:  {revSvcID},
	})
	if err != nil {
		t.Fatalf("km: %v", err)
	}
	svc, err := revocation.NewService("us-east-1a", revSvcID, km, []string{gwID})
	if err != nil {
		t.Fatalf("rev svc: %v", err)
	}
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	svc.SetClock(func() time.Time { return now })

	// Protected infrastructure identity cannot be killed via normal kill entry.
	if _, err := svc.Revoke(revocation.KindSPIFFEID, gwID, "op-1", "mistake", nil); !errors.Is(err, revocation.ErrProtectedIdentity) {
		t.Fatalf("expected ErrProtectedIdentity for gateway SPIFFE ID, got %v", err)
	}

	// Subscribe and measure kill propagation (<1s target; sub-ms in-process).
	revPub, freshPub := svc.PublicKeys()
	cache := revocation.NewLocalCache(revocation.ModeGatewayStream, revPub, freshPub, 1)
	ch, cancel := svc.Subscribe()
	defer cancel()

	start := time.Now()
	_, err = svc.Revoke(revocation.KindTxn, "del-1234", "sec-oncall", "compromised agent", nil)
	if err != nil {
		t.Fatalf("revoke: %v", err)
	}
	got := <-ch
	if err := cache.ApplyEntry(got); err != nil {
		t.Fatalf("apply pushed entry: %v", err)
	}
	if time.Since(start) >= time.Second {
		t.Fatalf("kill propagation exceeded 1s budget")
	}
	if !cache.IsRevoked(revocation.KindTxn, "del-1234", now) {
		t.Fatalf("expected del-1234 to be revoked in local cache")
	}

	// Lifting a non-txn entry requires two distinct human signers.
	_, _ = svc.Revoke(revocation.KindSub, "usr_abc", "sec-1", "terminated", nil)
	if _, err := svc.Lift(revocation.KindSub, "usr_abc", "admin-1", "admin-1", "typo"); !errors.Is(err, revocation.ErrTwoSignersNeeded) {
		t.Fatalf("same signer must fail two-person lift rule, got %v", err)
	}
	liftEntry, err := svc.Lift(revocation.KindSub, "usr_abc", "admin-1", "admin-2", "verified mistake")
	if err != nil {
		t.Fatalf("valid two-signer lift failed: %v", err)
	}
	if svc.IsRevoked(revocation.KindSub, "usr_abc") {
		t.Fatalf("usr_abc should be lifted")
	}
	// Sequence gap detection on local cache (cache is at seq 1, liftEntry is seq 3).
	if err := cache.ApplyEntry(liftEntry); !errors.Is(err, revocation.ErrSequenceGap) {
		t.Fatalf("expected ErrSequenceGap, got %v", err)
	}
	// Catch up via pull.
	for _, e := range svc.PullSince(1) {
		if err := cache.ApplyEntry(e); err != nil {
			t.Fatalf("catch up seq %d: %v", e.Seq, err)
		}
	}

	// Freshness degradation ladder.
	hb, err := svc.SignHeartbeat()
	if err != nil {
		t.Fatalf("heartbeat: %v", err)
	}
	if err := cache.ApplyHeartbeat(hb, now); err != nil {
		t.Fatalf("apply hb: %v", err)
	}
	st, allowHI, allowW, alert := cache.EvaluateDegradation(now.Add(1 * time.Second))
	if st != revocation.StateFresh || !allowHI || !allowW || alert {
		t.Fatalf("want Fresh, got %s hi=%v w=%v alert=%v", st, allowHI, allowW, alert)
	}
	st, allowHI, allowW, alert = cache.EvaluateDegradation(now.Add(3 * time.Second))
	if st != revocation.StateWarning || !allowHI || !alert {
		t.Fatalf("want Warning at 3s, got %s", st)
	}
	st, allowHI, allowW, _ = cache.EvaluateDegradation(now.Add(6 * time.Second))
	if st != revocation.StateRestricted || allowHI || !allowW {
		t.Fatalf("want Restricted at 6s, got %s hi=%v w=%v", st, allowHI, allowW)
	}
	st, allowHI, allowW, _ = cache.EvaluateDegradation(now.Add(16 * time.Minute))
	if st != revocation.StateContained || allowHI || allowW {
		t.Fatalf("want Contained at 16m, got %s hi=%v w=%v", st, allowHI, allowW)
	}

	// Clock skew > 500ms immediately marks node stale.
	if err := cache.ApplyHeartbeat(hb, now.Add(600*time.Millisecond)); err != nil {
		t.Fatalf("apply skewed hb: %v", err)
	}
	st, allowHI, _, _ = cache.EvaluateDegradation(now.Add(600 * time.Millisecond))
	if st != revocation.StateStaleClock || allowHI {
		t.Fatalf("want StateStaleClock on >500ms skew, got %s hi=%v", st, allowHI)
	}

	// Partition mode requires two distinct admins and merges kill-wins on reconnect.
	if _, err := svc.DeclarePartitionMode("a1", "a1", "partition"); !errors.Is(err, revocation.ErrTwoSignersNeeded) {
		t.Fatalf("expected ErrTwoSignersNeeded for partition mode")
	}
	if _, err := svc.DeclarePartitionMode("a1", "a2", "wan outage"); err != nil {
		t.Fatalf("declare partition: %v", err)
	}
	if !svc.InPartitionMode() {
		t.Fatalf("expected partition mode active")
	}
	merged := svc.EndPartitionAndMerge([]revocation.Entry{
		{Action: revocation.ActionRevoke, Kind: revocation.KindSub, Target: "usr_remote_kill", Reason: "global kill"},
	})
	if len(merged) != 1 || !svc.IsRevoked(revocation.KindSub, "usr_remote_kill") || svc.InPartitionMode() {
		t.Fatalf("partition merge kill-wins failed")
	}
}
