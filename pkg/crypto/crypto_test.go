package crypto_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	tcrypto "github.com/aisecnomad/Nexus-TatarusGate/pkg/crypto"
)

func TestKeyManagerACLAndWorkingCerts(t *testing.T) {
	const (
		tokenSvcID  = "spiffe://prod.corp/ns/tatarus-trust/sa/token-service"
		revSvcID    = "spiffe://prod.corp/ns/tatarus-trust/sa/revocation-service"
		controllerID = "spiffe://prod.corp/ns/tatarus-admin/sa/controller"
	)
	km, err := tcrypto.NewHSMKeyManager(true, "FIPS-140-3-L3-Test", map[tcrypto.RootKeyClass][]string{
		tcrypto.RootIssuer:     {tokenSvcID},
		tcrypto.RootFreshness:  {revSvcID},
		tcrypto.RootRevocation: {revSvcID},
	})
	if err != nil {
		t.Fatalf("init km: %v", err)
	}

	now := time.Now().UTC()
	// Token service can certify its ES256 working key.
	esKey, err := km.CertifyES256WorkingKey(tokenSvcID, tcrypto.RootIssuer, now)
	if err != nil {
		t.Fatalf("certify es256: %v", err)
	}
	if err := km.VerifyWorkingKeyCert(esKey.Cert, now.Add(time.Hour)); err != nil {
		t.Fatalf("verify valid cert: %v", err)
	}
	// Expired after 12 hours.
	if err := km.VerifyWorkingKeyCert(esKey.Cert, now.Add(13*time.Hour)); !errors.Is(err, tcrypto.ErrInvalidCertificate) {
		t.Fatalf("expected expired cert error, got %v", err)
	}

	// Controller MUST NOT be able to use freshness or issuer keys.
	if _, err := km.CertifyEd25519WorkingKey(controllerID, tcrypto.RootFreshness, now); !errors.Is(err, tcrypto.ErrUnauthorizedKeyUse) {
		t.Fatalf("controller should be denied freshness key, got %v", err)
	}
	if _, err := km.CertifyES256WorkingKey(controllerID, tcrypto.RootIssuer, now); !errors.Is(err, tcrypto.ErrUnauthorizedKeyUse) {
		t.Fatalf("controller should be denied issuer key, got %v", err)
	}
}

func TestEnvelopeSeparationAndCryptographicErasure(t *testing.T) {
	km, err := tcrypto.NewHSMKeyManager(true, "HSM", nil)
	if err != nil {
		t.Fatalf("init km: %v", err)
	}
	blob, err := tcrypto.SealEnvelope(km, "spiffe://prod/sa/ledger", "tenant-a", "zone3", "eu-west-1", []byte("sensitive payload"))
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	pt, err := tcrypto.OpenEnvelope(km, "spiffe://prod/sa/ledger", blob)
	if err != nil || string(pt) != "sensitive payload" {
		t.Fatalf("open failed: %v %q", err, string(pt))
	}

	// Cross-zone tampering fails AAD check.
	tampered := *blob
	tampered.DataZone = "zone1"
	if _, err := tcrypto.OpenEnvelope(km, "spiffe://prod/sa/ledger", &tampered); err == nil {
		t.Fatalf("cross-zone decryption must fail")
	}

	// Destroy data key -> permanent erasure.
	if err := km.DestroyDataKey("spiffe://prod/sa/erasure", "tenant-a", "zone3", "eu-west-1"); err != nil {
		t.Fatalf("destroy: %v", err)
	}
	if _, err := tcrypto.OpenEnvelope(km, "spiffe://prod/sa/ledger", blob); !errors.Is(err, tcrypto.ErrKeyDestroyed) {
		t.Fatalf("expected ErrKeyDestroyed after erasure, got %v", err)
	}
}

func TestHKDFPerNodeEpochDerivation(t *testing.T) {
	km, _ := tcrypto.NewHSMKeyManager(true, "HSM", nil)
	k1, err := km.DeriveEpochKey("node-1", tcrypto.RootArgHash, "tenant-a", "node-1", "2026-12-03")
	if err != nil {
		t.Fatalf("derive k1: %v", err)
	}
	k2, _ := km.DeriveEpochKey("node-2", tcrypto.RootArgHash, "tenant-a", "node-2", "2026-12-03")
	kNextDay, _ := km.DeriveEpochKey("node-1", tcrypto.RootArgHash, "tenant-a", "node-1", "2026-12-04")
	if bytes.Equal(k1, k2) || bytes.Equal(k1, kNextDay) {
		t.Fatalf("derived keys must be distinct across nodes and epochs")
	}
}

func TestMerkleAndDSSEAndEntryCode(t *testing.T) {
	emptyRoot := tcrypto.MerkleRoot(nil)
	if emptyRoot != "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" {
		t.Fatalf("unexpected empty merkle root: %s", emptyRoot)
	}
	r1 := tcrypto.MerkleRoot([][]byte{[]byte("a"), []byte("b")})
	r2 := tcrypto.MerkleRoot([][]byte{[]byte("a"), []byte("c")})
	if r1 == r2 {
		t.Fatalf("merkle root collision")
	}

	pub1, priv1, _ := ed25519.GenerateKey(rand.Reader)
	pub2, priv2, _ := ed25519.GenerateKey(rand.Reader)
	env := tcrypto.SignDSSE("application/vnd.in-toto+json", []byte(`{"test":true}`), "signer-1", priv1)
	// Add second distinct signer signature.
	env2 := tcrypto.SignDSSE("application/vnd.in-toto+json", []byte(`{"test":true}`), "signer-2", priv2)
	env.Signatures = append(env.Signatures, env2.Signatures[0])

	trusted := map[string]ed25519.PublicKey{"signer-1": pub1, "signer-2": pub2}
	body, signers, err := tcrypto.VerifyDSSE(env, trusted, 2)
	if err != nil || len(signers) != 2 || string(body) != `{"test":true}` {
		t.Fatalf("two-signer DSSE failed: err=%v signers=%v", err, signers)
	}

	// Duplicate signature from same signer must NOT satisfy minSigners=2.
	envDup := tcrypto.SignDSSE("application/vnd.in-toto+json", []byte(`{"test":true}`), "signer-1", priv1)
	envDup.Signatures = append(envDup.Signatures, envDup.Signatures[0])
	if _, _, err := tcrypto.VerifyDSSE(envDup, trusted, 2); !errors.Is(err, tcrypto.ErrInvalidDSSE) {
		t.Fatalf("duplicate signer must fail two-person rule, got %v", err)
	}

	// Entry code constant-time verification.
	code := tcrypto.DeriveEntryCode([]byte("secret-key-32-bytes-012345678901"), "sha256:abcd")
	if len(code) != 8 || !tcrypto.VerifyEntryCode([]byte("secret-key-32-bytes-012345678901"), "sha256:abcd", code) {
		t.Fatalf("valid entry code failed")
	}
	if tcrypto.VerifyEntryCode([]byte("secret-key-32-bytes-012345678901"), "sha256:other", code) {
		t.Fatalf("entry code must be bound to exact digest H")
	}
}
