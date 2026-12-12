package reconcile

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"time"

	"github.com/aisecnomad/Nexus-TatarusGate/controller/pkg/rollout"
)

const workloadReviewType = "application/vnd.tatarusgate.registry.workload-review.v1+json"

// ErrWorkloadReview is a refusal before publication. No submitted bytes are echoed.
var ErrWorkloadReview = errors.New("reconcile: workload review refused")

// ReviewPin is security-owned policy. Only a signed inventory refusal may
// continue in audit mode. Invalid provenance and missing evidence always block.
type ReviewPin struct {
	KeyID          string
	PublicKey      ed25519.PublicKey
	AuditInventory bool
}

// WorkloadTarget binds the review to the exact signed snapshot and backend.
type WorkloadTarget struct {
	RegistryDigest, Namespace, Backend string
}

// ReviewFailure deliberately excludes the BOM, build statement and signature.
type ReviewFailure struct {
	Target    WorkloadTarget
	Reason    string
	AuditOnly bool
}

// WorkloadReviews supplies authenticated local evidence and a durable refusal
// sink. Both run under the reconciliation lock and must be bounded and non-reentrant.
// Return an error on a stale cache or ambiguous journal commit.
type WorkloadReviews interface {
	ReadReview(WorkloadTarget) ([]byte, error)
	RecordFailure(ReviewFailure) error
}

type reviewGuard struct {
	live  *inventoryRollout
	pins  map[string]ReviewPin
	store WorkloadReviews

	// Only actual route evictions permit a filtered publication. Keep the
	// desired routes so recovery can re-authorize them on a later retry.
	pendingWithdrawal  bool
	withdrawalRevision uint64
	withdrawalDigest   string
}

// NewGovernedReconciler checks signed Registry, discovery coverage and the
// platform review service on both snapshot promotion and xDS route emission.
// Audit pins with an InventoryJournal require NewStagedReconciler.
func NewGovernedReconciler(window time.Duration, reviewers []RegistryReviewerKey,
	coverage map[string]NamespaceCoverage, read DiscoveryReader, checkpoint *RegistryCheckpoint,
	pins map[string]ReviewPin, store WorkloadReviews) (*ControlPlaneReconciler, error) {
	// Never interpret staged enrollment as unconditional static audit.
	if _, staged := store.(InventoryJournal); staged {
		for _, pin := range pins {
			if pin.AuditInventory {
				return nil, ErrWorkloadReview
			}
		}
	}
	return newReviewedReconciler(window, reviewers, coverage, read, checkpoint, pins, store)
}

func newReviewedReconciler(window time.Duration, reviewers []RegistryReviewerKey,
	coverage map[string]NamespaceCoverage, read DiscoveryReader, checkpoint *RegistryCheckpoint,
	pins map[string]ReviewPin, store WorkloadReviews) (*ControlPlaneReconciler, error) {
	if store == nil || len(coverage) != len(pins) {
		return nil, ErrWorkloadReview
	}
	guard := &reviewGuard{pins: make(map[string]ReviewPin, len(pins)), store: store}
	for namespace := range coverage {
		pin, ok := pins[namespace]
		if !ok || pin.KeyID == "" || len(pin.KeyID) > 256 {
			return nil, ErrWorkloadReview
		}
		if len(pin.PublicKey) != ed25519.PublicKeySize || !isCanonicalEd25519(pin.PublicKey) || isSmallOrderEd25519(pin.PublicKey) {
			return nil, ErrWorkloadReview
		}
		pin.PublicKey = append(ed25519.PublicKey(nil), pin.PublicKey...)
		guard.pins[namespace] = pin
	}
	r, err := NewDiscoveryReconciler(window, reviewers, coverage, read, checkpoint)
	if err != nil {
		return nil, err
	}
	r.discovery.reviews = guard
	return r, nil
}

func verifyReview(data []byte, pin ReviewPin, target WorkloadTarget, now time.Time) (string, time.Time) {
	const invalid = "invalid_review"
	if len(data) > 8192 {
		return invalid, time.Time{}
	}
	envelope, err := parseStrictDSSEEnvelope(data)
	if err != nil || envelope.PayloadType != workloadReviewType || len(envelope.Signatures) != 1 || envelope.Signatures[0].KeyID != pin.KeyID {
		return invalid, time.Time{}
	}
	payload, err := base64.StdEncoding.Strict().DecodeString(envelope.Payload)
	if err != nil || len(payload) > 4096 || base64.StdEncoding.EncodeToString(payload) != envelope.Payload {
		return invalid, time.Time{}
	}
	raw := envelope.Signatures[0].Sig
	signature, err := base64.StdEncoding.Strict().DecodeString(raw)
	if err != nil || len(signature) != ed25519.SignatureSize || base64.StdEncoding.EncodeToString(signature) != raw ||
		!ed25519.Verify(pin.PublicKey, dssePAE(workloadReviewType, payload), signature) {
		return invalid, time.Time{}
	}
	value, err := parseStrictJSON(payload, 4096, 3, 24)
	obj, ok := value.(map[string]any)
	if err != nil || !ok || len(obj) != 6 || obj["registry"] != target.RegistryDigest ||
		obj["namespace"] != target.Namespace || obj["backend"] != target.Backend {
		return invalid, time.Time{}
	}
	start, _ := obj["issued_at"].(string)
	end, _ := obj["expires_at"].(string)
	issued, e1 := time.Parse(time.RFC3339Nano, start)
	expires, e2 := time.Parse(time.RFC3339Nano, end)
	if e1 != nil || e2 != nil || issued.After(now) || !now.Before(expires) || expires.Sub(issued) > time.Minute {
		return invalid, time.Time{}
	}
	result, _ := obj["result"].(string)
	switch result {
	case "verified", "inventory_refused", "builder_refused":
		return result, expires
	default:
		return invalid, time.Time{}
	}
}

func (r *ControlPlaneReconciler) checkReviewsLocked(digest string, owners map[string]string, omitted map[promotionTarget]bool) error {
	guard := r.discovery.reviews
	if guard == nil {
		return nil
	} // Existing discovery-only profile.
	checked := make(map[string]InventoryMode)
	unavailable := make(map[string]bool)
	expiries := make(map[promotionTarget]time.Time, len(owners))
	for backend, namespace := range owners {
		owner := promotionTarget{namespace, backend}
		if omitted[owner] {
			continue
		}
		if unavailable[namespace] {
			omitted[owner] = true
			continue
		}
		target := WorkloadTarget{RegistryDigest: digest, Namespace: namespace, Backend: backend}
		pin, ok := guard.pins[namespace]
		status := "missing_review"
		var expiry time.Time
		if ok {
			if data, err := guard.store.ReadReview(target); err == nil {
				status, expiry = verifyReview(data, pin, target, r.currentTime())
			}
		}
		if guard.live != nil && pin.AuditInventory {
			stage, found := checked[namespace]
			if !found {
				var err error
				stage, err = guard.live.current(namespace, r.currentTime())
				if err != nil {
					if omitted == nil {
						return err
					}
					unavailable[namespace] = true
					omitted[owner] = true
					continue
				}
				checked[namespace] = stage
			}
			pin.AuditInventory = stage.Stage == rollout.StageAudit
		}
		if status != "verified" {
			audit := status == "inventory_refused" && pin.AuditInventory
			if err := guard.store.RecordFailure(ReviewFailure{Target: target, Reason: status, AuditOnly: audit}); err != nil || !audit {
				if omitted == nil {
					return ErrWorkloadReview
				}
				omitted[owner] = true
				continue
			}
		}
		expiries[owner] = expiry
	}
	// The durable failure append or another backend review may have
	// overlapped a transition on a different controller.
	for ns := range checked {
		if _, err := guard.live.current(ns, r.currentTime()); err != nil {
			if omitted == nil {
				return err
			}
			unavailable[ns] = true
		}
	}
	// A later backend read or journal append may have outlived a prior review.
	now := r.currentTime()
	for owner, expiry := range expiries {
		if unavailable[owner.namespace] || !now.Before(expiry) {
			if omitted == nil {
				return ErrWorkloadReview
			}
			omitted[owner] = true
		}
	}
	return nil
}
