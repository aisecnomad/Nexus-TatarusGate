package reconcile

import (
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"slices"
	"time"
)

// ErrPromotionFrozen means the reconciler could not establish current discovery
// coverage. A retry needs fresh evidence or an operator resolution in the ledger.
var ErrPromotionFrozen = errors.New("reconcile: registry promotion frozen")

// NamespaceCoverage pins the discovery scopes required for promotion. Configure
// exactly one field. Regulated namespaces require every scope for every backend.
// Elsewhere each backend must have an explicit, nonempty mapping.
type NamespaceCoverage struct {
	AllBackends []string
	PerBackend  map[string][]string
}

// DiscoveryScope identifies a connector scope within its owning tenant.
type DiscoveryScope struct {
	Namespace string
	Scope     string
}

// ScopeState is the authenticated ledger projection for an active inventory.
// A later complete scan cannot by itself override a latched freeze.
type ScopeState struct {
	LastSeen           time.Time
	Generation         uint64
	CompleteGeneration uint64
	Enforcing          bool
	Frozen             bool
}

// DiscoveryView binds a consistent, time-limited ledger read to the exact
// reviewed candidate. Registry versions and inventory generations are independent.
type DiscoveryView struct {
	PayloadDigestHex string
	ObservedAt       time.Time
	ValidUntil       time.Time
	Scopes           map[DiscoveryScope]ScopeState
}

// DiscoveryReader supplies the latest immutable view for a candidate digest.
// The trusted controller must read authenticated, rollback-protected local state, invalidate it on
// feed loss and never use data supplied by the snapshot submitter. The reader
// runs under the reconciliation lock. It must not block or re-enter the reconciler.
type DiscoveryReader func(payloadDigestHex string) (DiscoveryView, error)

type discoveryGuard struct {
	reviews  *reviewGuard
	active   registryMaterial
	coverage map[string]NamespaceCoverage
	read     DiscoveryReader
}

// NewDiscoveryReconciler pins both Registry trust and discovery coverage before
// accepting snapshots. Only startup may seed a last-known-good checkpoint,
// obtained from the controller's authenticated, rollback-protected store.
func NewDiscoveryReconciler(
	window time.Duration,
	reviewers []RegistryReviewerKey,
	coverage map[string]NamespaceCoverage,
	read DiscoveryReader,
	checkpoint *RegistryCheckpoint,
) (*ControlPlaneReconciler, error) {
	if read == nil || len(coverage) == 0 {
		return nil, ErrPromotionFrozen
	}
	r, err := NewSignedControlPlaneReconciler(window, reviewers)
	if err != nil {
		return nil, err
	}
	if checkpoint != nil {
		if err := r.RestoreRegistryCheckpoint(*checkpoint); err != nil {
			return nil, err
		}
	}
	pinned := make(map[string]NamespaceCoverage, len(coverage))
	for namespace, rule := range coverage {
		all, perBackend := len(rule.AllBackends) > 0, len(rule.PerBackend) > 0
		if !isSafeLabel(namespace) || all == perBackend {
			return nil, fmt.Errorf("%w: invalid namespace coverage", ErrPromotionFrozen)
		}
		if all {
			if !validScopes(rule.AllBackends) {
				return nil, ErrPromotionFrozen
			}
			pinned[namespace] = NamespaceCoverage{AllBackends: slices.Clone(rule.AllBackends)}
			continue
		}
		bindings := make(map[string][]string, len(rule.PerBackend))
		for backend, scopes := range rule.PerBackend {
			if !isSafeLabel(backend) || !validScopes(scopes) {
				return nil, ErrPromotionFrozen
			}
			bindings[backend] = slices.Clone(scopes)
		}
		pinned[namespace] = NamespaceCoverage{PerBackend: bindings}
	}
	r.discovery = &discoveryGuard{coverage: pinned, read: read}
	return r, nil
}

// Match tatarus_core::ScopeName without normalizing connector identifiers.
var discoveryScopeName = regexp.MustCompile(`^[a-z0-9][a-z0-9:._-]{0,63}$`)

func validScopes(scopes []string) bool {
	if len(scopes) == 0 {
		return false
	}
	seen := make(map[string]bool, len(scopes))
	for _, scope := range scopes {
		if !discoveryScopeName.MatchString(scope) || seen[scope] {
			return false
		}
		seen[scope] = true
	}
	return true
}

type backendRecord struct {
	kind   string
	fields map[string]any
}

type registryMaterial struct {
	routes  map[string]map[string]any
	records map[string]backendRecord
	shared  map[string]any
}

type promotionTarget struct {
	namespace string
	backend   string
}

// Removal alone never needs a clean scan. Changes to shared authority can
// affect every backend. A checkpoint lacks signed records, so the next version
// after restore must re-prove coverage for every retained backend.
func (r *ControlPlaneReconciler) checkPromotionsLocked(digest string, owners map[string]string, next registryMaterial) error {
	active := r.discovery.active
	sameShared := reflect.DeepEqual(active.shared, next.shared)
	// Compare retained and new routes by ID. A deleted route confers no new access.
	changedRoutes := make(map[string]bool)
	for id, route := range next.routes {
		if !reflect.DeepEqual(route, active.routes[id]) {
			backend, _ := route["backend"].(string) // Checked when indexing signed routes.
			changedRoutes[backend] = true
		}
	}
	var changed []promotionTarget
	promoted := make(map[string]string)
	for backend, namespace := range owners {
		if sameShared && !changedRoutes[backend] && reflect.DeepEqual(active.records[backend], next.records[backend]) {
			continue
		}
		promoted[backend] = namespace
		changed = append(changed, promotionTarget{namespace, backend})
		if old, ok := r.registryBackendOwner[backend]; ok && old != namespace {
			changed = append(changed, promotionTarget{old, backend})
		}
	}
	return r.checkAuthorityLocked(digest, changed, promoted, nil)
}

// Only a withdrawal publisher can supply an omission set. Promotion and
// admission always reject the entire request on the first failed check.
func (r *ControlPlaneReconciler) checkAuthorityLocked(digest string, changed []promotionTarget, owners map[string]string, omitted map[promotionTarget]bool) error {
	if len(changed) == 0 {
		return nil
	}
	view, err := r.discovery.read(digest)
	if err != nil || view.PayloadDigestHex != digest {
		return fmt.Errorf("%w: current discovery view unavailable", ErrPromotionFrozen)
	}
	for _, target := range changed {
		rule := r.discovery.coverage[target.namespace]
		scopes := rule.AllBackends
		if len(scopes) == 0 {
			scopes = rule.PerBackend[target.backend]
		}
		if len(scopes) == 0 {
			if omitted != nil {
				omitted[target] = true
				continue
			}
			return fmt.Errorf("%w: no pinned coverage", ErrPromotionFrozen)
		}
		for _, scope := range scopes {
			state := view.Scopes[DiscoveryScope{Namespace: target.namespace, Scope: scope}]
			if state.LastSeen.IsZero() || state.LastSeen.After(view.ObservedAt) || !state.Enforcing ||
				state.Frozen || state.Generation == 0 || state.CompleteGeneration != state.Generation {
				if omitted != nil {
					omitted[target] = true
					break
				}
				return fmt.Errorf("%w: scope not cleared", ErrPromotionFrozen)
			}
		}
	}
	now := r.currentTime()
	if view.ObservedAt.IsZero() || view.ObservedAt.After(now) || !now.Before(view.ValidUntil) {
		return fmt.Errorf("%w: discovery view outside validity interval", ErrPromotionFrozen)
	}
	if err := r.checkReviewsLocked(digest, owners, omitted); err != nil {
		return err
	}
	// A bounded read or durable audit append can still outlive the scan.
	if !r.currentTime().Before(view.ValidUntil) {
		return ErrPromotionFrozen
	}
	return nil
}

func (r *ControlPlaneReconciler) checkRouteLocked(backend, namespace string) error {
	owner := r.registryBackendOwner[backend]
	targets := []promotionTarget{{owner, backend}}
	if namespace != owner {
		targets = append(targets, promotionTarget{namespace, backend})
	}
	return r.checkAuthorityLocked(r.registryDigest, targets, map[string]string{backend: owner}, nil)
}
