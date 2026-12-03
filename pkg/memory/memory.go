// Package memory implements TatarusGate's Persistent Memory Guard: procedural
// memory (SKILL.md / AGENTS.md / CLAUDE.md Unicode/bidi normalization and
// directory digest verification), episodic & semantic owner/trust partitions
// (personal/team x curated/scratchpad), rewriting-store partition provenance
// index (fail-closed on unavailability), erasure tombstones with legal holds,
// and tamper-detection digests.
package memory

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/aisecnomad/Nexus-TatarusGate/pkg/inspection"
	"github.com/aisecnomad/Nexus-TatarusGate/pkg/jcs"
)

const ScratchpadDefaultTTL = 7 * 24 * time.Hour

var (
	ErrOwnerMismatch        = errors.New("memory: owner scope access denied")
	ErrSensitiveRouteNoMem  = errors.New("memory: persistent memory writes denied by default on sensitive routes")
	ErrPromotionRequired    = errors.New("memory: team curated memory requires reviewed promotion approval")
	ErrProvenanceIndexDown  = errors.New("memory: provenance index unreachable (503 on write)")
	ErrErasedByTombstone    = errors.New("memory: record suppressed by data-subject erasure tombstone")
	ErrLegalHoldActive      = errors.New("memory: erasure suspended by active legal hold")
	ErrSkillDigestMismatch  = errors.New("memory: procedural skill digest mismatch at activation")
	ErrRuleFilePoisoned     = errors.New("memory: invisible or bidirectional control characters rejected in rule file")
	ErrTamperedEntry        = errors.New("memory: entry digest mismatch (tampered behind gateway)")
)

type OwnerScope string

const (
	OwnerPersonal OwnerScope = "personal"
	OwnerTeam     OwnerScope = "team"
)

type TrustPartition string

const (
	PartitionCurated    TrustPartition = "curated"    // Zone 2 ceiling
	PartitionScratchpad TrustPartition = "scratchpad" // Zone 3, 7d expiry
)

// MemoryEntry represents one guarded episodic or semantic memory record.
type MemoryEntry struct {
	EntryID          string              `json:"entry_id"`
	WriteID          string              `json:"write_id"`
	PartitionKey     string              `json:"partition_key"`
	Tenant           string              `json:"tenant"`
	OwnerScope       OwnerScope          `json:"owner_scope"`
	OwnerSub         string              `json:"owner_sub,omitempty"`
	OwnerGroup       string              `json:"owner_group,omitempty"`
	TrustPartition   TrustPartition      `json:"trust_partition"`
	DataZone         inspection.DataZone `json:"data_zone"`
	ProcessingDomain string              `json:"processing_domain"`
	DataClasses      []string            `json:"data_classes,omitempty"`
	BarrierSide      string              `json:"barrier_side,omitempty"`
	WrittenBySub     string              `json:"written_by_sub"`
	WrittenByAgent   string              `json:"written_by_agent"`
	Txn              string              `json:"txn"`
	Content          string              `json:"content"`
	ContentDigest    string              `json:"content_digest"`
	CreatedAt        time.Time           `json:"created_at"`
	ExpiresAt        *time.Time          `json:"expires_at,omitempty"`
}

// PartitionProvenance tracks authoritative labels for rewriting stores (AgentCore Memory / Memory Bank).
type PartitionProvenance struct {
	PartitionKey     string
	LeastTrustedZone inspection.DataZone
	DataClasses      map[string]bool
	BarrierSide      string
	ProcessingDomain string
	WriteIDs         map[string]bool
}

// ErasureTombstone records a data-subject erasure before delete calls and suppresses any
// later-extracted or backup-restored records until all backups expire.
type ErasureTombstone struct {
	Sub        string          `json:"sub"`
	Partitions map[string]bool `json:"partitions"`
	WriteIDs   map[string]bool `json:"write_ids"`
	CreatedAt  time.Time       `json:"created_at"`
	RetainUntil time.Time      `json:"retain_until"`
}

// Guard enforces owner/trust partitions, provenance index commits, tombstones, and digest checks.
type Guard struct {
	mu               sync.RWMutex
	nowFn            func() time.Time
	indexDown        bool
	storeDomainClasses []string
	storeBarrierSide string
	entries          map[string]*MemoryEntry
	provenance       map[string]*PartitionProvenance
	tombstones       map[string]*ErasureTombstone // sub -> tombstone
	legalHolds       map[string]bool              // sub -> active legal hold
}

func NewGuard(storeDomainClasses []string, storeBarrierSide string) *Guard {
	return &Guard{
		nowFn:              func() time.Time { return time.Now().UTC() },
		storeDomainClasses: storeDomainClasses,
		storeBarrierSide:   storeBarrierSide,
		entries:            make(map[string]*MemoryEntry),
		provenance:         make(map[string]*PartitionProvenance),
		tombstones:         make(map[string]*ErasureTombstone),
		legalHolds:         make(map[string]bool),
	}
}

func (g *Guard) SetIndexDown(down bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.indexDown = down
}

func (g *Guard) SetLegalHold(sub string, active bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.legalHolds[sub] = active
}

// WriteRequest encapsulates a memory write mediated by the guard.
type WriteRequest struct {
	EntryID           string
	WriteID           string
	Tenant            string
	OwnerScope        OwnerScope
	OwnerSub          string
	OwnerGroup        string
	RequestedPart     TrustPartition
	SensitiveRoute    bool
	RouteOptInMemory  bool
	TreeTainted       bool
	TreeLeastZone     inspection.DataZone
	StoreMaxZone      inspection.DataZone
	DataClasses       []string
	BarrierSide       string
	ProcessingDomain  string
	WrittenBySub      string
	WrittenByAgent    string
	Txn               string
	Content           string
	PromotionApproved bool
}

// Write enforces memory partition rules, commits provenance BEFORE store write, and stores the entry.
func (g *Guard) Write(req WriteRequest) (*MemoryEntry, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.indexDown {
		return nil, ErrProvenanceIndexDown
	}
	if req.SensitiveRoute && !req.RouteOptInMemory {
		return nil, ErrSensitiveRouteNoMem
	}

	// Rule: Tainted trees write ONLY to scratchpad regardless of what the agent requested!
	part := req.RequestedPart
	if part == "" {
		part = PartitionScratchpad
	}
	if req.TreeTainted {
		part = PartitionScratchpad
	}
	// Team curated memory requires reviewed promotion approval!
	if req.OwnerScope == OwnerTeam && part == PartitionCurated && !req.PromotionApproved {
		return nil, ErrPromotionRequired
	}

	// Zone rules: NEVER Zone 1, never more trusted than store grant, scratchpad is always Zone 3.
	zone := req.TreeLeastZone
	if zone < inspection.Zone2 {
		zone = inspection.Zone2
	}
	if req.StoreMaxZone > zone {
		zone = req.StoreMaxZone
	}
	if part == PartitionScratchpad {
		zone = inspection.Zone3
	}

	now := g.nowFn()
	var exp *time.Time
	if part == PartitionScratchpad {
		t := now.Add(ScratchpadDefaultTTL)
		exp = &t
	}
	partKey := fmt.Sprintf("%s|%s|%s|%s", req.Tenant, req.OwnerScope, firstNonEmpty(req.OwnerSub, req.OwnerGroup), part)

	// Commit partition provenance BEFORE sending write to backend store.
	prov, exists := g.provenance[partKey]
	if !exists {
		prov = &PartitionProvenance{
			PartitionKey:     partKey,
			LeastTrustedZone: zone,
			DataClasses:      make(map[string]bool),
			BarrierSide:      req.BarrierSide,
			ProcessingDomain: req.ProcessingDomain,
			WriteIDs:         make(map[string]bool),
		}
		g.provenance[partKey] = prov
	}
	prov.LeastTrustedZone = inspection.LeastTrusted(prov.LeastTrustedZone, zone)
	for _, dc := range req.DataClasses {
		prov.DataClasses[dc] = true
	}
	if req.WriteID != "" {
		prov.WriteIDs[req.WriteID] = true
	}

	entry := &MemoryEntry{
		EntryID:          req.EntryID,
		WriteID:          req.WriteID,
		PartitionKey:     partKey,
		Tenant:           req.Tenant,
		OwnerScope:       req.OwnerScope,
		OwnerSub:         req.OwnerSub,
		OwnerGroup:       req.OwnerGroup,
		TrustPartition:   part,
		DataZone:         zone,
		ProcessingDomain: req.ProcessingDomain,
		DataClasses:      append([]string(nil), req.DataClasses...),
		BarrierSide:      req.BarrierSide,
		WrittenBySub:     req.WrittenBySub,
		WrittenByAgent:   req.WrittenByAgent,
		Txn:              req.Txn,
		Content:          req.Content,
		ContentDigest:    jcs.SHA256Digest([]byte(req.Content)),
		CreatedAt:        now,
		ExpiresAt:        exp,
	}
	g.entries[req.EntryID] = entry
	return entry, nil
}

// ReadResult returns the guarded content plus effective DataZone and inherited data classes/barrier.
type ReadResult struct {
	Entry        MemoryEntry
	EffectiveZone inspection.DataZone
	DataClasses  []string
	BarrierSide  string
	MustTaint    bool
}

// Read checks tombstones first, enforces owner scope, verifies tamper digest, and applies
// cross-principal Zone 3 downgrade and fail-closed provenance index behavior.
func (g *Guard) Read(entryID, readerSub string, readerGroups map[string]bool) (*ReadResult, error) {
	g.mu.RLock()
	defer g.mu.RUnlock()

	entry, ok := g.entries[entryID]
	if !ok {
		return nil, errors.New("memory: entry not found")
	}
	now := g.nowFn()
	if entry.ExpiresAt != nil && now.After(*entry.ExpiresAt) {
		return nil, errors.New("memory: scratchpad entry expired")
	}
	// Check erasure tombstones FIRST!
	if ts, erased := g.tombstones[entry.OwnerSub]; erased {
		if ts.Partitions[entry.PartitionKey] || ts.WriteIDs[entry.WriteID] {
			return nil, ErrErasedByTombstone
		}
	}
	// Owner scope check.
	if entry.OwnerScope == OwnerPersonal && entry.OwnerSub != readerSub {
		return nil, ErrOwnerMismatch
	}
	if entry.OwnerScope == OwnerTeam && !readerGroups[entry.OwnerGroup] {
		return nil, ErrOwnerMismatch
	}
	// Tamper detection digest check.
	if jcs.SHA256Digest([]byte(entry.Content)) != entry.ContentDigest {
		return nil, ErrTamperedEntry
	}

	// If provenance index is unreachable: fail closed -> Zone 3 + all store domain classes + barrier!
	if g.indexDown {
		return &ReadResult{
			Entry:         *entry,
			EffectiveZone: inspection.Zone3,
			DataClasses:   append([]string(nil), g.storeDomainClasses...),
			BarrierSide:   g.storeBarrierSide,
			MustTaint:     true,
		}, nil
	}

	zone := entry.DataZone
	// Another principal's personal write is NEVER trusted by default -> Zone 3!
	if entry.OwnerScope == OwnerPersonal && entry.WrittenBySub != readerSub {
		zone = inspection.Zone3
	}
	classes := make(map[string]bool)
	for _, c := range entry.DataClasses {
		classes[c] = true
	}
	barrier := entry.BarrierSide
	if prov, ok := g.provenance[entry.PartitionKey]; ok {
		zone = inspection.LeastTrusted(zone, prov.LeastTrustedZone)
		for c := range prov.DataClasses {
			classes[c] = true
		}
		if prov.BarrierSide != "" {
			barrier = prov.BarrierSide
		}
	}
	classList := make([]string, 0, len(classes))
	for c := range classes {
		classList = append(classList, c)
	}
	sort.Strings(classList)
	return &ReadResult{
		Entry:         *entry,
		EffectiveZone: zone,
		DataClasses:   classList,
		BarrierSide:   barrier,
		MustTaint:     zone == inspection.Zone3,
	}, nil
}

// EraseSubject records a tombstone BEFORE deleting entries, respecting active legal holds.
func (g *Guard) EraseSubject(sub string, backupRetention time.Duration) (*ErasureTombstone, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.legalHolds[sub] {
		return nil, ErrLegalHoldActive
	}
	now := g.nowFn()
	ts := &ErasureTombstone{
		Sub:         sub,
		Partitions:  make(map[string]bool),
		WriteIDs:    make(map[string]bool),
		CreatedAt:   now,
		RetainUntil: now.Add(backupRetention),
	}
	for _, e := range g.entries {
		if e.OwnerSub == sub {
			ts.Partitions[e.PartitionKey] = true
			if e.WriteID != "" {
				ts.WriteIDs[e.WriteID] = true
			}
		}
	}
	// Commit tombstone BEFORE deleting records (even if restore later brings entry back, Read blocks it!).
	g.tombstones[sub] = ts
	return ts, nil
}

// ValidateRuleFile rejects invisible zero-width or bidirectional Unicode characters
// in procedural memory rule files (AGENTS.md, CLAUDE.md, SKILL.md, editor rules).
func ValidateRuleFile(content string) error {
	for _, r := range content {
		if r == 0x200B || r == 0x200C || r == 0x200D || r == 0xFEFF || r == 0x00AD ||
			(r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069) || r == 0x061C || unicode.Is(unicode.Cf, r) {
			return fmt.Errorf("%w: U+%04X", ErrRuleFilePoisoned, r)
		}
	}
	return nil
}

// HashSkillDirectory computes a deterministic SHA-256 digest over an entire skill directory,
// validating rule/markdown files for invisible/bidi poisoning along the way.
func HashSkillDirectory(dir string) (string, error) {
	var relPaths []string
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("memory: symlink forbidden inside pinned skill directory: %s", p)
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		relPaths = append(relPaths, filepath.ToSlash(rel))
		return nil
	})
	if err != nil {
		return "", err
	}
	sort.Strings(relPaths)
	h := sha256.New()
	for _, rel := range relPaths {
		data, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(rel)))
		if err != nil {
			return "", err
		}
		if strings.HasSuffix(strings.ToLower(rel), ".md") {
			if err := ValidateRuleFile(string(data)); err != nil {
				return "", fmt.Errorf("%s: %w", rel, err)
			}
		}
		fmt.Fprintf(h, "%s\x00%d\x00", rel, len(data))
		h.Write(data)
		h.Write([]byte{'\n'})
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil)), nil
}

// VerifySkillDirectory compares the live on-disk directory digest against the Registry pin.
func VerifySkillDirectory(dir, expectedPin string) error {
	actual, err := HashSkillDirectory(dir)
	if err != nil {
		return err
	}
	if actual != expectedPin {
		return fmt.Errorf("%w: got %s want %s", ErrSkillDigestMismatch, actual, expectedPin)
	}
	return nil
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
