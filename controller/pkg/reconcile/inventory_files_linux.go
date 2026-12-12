package reconcile

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"syscall"
	"time"

	"github.com/aisecnomad/Nexus-TatarusGate/controller/pkg/rollout"
)

// FileInventoryJournal is the single-host Linux implementation. Use a private,
// non-rewindable local filesystem. RecordFailure and ReadReview stay with the
// existing authenticated evidence service. The caller owns the root handle.
type FileInventoryJournal struct {
	WorkloadReviews
	root  *os.Root
	clock func() time.Time
}

const maxInventoryHistory = 1 << 20

type inventoryChange struct {
	Namespace string
	Mode      InventoryMode
}

// NewFileInventoryJournal refuses directories writable by other identities.
// Use one separately provisioned root per security domain.
func NewFileInventoryJournal(root *os.Root, reviews WorkloadReviews) (*FileInventoryJournal, error) {
	if root == nil || reviews == nil {
		return nil, ErrWorkloadReview
	}
	dir, err := root.Open(".")
	if err != nil {
		return nil, ErrWorkloadReview
	}
	defer dir.Close()
	info, err := dir.Stat()
	if err != nil || !owned(info, true) {
		return nil, ErrWorkloadReview
	}
	return &FileInventoryJournal{WorkloadReviews: reviews, root: root, clock: time.Now}, nil
}

func owned(info os.FileInfo, directory bool) bool {
	if info.Mode().Perm()&0077 != 0 {
		return false
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int(stat.Uid) != os.Geteuid() {
		return false
	}
	if directory {
		return info.IsDir()
	}
	return info.Mode().IsRegular() && stat.Nlink == 1
}

func (j *FileInventoryJournal) open(ns string, initial bool) (*os.File, error) {
	if !isSafeLabel(ns) {
		return nil, ErrWorkloadReview
	}
	name := "agentbom-" + ns + ".jsonl"
	flags := os.O_RDWR | os.O_APPEND | syscall.O_NOFOLLOW | syscall.O_NONBLOCK
	var expected os.FileInfo
	if initial {
		flags |= os.O_CREATE | os.O_EXCL
	} else {
		// Root.OpenFile can follow links within the root. Check the direct
		// entry and bind it to the descriptor before reading or appending.
		var err error
		expected, err = j.root.Lstat(name)
		if err != nil || !owned(expected, false) {
			return nil, ErrWorkloadReview
		}
	}
	f, err := j.root.OpenFile(name, flags, 0600)
	if err != nil {
		return nil, ErrWorkloadReview
	}
	info, err := f.Stat()
	if err != nil || !owned(info, false) || (expected != nil && !os.SameFile(expected, info)) ||
		syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		f.Close()
		return nil, ErrWorkloadReview
	}
	return f, nil
}

// EnrollInventory creates a new audit history exactly once. Never call it as
// startup recovery. A missing, corrupt or partial journal is a hard failure.
func (j *FileInventoryJournal) EnrollInventory(namespace string) error {
	f, err := j.open(namespace, true)
	if err != nil {
		return err
	}
	defer f.Close()
	initial := InventoryMode{Version: 1, Stage: rollout.StageAudit, ChangedAtUnixMillis: j.clock().UnixMilli()}
	if err := appendMode(f, namespace, 0, initial); err != nil {
		return err
	}
	d, err := j.root.Open(".")
	if err != nil {
		return ErrWorkloadReview
	}
	defer d.Close()
	if d.Sync() != nil {
		return ErrWorkloadReview
	}
	return nil
}

func appendMode(f *os.File, ns string, length int, next InventoryMode) error {
	data, err := json.Marshal(inventoryChange{ns, next})
	if err != nil || length+len(data)+1 > maxInventoryHistory {
		return ErrWorkloadReview
	}
	if _, err = f.Write(append(data, '\n')); err != nil || f.Sync() != nil {
		return ErrWorkloadReview
	}
	return nil
}

func validNext(prev, next InventoryMode) bool {
	if next.Version == 0 || next.Version != prev.Version+1 || next.ChangedAtUnixMillis <= 0 || next.ChangedAtUnixMillis < prev.ChangedAtUnixMillis {
		return false
	}
	if next.Stage == rollout.StageAudit {
		return (prev.Version == 0 || prev.Stage == rollout.StageEnforce) && next.Budget == (InventoryBudget{})
	}
	return prev.Stage == rollout.StageAudit && next.Stage == rollout.StageEnforce && next.Budget.valid() &&
		next.ChangedAtUnixMillis-prev.ChangedAtUnixMillis >= rollout.MinAuditPeriod.Milliseconds()
}

func history(f *os.File, ns string) (InventoryMode, int, error) {
	raw, err := io.ReadAll(io.LimitReader(f, maxInventoryHistory+1))
	if err != nil || len(raw) == 0 || len(raw) > maxInventoryHistory || raw[len(raw)-1] != '\n' {
		return InventoryMode{}, 0, ErrWorkloadReview
	}
	var prev InventoryMode
	for _, line := range bytes.Split(raw[:len(raw)-1], []byte{'\n'}) {
		var change inventoryChange
		if json.Unmarshal(line, &change) != nil || change.Namespace != ns || !validNext(prev, change.Mode) {
			return InventoryMode{}, 0, ErrWorkloadReview
		}
		encoded, err := json.Marshal(change)
		if err != nil || !bytes.Equal(line, encoded) {
			return InventoryMode{}, 0, ErrWorkloadReview
		}
		prev = change.Mode
	}
	return prev, len(raw), nil
}

// InventoryMode verifies the bounded transition history from enrollment.
func (j *FileInventoryJournal) InventoryMode(ns string) (InventoryMode, error) {
	f, err := j.open(ns, false)
	if err != nil {
		return InventoryMode{}, err
	}
	defer f.Close()
	current, _, err := history(f, ns)
	// A prior append may have lost its acknowledgement before fsync.
	if err != nil || f.Sync() != nil {
		return InventoryMode{}, ErrWorkloadReview
	}
	return current, nil
}

// ChangeInventoryMode appends under a nonblocking exclusive lock. A lost
// acknowledgement needs a fresh read under the same serialization boundary.
func (j *FileInventoryJournal) ChangeInventoryMode(ns string, prev, next InventoryMode) error {
	f, err := j.open(ns, false)
	if err != nil {
		return err
	}
	defer f.Close()
	current, length, err := history(f, ns)
	if err != nil || prev != current || !validNext(prev, next) || next.ChangedAtUnixMillis > j.clock().UnixMilli() {
		return ErrWorkloadReview
	}
	return appendMode(f, ns, length, next)
}
