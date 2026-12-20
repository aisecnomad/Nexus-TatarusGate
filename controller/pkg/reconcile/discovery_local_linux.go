package reconcile

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"syscall"
	"time"
)

// localCursors is private to a single feed, which serializes all calls.
// The operator owns the directory and its ancestors and prevents rollback.
type localCursors struct {
	dir    *os.File
	stream string
}

func lockStream(path, stream string) (*localCursors, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || !discoveryScopeName.MatchString(stream) {
		return nil, ErrPromotionFrozen
	}
	dir, err := os.OpenFile(path, syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	info, err := dir.Stat()
	if err != nil {
		dir.Close()
		return nil, ErrPromotionFrozen
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || info.Mode().Perm() != 0700 || stat.Uid != uint32(os.Geteuid()) ||
		syscall.Flock(int(dir.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		dir.Close()
		return nil, ErrPromotionFrozen
	}
	return &localCursors{dir: dir, stream: stream}, nil
}

// ProvisionDiscoveryStream initializes only a brand new stream. Never run
// this to recover a missing or damaged existing checkpoint.
func ProvisionDiscoveryStream(path, stream string) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || !discoveryScopeName.MatchString(stream) {
		return ErrPromotionFrozen
	}
	if err := os.Mkdir(path, 0700); err != nil {
		return err
	}
	s, err := lockStream(path, stream)
	if err != nil {
		return err
	}
	defer s.dir.Close()
	if err := s.write(DiscoveryCursor{}); err != nil {
		return err
	}
	parent, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer parent.Close()
	return parent.Sync()
}

// Fixed width v1 record. The stream-bound checksum detects damage and
// accidental swaps. Storage integrity and rollback protection are external.
func cursorRecord(stream string, c DiscoveryCursor) []byte {
	b := binary.BigEndian.AppendUint64(nil, c.Sequence)
	b = binary.BigEndian.AppendUint64(b, uint64(c.ObservedAt.Unix()))
	b = binary.BigEndian.AppendUint32(b, uint32(c.ObservedAt.Nanosecond()))
	b = append(b, c.Digest[:]...)
	sum := sha256.Sum256(append([]byte("discovery-v1/"+stream+"\x00"), b...))
	return append(b, sum[:]...)
}

func (s *localCursors) Load(stream string) (DiscoveryCursor, error) {
	var c DiscoveryCursor
	if stream != s.stream {
		return c, ErrPromotionFrozen
	}
	fd, err := syscall.Openat(int(s.dir.Fd()), "cursor", syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return c, err
	}
	f := os.NewFile(uintptr(fd), "cursor")
	defer f.Close()
	info, err := f.Stat()
	var b [20 + 2*sha256.Size]byte
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Size() != int64(len(b)) {
		return c, ErrPromotionFrozen
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != uint32(os.Geteuid()) || stat.Nlink != 1 {
		return c, ErrPromotionFrozen
	}
	if _, err := io.ReadFull(f, b[:]); err != nil {
		return c, err
	}
	c.Sequence = binary.BigEndian.Uint64(b[:8])
	c.ObservedAt = time.Unix(int64(binary.BigEndian.Uint64(b[8:16])), int64(binary.BigEndian.Uint32(b[16:20]))).UTC()
	copy(c.Digest[:], b[20:])
	if !bytes.Equal(b[:], cursorRecord(stream, c)) || (c.Sequence == 0 && c != (DiscoveryCursor{})) || (c.Sequence > 0 && c.ObservedAt.IsZero()) {
		return DiscoveryCursor{}, ErrPromotionFrozen
	}
	return c, nil
}

func (s *localCursors) CompareAndSwap(stream string, old, next DiscoveryCursor) error {
	current, err := s.Load(stream)
	if err != nil || !current.samePosition(old) || next.Sequence <= old.Sequence || next.ObservedAt.Before(old.ObservedAt) {
		return ErrPromotionFrozen
	}
	return s.write(next)
}

func (s *localCursors) write(c DiscoveryCursor) error {
	dir := int(s.dir.Fd())
	// Only the renamed file is committed. Discard staging left by an interrupted write.
	if err := syscall.Unlinkat(dir, "pending"); err != nil && err != syscall.ENOENT {
		return err
	}
	fd, err := syscall.Openat(dir, "pending", syscall.O_WRONLY|syscall.O_CLOEXEC|syscall.O_CREAT|syscall.O_EXCL, 0600)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), "pending")
	if _, err = f.Write(cursorRecord(s.stream, c)); err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err != nil {
		return err
	} else if closeErr != nil {
		return closeErr
	}
	if err := syscall.Renameat(dir, "pending", dir, "cursor"); err != nil {
		return err
	}
	return s.dir.Sync()
}

// LocalDiscoveryPublisher serializes receipt, Registry changes and individual
// xDS route publication. The directory lock is held until Close.
type LocalDiscoveryPublisher struct {
	mu    sync.Mutex
	store *localCursors
	feed  *DiscoveryFeed
	r     *ControlPlaneReconciler
}

// OpenLocalDiscoveryPublisher starts disconnected. Supply the trusted lower
// bound separately from the local file when recovery could restore older data.
func OpenLocalDiscoveryPublisher(path string, floor DiscoveryCursor, pin DiscoveryPin, window time.Duration,
	reviewers []RegistryReviewerKey, coverage map[string]NamespaceCoverage, checkpoint *RegistryCheckpoint) (*LocalDiscoveryPublisher, error) {
	s, err := lockStream(path, pin.Stream)
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			s.dir.Close()
		}
	}()
	feed, err := NewDiscoveryFeed(pin, s)
	if err != nil {
		return nil, err
	}
	c, err := s.Load(pin.Stream)
	if err != nil || c.Sequence < floor.Sequence || (c.Sequence == floor.Sequence && !c.samePosition(floor)) || c.ObservedAt.Before(floor.ObservedAt) {
		return nil, ErrPromotionFrozen
	}
	feed.cursor = c
	r, err := feed.NewReconciler(window, reviewers, coverage, checkpoint)
	if err != nil {
		return nil, err
	}
	ok = true
	return &LocalDiscoveryPublisher{store: s, feed: feed, r: r}, nil
}

func (p *LocalDiscoveryPublisher) Accept(envelope []byte) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.store == nil {
		return ErrPromotionFrozen
	}
	return p.feed.Accept(envelope)
}

func (p *LocalDiscoveryPublisher) Disconnect() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.feed.Disconnect()
}

// Check storage under the publisher lock, before taking the reconciler lock.
// Disconnecting leaves removal-only updates available without a live view.
func (p *LocalDiscoveryPublisher) checkCursorLocked() {
	if p.store == nil {
		return
	}
	current, err := p.store.Load(p.store.stream)
	if err != nil || !current.samePosition(p.feed.cursor) {
		p.feed.Disconnect()
	}
}

func (p *LocalDiscoveryPublisher) ApplyRegistrySnapshot(snapshot RegistrySnapshot) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.store == nil {
		return ErrPromotionFrozen
	}
	p.checkCursorLocked()
	return p.r.ApplyRegistrySnapshot(snapshot)
}

// RouteKeys returns the sorted namespace/name keys retained by this publisher.
// Withdraw delivered keys absent from the result. Presence never authorizes
// delivery. Only PublishRoute can return a route for distribution.
func (p *LocalDiscoveryPublisher) RouteKeys() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.r.mu.RLock()
	defer p.r.mu.RUnlock()
	return slices.Sorted(maps.Keys(p.r.routes))
}

// QuarantineBackend withdraws routes even while discovery is disconnected.
// Persist the updated Registry checkpoint and reconcile delivered route keys.
func (p *LocalDiscoveryPublisher) QuarantineBackend(backend string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.store == nil {
		return ErrPromotionFrozen
	}
	if !isSafeLabel(backend) {
		return fmt.Errorf("reconcile: invalid backend name %q", backend)
	}
	p.r.QuarantineBackend(backend)
	return nil
}

// Checkpoints returns the last acknowledged positions for independent durable
// anchoring. After an ambiguous write the cursor on disk may be newer.
func (p *LocalDiscoveryPublisher) Checkpoints() (DiscoveryCursor, RegistryCheckpoint) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.feed.cursor, p.r.ExportRegistryCheckpoint()
}

// PublishRoute rechecks even unchanged routes before returning configuration.
// The underlying reconciler remains private, so a feed update cannot intervene.
func (p *LocalDiscoveryPublisher) PublishRoute(spec RouteSpec) (*EnvoyXdsRoute, []AdmissionViolation) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.checkCursorLocked()
	p.r.mu.RLock()
	// A removed or quarantined backend loses authority even during a freeze.
	granted := p.r.backends[spec.BackendName] == BackendActive &&
		p.r.namespaceAllowedForBackendLocked(spec.Namespace, spec.BackendName)
	var err error
	if granted {
		err = p.r.checkRouteLocked(spec.BackendName, spec.Namespace)
	}
	p.r.mu.RUnlock()
	if p.store == nil || err != nil {
		return nil, []AdmissionViolation{{Requirement: "SUP-089", Field: "backend_name", Message: ErrPromotionFrozen.Error()}}
	}
	// The reconciler reports inactive backends and lost grants as RMP-051.
	return p.r.ReconcileRoute(spec)
}

func (p *LocalDiscoveryPublisher) Close() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.store == nil {
		return nil
	}
	p.feed.Disconnect()
	dir := p.store.dir
	p.store = nil
	return dir.Close()
}
