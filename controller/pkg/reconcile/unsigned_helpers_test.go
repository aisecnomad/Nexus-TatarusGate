package reconcile

import "time"

// newUnsignedReconcilerForTest returns a reconciler that applies a Registry
// snapshot with no DSSE envelope on its VerifiedReviewerCount. It exists only
// in this package's tests, so the routing, namespace and rollout rules can be
// exercised without signing every snapshot. Production code has no way to
// build one: every exported constructor requires pinned reviewer keys before
// any snapshot is applied.
func newUnsignedReconcilerForTest(rolloutWindow time.Duration) *ControlPlaneReconciler {
	return newUnsignedReconcilerWithClockForTest(rolloutWindow, time.Now)
}

func newUnsignedReconcilerWithClockForTest(rolloutWindow time.Duration, clock func() time.Time) *ControlPlaneReconciler {
	r := NewControlPlaneReconcilerWithClock(rolloutWindow, clock)
	r.allowUnsignedSnapshots = true
	return r
}
