# Inspect recorded attachments against the live tree

Use `Authority::inspect_recording` for buffered Zone 3 recordings on an internal, compartment-restricted route. This adds a release boundary to the [recorded media worker](media-inspection.md) and [PostgreSQL taint authority](live-taint.md). It consumes the original bytes. Do not send or retain another copy to forward later.

1. Resolve the tenant, tree and minimum revision from verified delegation state. Build a `RecordingRoute` from the trusted catalogue with a nonempty class set, one authorized compartment, a fresh restricted list, policy digest, processing domain and pinned detector. The converter must be isolated and have a verified identity in that domain. Enforce the ingress size limit before allocating the upload.
2. Pass an independent policy check that looks up current authorization for the exact tree, source digest, decoder, route and deployment pins. It must check compartment membership and every carried label at both `Stage::Conversion` and `Stage::Release`. Preload state, perform no external I/O in the callback and refuse stale inputs. A classifier cannot supply this authorization.
3. Preserve the updated scope's revision floor independently after every call, including denial. The primary commits all source labels and a read lease before conversion. It commits detected classes and flags while consuming the lease, even for a blocked recording. Another tree change during conversion withholds the result. A lost lease remains pending until expiry and the next authority operation conservatively marks the tree.
4. On success submit only the returned recording and Zone 3 transcript to remaining same-domain checks. Required deep inference, optional vision, mint, approval and destination checks still apply. On `ComplianceHold` withhold the bytes and record a confidential compliance review of the ambiguous restricted-list finding. A refusal or unavailable worker never falls back to the raw recording. Watch-list surveillance remains strictly outside this request path.
5. Monitor authority failures, outstanding leases, classification refusals and deadline misses. Keep contents, digests and private labels out of general telemetry. Reconcile an uncertain commit against the independent floor before a new request. Never resume a previous response. For rollback disable the route and retain all taint, lease and revision state.

Run the disposable PostgreSQL 17+ boundary cases with the database binaries on `PATH`.

```sh
cargo test --locked -p tatarus-state-store --test live_taint -- --ignored --test-threads=1 media::
```

The converter in these tests is controlled so that stale, delayed and mismatched results can be injected. The actual decoder tests are separate. The cases exercise the real primary, mTLS sessions, scanners and domain matrix. They provide no production throughput or deployment evidence.
