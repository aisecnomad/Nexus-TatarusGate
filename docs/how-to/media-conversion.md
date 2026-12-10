# Media conversion and inspection

`tatarus_inspection::conversion::inspect_media` connects an authenticated
conversion worker to the ordinary text scanner for images, recorded audio and
recorded video. The worker is an asynchronous transport port; this crate does
not contain an OCR decoder, speech model, video-frame sampler or worker daemon.

The Engine supplies the authenticated tenant and operation, signed policy
digest, source provenance zone, known data classes, current tree taint and
route impact. Trusted deployment configuration supplies a SPIFFE worker
identity, processing domain and digest identifying the decoder/model and its
preprocessing settings. An uploader or conversion reply must not set these
values.

The bridge checks the processing-domain matrix before dispatch. The worker
must be in the request's own domain and permitted to process every known data
class. It hashes the exact immutable source bytes, then requires the reply to
echo the operation, source digest, modality and configured worker revision.
These fields correlate a reply; they do not authenticate it. The transport must
authenticate the configured worker before sending any bytes.

Each route sets positive limits for source bytes, extracted-text bytes and
conversion duration. Hard ceilings are 32 MiB, 1 MiB and 30 seconds. No default
deadline is inferred from the specification's open INS-Q20. Ingress must bound
the source before buffering it. The worker transport must bound its response
before allocating it and cancel remote work when its future is dropped. The
bridge additionally rejects oversized text, mismatched replies and incomplete
conversion; it never silently truncates a result.

The timeout includes hashing and the worker exchange. A late result cannot be
treated as inspected, including a misbehaving future that returns after
blocking the async executor. Such a future can still delay the caller: actual
decoder CPU work must run in an isolated worker with its own resource limits.
No worker or process isolation is established by a Rust trait.

Converted text keeps the source zone and runs through ordinary windowing,
detectors, compliance-list freshness checks and the tenant/policy-scoped cache.
Zone 1 media never receives the pinned-system-prompt exemption. The resulting
action and taint are combined restrictively with the media policy. Personal
data, secrets and restricted-list terms block the media; this component does
not redact pixels, audio or video. An ambiguous MNPI result requires approval.
Blocked and approval-required results do not expose extracted text through
`permitted_text()`. Newly discovered classes are checked against the worker
domain again; this prevents onward use but cannot undo the conversion already
performed in that domain. Deployments must provision workers for the classes
they may receive, including classes not yet detected.

Timeouts, unavailable workers and incomplete conversion produce an explicit
uninspected result. High-impact routes and tainted or unknown trees block it;
a clean low-impact route may proceed only with the untrusted-content taint.
Hard errors always deny. Realtime audio/video, text and opaque uninspectable
types are refused by this API. Conversion and screening durations are separate
measurements.

The integration tests use a scripted worker port and the real deterministic
text scanner. They exercise domain checks, binding substitution, deadlines,
future cancellation, bounds, zone retention, cache isolation, compliance holds
and withholding. They do not measure decoder accuracy, authenticate a live
worker, prove cancellation of a remote process, update the authoritative tree
watermark, emit receipts or show enforcement on a gateway route. These runtime
integrations remain required before claiming image/audio/video inspection is
complete. The optional vision-language judge is not implemented here.
