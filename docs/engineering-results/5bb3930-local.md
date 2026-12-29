# Pre-Release 1a on one host

**10 of 10 claims qualified** under the [single-host requirements](../how-to/qualify-local-1a.md#what-qualifies).
The run lasted 78 seconds on 29 December 2026, from 16:21:54 to 16:23:12 UTC.
The candidate was `5bb3930d8e9c580803ddc0e14cfc6fd7747d4077`, built with Rust 1.100.0
from a clean checkout on Debian 13 x86-64. The [signed report](../traceability/engineering/pre-release-1a/5bb3930-local/evidence.json)
records the separate collector digest, five executable hashes, stock Envoy 1.40.2 digest,
50 named Rust test passes across 24 harnesses and the measurement samples.

## What ran

The five optimized executables supplied eight service processes on loopback. Envoy
was the ninth process. The private backend used a Unix socket. The operator
stopped and restarted two of three receipt WAL replicas, then stopped the
connector after the healthy series. The runner shut down the deployment and
verified the replica logs before removing the temporary keys and state.

| Claim | Passing observations |
| --- | --- |
| RC-1 | HTTP 401 for both missing and incorrect backend credentials. The authenticated connector read the seed. |
| RC-2 | The processor loaded the signed policy. The candidate floor hash matched. Substitution and evaluation error tests passed. |
| RC-3 | 203 distinct certificate-bound roots and 100 scoped read exchanges. |
| RC-4 | The unenrolled annotation returned HTTP 403 at gate 4. No note appeared. Grant and advisor restrictions passed their tests. |
| RC-5 | 100 exact read responses. The separate stock Envoy pilot committed one approved annotation and verified its retraction. |
| RC-6 | 50 kills, two watchers, 100 denials. First-denial p99 was 4.395 ms and the maximum was 5.070 ms. The recovery drill passed. |
| RC-7 | Quorum loss returned HTTP 503 at gate 7. Reads resumed after restart. The write pilot recovered an unrecorded outcome without a second effect. |
| RC-8 | Signed floor load and policy publication tests passed, including probes and structural checks. |
| RC-9 | The three logs contained 504, 503 and 503 records. All 100 read intents matched scoped exchanges and committed outcomes on quorum. The loss probe left a single minority intent with no exchange. Omission tests passed. |
| RC-10 | All 200 pairs returned the expected results within the local p99 budget. |

| Condition | Pairs | Gateway result | Gateway p99 | Direct p99 | Paired difference p99 |
| --- | ---: | --- | ---: | ---: | ---: |
| Healthy | 100 | HTTP 200 | 316.891 ms | 4.937 ms | 314.074 ms |
| Connector stopped | 100 | HTTP 503 at gate 4 | 8.447 ms | 3.569 ms | Incomparable outcomes |

The healthy difference is the nearest-rank p99 of per-pair differences. A fresh gateway
TLS connection and a privileged direct socket read have different costs. The measured
overhead is substantial. The local budget is five seconds for each routed p99.
This serial test makes no production latency or throughput claim.

## Verify the record

The disposable Ed25519 key signed the two native packages directly and
[signed the manifest](../traceability/engineering/pre-release-1a/5bb3930-local/signed/manifest.json.sig)
covering [52 files](../traceability/engineering/pre-release-1a/5bb3930-local/signed/manifest.json).
The private key was removed after signing. The original engineering build metadata
remains intact. Compare the public key fingerprint with an independently retained
copy before trusting the signatures.

| Subject | SHA-256 |
| --- | --- |
| [OpenSSH public key](../traceability/engineering/pre-release-1a/5bb3930-local/local.pub) | `SHA256:IoO3cvI2ee90Sn0PoLTzKl+0fZQyT/XzHOZu/AFip7I` |
| Manifest | `7b30202961ba9828fceff371ab9d6d52fddfff4cbb29a1bc58d53637c1414d99` |
| Evidence | `2b89e33027ad0530129dc7d122e74e17fbc8f411a32ccb37f65253465fd758cd` |
| Full bundle · transport checksum | `0742a2faa57a5dae0099df0186de314e61f6ce3c0814dc15f3b5e600bd3769a9` |
| [Debian package signature](../traceability/engineering/pre-release-1a/5bb3930-local/package-signatures/tatarusgate_0.1.0~pre1a.g5bb3930d8e9c_amd64.deb.sig) · package digest | `943ea13e7cb0cf09f35773679c1b39f166cbcb8f9329aeae54f36169f7427779` |
| [Tarball signature](../traceability/engineering/pre-release-1a/5bb3930-local/package-signatures/tatarusgate-0.1.0~pre1a.g5bb3930d8e9c-linux-amd64.tar.gz.sig) · archive digest | `de0c7ab4c7fdfe9eb644de1dc26985ed22fd26cd41384a15f4c41e7911285b39` |

Use the collector checkout and pinned traceability dependencies from the
[runbook](../how-to/qualify-local-1a.md). The clone must contain the candidate commit.
Run from the repository root to check the compact record.

```bash
proof=docs/traceability/engineering/pre-release-1a/5bb3930-local
ssh-keygen -lf "$proof/local.pub" -E sha256
python3 -I -B tools/traceability/acceptance.py --single-host "$proof" --public-key "$proof/local.pub" --json
```

The compact record omits the binaries and archives. To verify their bytes, use
the [full verification commands](../how-to/qualify-local-1a.md#sign-and-verify)
with the full bundle.

## Scope

The deployment shared a user and one failure domain. Test identities, the separate
approved-write pilot and a short revocation drill replace the independent cluster,
deployed approval infrastructure and sustained observations for this profile.
The [cluster register](../traceability/acceptance.md) remains at 0 of 10.
The test run used no protected release key, independent rebuild or maintainer
endorsements. The engineering pre-release tag identifies the collector and report.
The packaged binaries come from the candidate commit recorded above.
