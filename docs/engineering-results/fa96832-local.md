# Pre-Release 1a.2 on one host

**10 of 10 claims qualified** on the [single-host profile](../how-to/qualify-local-1a.md#what-qualifies).
All 50 named tests passed across 24 Rust test harnesses. Seven additional custody regression
tests passed in four harnesses. The [signed observations](../traceability/engineering/pre-release-1a/fa96832-local/evidence.json)
cover 73 seconds from 2026-12-29 18:50:13 to 2026-12-29 18:51:26 UTC.

## Hardware-custody fix

This build replaces the [earlier engineering packages](https://github.com/aisecnomad/Nexus-TatarusGate/releases/tag/v0.1.0-pre.1a.1).
The Token Service now refuses a file-backed node key when its certificate chain claims hardware custody.
The [shared signer check](https://github.com/aisecnomad/Nexus-TatarusGate/commit/e2c85cee5dacd4d318cd76032ff5ec81b7beae1d) also applies to the processor.
A software key can still be used with evaluation custody.

The [signed regression results](../traceability/engineering/pre-release-1a/fa96832-local/security/custody-regressions.json) bind
the source tree, build, third-party notices, manifest and qualification evidence by digest.
The tests exercise the Token Service, the processor and the write-ahead log (WAL).
They include both a false custody claim and an accepted hardware-custody test fixture.
The released `tatarus-tokend` executable also ran `check-config` on two disposable
configurations. The file key passed with evaluation custody (exit 0). With hardware
custody claimed, the same check refused the file key for that reason (exit 1).
The signed results include the executable digest and the test added to the fixture.
The fixtures simulate custody and cannot attest to a physical hardware device.

## Deployment and observations

The five optimized Linux amd64 executables were built from clean source at
[`fa96832d40ea37826eef1da2b36c494330bb0225`](https://github.com/aisecnomad/Nexus-TatarusGate/commit/fa96832d40ea37826eef1da2b36c494330bb0225)
with Rust 1.100.0 on Debian 13. Eight service processes and stock Envoy 1.40.2 ran on one
host. The backend used a private Unix socket. The test stopped two of three receipt WAL
replicas and restored quorum, then stopped the connector after the healthy read series.
The runner checked the signed logs on shutdown and removed temporary identities and state.

| Claim | Observed result |
| --- | --- |
| RC-1 | Missing and incorrect credentials both returned HTTP 401. The authenticated connector read the seeded record. |
| RC-2 | The processor accepted the signed policy and the floor matched the candidate. Tests rejected policy substitution and evaluation errors. |
| RC-3 | The runner verified 203 distinct certificate-bound roots and 100 scoped read exchanges. |
| RC-4 | An unenrolled write returned HTTP 403 at gate 4 and left the record unchanged. |
| RC-5 | All 100 reads matched the expected responses. A separate Envoy pilot applied one approved annotation and verified its retraction. |
| RC-6 | 50 revocations produced 100 denials across 2 watchers. First-denial p99 was 0.932 ms and the maximum was 1.167 ms. Recovery passed. |
| RC-7 | Loss of quorum returned HTTP 503 at gate 7. Reads resumed after restart. The write pilot recovered a missing outcome without repeating the effect. |
| RC-8 | The processor loaded the signed floor. Probe, structural change and exception-signature tests passed. |
| RC-9 | The three logs held 504, 503 and 503 records. All 100 read intents matched scoped exchanges and committed outcomes on quorum. The outage left one uncommitted intent and no NotSent records. |
| RC-10 | All 200 pairs returned the expected status. Each routed p99 was within the five-second budget. |

| Condition | Pairs | Gateway response | Gateway p99 | Direct p99 | Paired difference p99 |
| --- | ---: | --- | ---: | ---: | ---: |
| Healthy | 100 | HTTP 200 | 227.924 ms | 1.807 ms | 227.375 ms |
| Connector stopped | 100 | HTTP 503 at gate 4 | 9.053 ms | 4.856 ms | Different outcomes |

The healthy difference is the nearest-rank p99 of individual paired differences.
Gateway timings include a fresh TLS connection and exclude root issuance. The direct
socket read uses operator privileges. These serial measurements cannot establish
production throughput or overhead.

## Verify the record

A disposable Ed25519 test key signed the native packages, the
[52-file manifest](../traceability/engineering/pre-release-1a/fa96832-local/signed/manifest.json) and the custody results.
The private key was removed after signing. Check the public key fingerprint with an
independently retained copy before trusting the signatures.

| Subject | SHA-256 |
| --- | --- |
| [Public key fingerprint](../traceability/engineering/pre-release-1a/fa96832-local/local.pub) | `SHA256:OmR8jsJBx/yXLvlLZroytmXkkX0v3sVGHTz9kqWCtWE` |
| [Manifest signature](../traceability/engineering/pre-release-1a/fa96832-local/signed/manifest.json.sig) · manifest digest | `2ba2071f0edbd3015fa034284290ef707622444470fd7cab5197aba677966535` |
| Qualification evidence | `3f8aeefe2e6a835897fb944e32b8b8d65935b76a161788f8062ff53a3775c12f` |
| [Custody results signature](../traceability/engineering/pre-release-1a/fa96832-local/security/custody-regressions.json.sig) · results digest | `728fe22e567ac1a634cb1c95478aa7911bc180435b98d4d14c2d2a78f55b3b50` |
| [Debian signature](../traceability/engineering/pre-release-1a/fa96832-local/package-signatures/tatarusgate_0.1.0~pre1a.gfa96832d40ea_amd64.deb.sig) · package digest | `13cee15ed2ee0d63a4947050a56e35717417e34fbe47862f98482f5ee81d6909` |
| [Native archive signature](../traceability/engineering/pre-release-1a/fa96832-local/package-signatures/tatarusgate-0.1.0~pre1a.gfa96832d40ea-linux-amd64.tar.gz.sig) · archive digest | `f0c64231aef01935a60b63809fda4c3e4ac45bb3170ae508c8aecf48cd26b068` |
| Full bundle | `b1ec0e660df150a6592cc30ebdc6b583c2838783a2cc189b43c880482fa1a1d3` |

Use a full checkout at `v0.1.0-pre.1a.2` and the [pinned dependencies](../how-to/qualify-local-1a.md#build-and-exercise).
From the repository root, verify the compact record and the regression signature.

```bash
set -euo pipefail
proof=docs/traceability/engineering/pre-release-1a/fa96832-local
test "$(ssh-keygen -lf "$proof/local.pub" -E sha256 | cut -d' ' -f2)" = 'SHA256:OmR8jsJBx/yXLvlLZroytmXkkX0v3sVGHTz9kqWCtWE'
python3 -I -B tools/traceability/acceptance.py --single-host "$proof" --public-key "$proof/local.pub" --json
allowed="$(mktemp)"
trap 'rm -f -- "$allowed"' EXIT
printf 'local %s\n' "$(cat "$proof/local.pub")" > "$allowed"
ssh-keygen -Y verify -I local -n local-custody-regressions-v1@tatarusgate -f "$allowed" \
  -s "$proof/security/custody-regressions.json.sig" < "$proof/security/custody-regressions.json"
```

For the binaries and packages, extract the full bundle and run the
[artifact verification commands](../how-to/qualify-local-1a.md#sign-and-verify).
The Debian package requires `libc6 >= 2.41-12+deb13u6` and `libgcc-s1`.
The single-host deployment ran the verified executables directly.

## Scope

The host, user, filesystem and failure domain were shared. The revocation drill was short.
The approved write used a separate pilot. The [cluster register](../traceability/acceptance.md)
remains at 0 of 10. These engineering signatures provide integrity under a test key and
carry no production authorization. The tag contains the qualification tooling and evidence.
The packages come from the source commit identified above. The 10/10 result applies
only to the single-host profile. The later 60-minute cluster test profile is outside this run.
