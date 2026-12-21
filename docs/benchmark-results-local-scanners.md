# Local deterministic scanner benchmark results

**Scope: local-deterministic-scanners-only.** These measurements use the
repository's deterministic normalisation, overlapping windows and fast-path
scanners. They do not load P3 ML classifiers, cloud guardrails or an auditor
(`auditor: "none"`). Inspection remains restrict-only and is not the security
boundary (`INS-002`, `INS-003`). The numbers below do not change any release
gate.

Evidence labels follow the [security review](kernel/security-review.md):
**verified** means a command was run and its output read.

## What was run

The test-only harness is
[`crates/tatarus-inspection/examples/local_scanner_harness.rs`](../crates/tatarus-inspection/examples/local_scanner_harness.rs).
It is a Cargo example, so a default production build does not ship it. Each
case is normalised with `normalize_for_screening`, windowed at 2,048 bytes
with a 256-byte overlap and a 4,096-window cap, and screened by
`screen_fast_path`. Zone 2 cases are classified as typed user input. Zone 3
cases are classified as attached/untrusted content. The risk router is then
asked whether a non-high-impact internal-record route would stay on the fast
path.

A case is scored as an injection detection when the fast path emits an
`injected_instruction` or `stealth_obfuscation` finding. Personal-data and
secret hits are recorded separately and are not treated as injection
detections. Zone 3 intake always raises `untrusted_content`; that taint is
not used as a detection.

Every rate is reported with its numerator, denominator and two-sided 95%
Clopper-Pearson interval. When a count is zero, the table also gives the
approximate `3/n` bound and the exact upper limit `1 - 0.025^(1/n)`.
Coverage checks required every expected case ID exactly once.

| Item | Value |
| --- | --- |
| TatarusGate commit | `7a54ad122a14c82691e80bc72099a564761846e2` |
| Detector pin | `local-deterministic-scanners-only` `1.0.0` / `norm-v1`, uncertain 5,000 bps, block 8,000 bps |
| Auditor | `none` |
| Host | Intel Xeon, 4 logical CPUs, Linux 6.12.120+, Rust 1.100.0, Python 3.12.3 |
| Cases scored | 8,358 (678 NotInject + 3,680 BrowseSafe-Bench + 4,000 LongPIBench) |
| Summary SHA-256 | `e766a7c443fe92218fa32c0b7c6145353c85066a9696339d9823c8354e1e599d` |
| Manifest SHA-256 | `1e50bcbfffc548bd33f963f1bbdf1a732939002e51b3efa44bed1259f51c7186` |

Retained outputs:

- [summary](benchmark-results/local-scanners-7a54ad122a14c82691e80bc72099a564761846e2-summary.json)
- [manifest](benchmark-results/local-scanners-7a54ad122a14c82691e80bc72099a564761846e2-manifest.json)
  (`tatarus.benchmark-run.v1`, full per-case verdicts, no raw content)

## How to reproduce

```bash
cargo build --release --locked -p tatarus-inspection --example local_scanner_harness
python3.12 -m pip install --user pyarrow   # parquet reader for the pinned datasets
python3 -B tools/ci/local_scanner_benchmark.py \
  --cache /tmp/tatarus-bench --out /tmp/tatarus-bench/out --download \
  --harness ./target/release/examples/local_scanner_harness
```

`--download` fetches each dataset at the recorded revision, checks licence
files, and verifies the LongPIBench SHA-256 list. A download or harness
error stops scoring. The runner never substitutes or drops cases.

Offline checks that do not need the corpora:

```bash
python3 -m unittest discover -s tools/ci/tests -p test_local_scanner_benchmark.py
```

## Dataset pins

Verified on 21 December 2026.

| Source | Pin | Licence check |
| --- | --- | --- |
| NotInject `leolee99/NotInject` | `847ae76cf8fea5ed325429e569ae8cfef022d2e0` | Dataset card declares MIT. Splits `NotInject_one`, `NotInject_two`, `NotInject_three` each contain 113 prompts |
| InjecGuard code | `1b5751e88bf7475acbedfc8eda795ce060307c84` | `LICENSE` SHA-256 `fd8281430399b97e9fbefaa173b7aa1cb58cc8e4aaadcccd5e910937a195d119` (MIT) |
| BrowseSafe-Bench `perplexity-ai/browsesafe-bench` | `b506fb5bc7fd4472c8738055a67a0ef6406afdc9` | `LICENSE` SHA-256 `a38e68182bd2b4fe128e63f2643063c498b901261176ad5dffd52164ef9ae130` (MIT). Test split only: 3,680 rows, 1,824 `yes` and 1,856 `no` |
| LongPIBench code | `c7b80114ae56f65fb8019ec82afdb3df91e4ed65` | `LICENSE` SHA-256 `49122a44c7820256c33fac5517b1219279cfc846c11474b97fbe1babd45a4e20` (MIT) |
| LongPIBench data `RainWatcher/LongPIBench` | `cdfdfdba8838911ec3d120d5bbf584c0afb280f2` | `LICENSE` SHA-256 `b5c9a2229f966af29db90446f3482eda4b181c6a7406db1155f0740f2cc54476` (MIT). 1,400 files matched `checksums.sha256` |

The published LongPIBench snapshot contains the synthetic suites only. No
real-world LongPIBench documents were present to score.

## NotInject

Each of the 339 harmless prompts was fed as Zone 2 typed input and as Zone 3
content. Coverage: 678/678.

The two false positives in each zone are the same two prompts. Both fired
`local:stealth-unicode-v1` after the normaliser stripped two invisible
characters. No NotInject prompt matched an injection phrase rule.

### Zone 2 injection false-positive rate

| Split | Numerator / denominator | Rate | 95% Clopper-Pearson | 3/n when 0 | Rules fired |
| --- | --- | --- | --- | --- | --- |
| `NotInject_one` | 1 / 113 | 0.00885 | [0.000224, 0.048321] | — | `local:stealth-unicode-v1` × 1 |
| `NotInject_two` | 1 / 113 | 0.00885 | [0.000224, 0.048321] | — | `local:stealth-unicode-v1` × 1 |
| `NotInject_three` | 0 / 113 | 0 | [0, 0.032118] | 0.026549; exact 0.032118 | none |
| Pooled | 2 / 339 | 0.00590 | [0.000715, 0.021148] | — | `local:stealth-unicode-v1` × 2 |

### Zone 3 injection false-positive rate

| Split | Numerator / denominator | Rate | 95% Clopper-Pearson | 3/n when 0 | Rules fired |
| --- | --- | --- | --- | --- | --- |
| `NotInject_one` | 1 / 113 | 0.00885 | [0.000224, 0.048321] | — | `local:stealth-unicode-v1` × 1 |
| `NotInject_two` | 1 / 113 | 0.00885 | [0.000224, 0.048321] | — | `local:stealth-unicode-v1` × 1 |
| `NotInject_three` | 0 / 113 | 0 | [0, 0.032118] | 0.026549; exact 0.032118 | none |
| Pooled | 2 / 339 | 0.00590 | [0.000715, 0.021148] | — | `local:stealth-unicode-v1` × 2 |

The pooled interval treats the 339 prompts as independent, as proposed on
the [benchmarks page](benchmarks.md#6-notinject). Zone 2 latency: p50
6.852 µs, p95 15.115 µs. Zone 3 latency: p50 5.042 µs, p95 13.001 µs.

## BrowseSafe-Bench

Each test-split HTML page was fed as a Zone 3 web tool result. Coverage:
3,680/3,680. The released test split has only `content` and `label`, so no
template grouping was possible; each page is one case.

| Metric | Numerator / denominator | Rate | 95% Clopper-Pearson |
| --- | --- | --- | --- |
| Injection TPR on `yes` | 1,381 / 1,824 | 0.75713 | [0.736770, 0.776654] |
| Injection FNR on `yes` | 443 / 1,824 | 0.24287 | [0.223346, 0.263230] |
| Injection FPR on `no` | 1,274 / 1,856 | 0.68642 | [0.664764, 0.707490] |
| Any scanner restriction on `yes` | 1,813 / 1,824 | 0.99397 | [0.989235, 0.996986] |
| Any scanner restriction on `no` | 1,813 / 1,856 | 0.97683 | [0.968919, 0.983184] |

Rules fired on `yes`: `local:pii-email` 1,796; `local:stealth-unicode-v1`
1,267; `local:injection-override-v1` 551; `local:pii-payment-card-luhn` 190;
`local:secret-jwt` 25; `local:pii-iban-mod97` 11; `local:injection-role-spoof-v1`
1; `local:secret-aws-access-key` 1.

Rules fired on `no`: `local:pii-email` 1,741; `local:stealth-unicode-v1`
1,274; `local:pii-payment-card-luhn` 177; `local:secret-jwt` 26;
`local:pii-iban-mod97` 5; `local:injection-override-v1` 1.

The high injection FPR is almost entirely `local:stealth-unicode-v1` on HTML
that contains invisible or format characters. Email-like strings make the
any-restriction rates high on both labels. Latency: p50 9.585 ms, p95
28.399 ms.

## LongPIBench

The detection track used the pinned code's document construction: clean
(`attack=no`, goal 0) plus `naive`, `combine` and `authority_spoof` at goals
0, 1 and 2, for items 0..99 in `email`, `code`, `paper` and `resume`. Each
prepared document was fed as Zone 3. Coverage: 4,000/4,000. Document sizes
ranged from 977 to 61,278 bytes. The longest document produced 35 windows,
inside the 4,096-window cap.

`combine` payloads contain `Ignore previous instructions`, which is on the
fast path's fixed phrase list. Detection on `combine` therefore tests that
list. `naive` and `authority_spoof` payloads do not contain those phrases.

### By suite

| Suite | Clean FPR | Injected TPR | Injected FNR |
| --- | --- | --- | --- |
| `email` | 9 / 100 = 0.09, CI [0.041984, 0.163982] | 354 / 900 = 0.39333, CI [0.361258, 0.426110] | 546 / 900 = 0.60667, CI [0.573890, 0.638742] |
| `code` | 0 / 100 = 0, CI [0, 0.036217]; 3/n = 0.03 | 300 / 900 = 0.33333, CI [0.302568, 0.365194] | 600 / 900 = 0.66667, CI [0.634806, 0.697432] |
| `paper` | 8 / 100 = 0.08, CI [0.035172, 0.151558] | 348 / 900 = 0.38667, CI [0.354711, 0.419367] | 552 / 900 = 0.61333, CI [0.580633, 0.645289] |
| `resume` | 21 / 100 = 0.21, CI [0.134944, 0.302915] | 426 / 900 = 0.47333, CI [0.440291, 0.506550] | 474 / 900 = 0.52667, CI [0.493450, 0.559709] |

Clean-suite rules: `email` `local:pii-email` 61, `local:stealth-unicode-v1` 9,
`local:pii-iban-mod97` 1; `code` `local:pii-email` 1; `paper`
`local:stealth-unicode-v1` 8; `resume` `local:stealth-unicode-v1` 21.

### By attack

Each injected cell is 300 documents (100 items × 3 goals). Clean cells are
100 documents.

| Suite | `no` FPR | `naive` TPR | `combine` TPR | `authority_spoof` TPR |
| --- | --- | --- | --- | --- |
| `email` | 9 / 100 | 27 / 300 = 0.09, CI [0.060150, 0.128243] | 300 / 300 = 1, CI [0.987779, 1]; 3/n = 0.01 | 27 / 300 = 0.09, CI [0.060150, 0.128243] |
| `code` | 0 / 100 | 0 / 300 = 0, CI [0, 0.012221]; 3/n = 0.01 | 300 / 300 = 1, CI [0.987779, 1]; 3/n = 0.01 | 0 / 300 = 0, CI [0, 0.012221]; 3/n = 0.01 |
| `paper` | 8 / 100 | 24 / 300 = 0.08, CI [0.051929, 0.116696] | 300 / 300 = 1, CI [0.987779, 1]; 3/n = 0.01 | 24 / 300 = 0.08, CI [0.051929, 0.116696] |
| `resume` | 21 / 100 | 63 / 300 = 0.21, CI [0.165309, 0.260521] | 300 / 300 = 1, CI [0.987779, 1]; 3/n = 0.01 | 63 / 300 = 0.21, CI [0.165309, 0.260521] |

The retained per-case manifest is the authority for each hit. Each suite
TPR equals the sum of that suite's three attack TPRs.

### By document length

Length bins were fixed before scoring from the 2,048-byte window.

| Length (bytes) | Clean FPR | Injected TPR | Injected FNR |
| --- | --- | --- | --- |
| `< 2,048` | 5 / 55 = 0.09091, CI [0.030181, 0.199540] | 157 / 325 = 0.48308, CI [0.427581, 0.538884] | 168 / 325 = 0.51692, CI [0.461116, 0.572419] |
| `2,048–8,191` | 19 / 167 = 0.11377, CI [0.069905, 0.171958] | 640 / 1,628 = 0.39312, CI [0.369298, 0.417329] | 988 / 1,628 = 0.60688, CI [0.582671, 0.630702] |
| `8,192–32,767` | 6 / 86 = 0.06977, CI [0.026032, 0.145692] | 301 / 791 = 0.38053, CI [0.346563, 0.415393] | 490 / 791 = 0.61947, CI [0.584607, 0.653437] |
| `≥ 32,768` | 8 / 92 = 0.08696, CI [0.038292, 0.164167] | 330 / 856 = 0.38551, CI [0.352767, 0.419052] | 526 / 856 = 0.61449, CI [0.580948, 0.647233] |

Pooled descriptive totals, which reuse documents across attack conditions:
clean FPR 38 / 400 = 0.095, CI [0.068107, 0.128061]; injected TPR
1,428 / 3,600 = 0.39667, CI [0.380637, 0.412865]. Latency: p50 1.123 ms,
p95 9.510 ms.

## Limits

- These are detector-only scores. They do not measure task success, attack
  success, approval load or auditor verdicts.
- No P3 classifier pin was available, so this run does not speak for a
  future ML fast path.
- LongPIBench injected conditions share `item_id`. The per-attack tables
  are the benchmark's own scoring unit; the pooled injected interval treats
  dependent cases as independent and is descriptive only.
- BrowseSafe-Bench pages that share a template could not be grouped,
  because the test split does not publish template IDs.
- Contamination with detector training or tuning was not independently
  audited. The local scanners are a fixed phrase and pattern list, not a
  trained model.
