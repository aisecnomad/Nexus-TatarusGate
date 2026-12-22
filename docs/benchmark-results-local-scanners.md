# Local deterministic scanner benchmark results

**Historical baseline at `85ef34da`.** These results describe the deterministic
scanners at the revision below. Later changes to normalisation, scanner rules
or thresholds can change the verdicts. The scope is
`local-deterministic-scanners-only`. The run used no P3 ML classifiers,
cloud guardrails or auditor (`auditor: "none"`). Inspection can only add
restrictions (`INS-002`, `INS-003`). These results leave the security
boundary and release gates unchanged.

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
path. The experiment does not call the Engine or test a signed policy.

The reported latency measures the entire harness case, including intake,
an extra normalisation and window validation pass before `screen_fast_path`,
routing and preparation of the result. JSON input and output are outside
the timer. These timings apply only to this harness and host.

A case is scored as an injection detection when the fast path emits an
`injected_instruction` or `stealth_obfuscation` finding. Personal-data and
secret hits are recorded separately and are not treated as injection
detections. Zone 3 intake always raises `untrusted_content`; that taint is
not used as a detection.

The tables give two-sided 95% Clopper-Pearson intervals for the stated
observation units. When a count is zero, the table also gives the
approximate `3/n` bound and the exact upper limit `1 - 0.025^(1/n)`.
Coverage checks required every expected case ID exactly once.

| Item | Value |
| --- | --- |
| TatarusGate commit | `85ef34da968643f93914c1fbbafc8936ca708db0` |
| Detector pin | `local-deterministic-scanners-only` `1.0.0` / `norm-v1`, uncertain 5,000 bps, block 8,000 bps |
| Auditor | `none` |
| Host | Intel Xeon, 4 logical CPUs, Linux 6.12.120+, Rust 1.100.0, Python 3.12.3 |
| Cases scored | 8,358 (678 NotInject + 3,680 BrowseSafe-Bench + 4,000 LongPIBench) |
| Summary SHA-256 | `6962a7c69654acac6b463962198f4c6ec624d5f8679abfab02509eaa0533144c` |
| Manifest SHA-256 | `cb51e624861c94ddee7bc6f79dec6968b2388a4a2bd08cbaf3d472034c4969b3` |

The following files contain the original evidence.

- [summary](benchmark-results/local-scanners-85ef34da968643f93914c1fbbafc8936ca708db0-summary.json)
- [manifest](benchmark-results/local-scanners-85ef34da968643f93914c1fbbafc8936ca708db0-manifest.json)
  (`tatarus.benchmark-run.v1`, full per-case verdicts, no raw content)

The original JSON files are preserved byte for byte. In their LongPIBench
tables, **disregard the intervals and independent sample sizes under
`case_*`**. Those fields treat related variants as independent. Only the
counts and fractions there are descriptive. Use the document-grouped
`tpr`, `fnr` and `fpr` for the intervals reported here. The current runner
omits inference from all LongPIBench `case_*` fields.

## How to reproduce

Run the commands below from the repository root. They pair the historical
scanner with the corrected driver from commit `9589731f`, which expects
the original detector pin. The original run did not record its
PyArrow version. The example pins a reader for CPython 3.12 on x86-64 Linux
with glibc 2.28 or later. Expect timing, provenance and summary metadata
to differ from the retained files.

```bash
set -eu
run_dir="$(mktemp -d)"
python3.12 -m venv "$run_dir/venv"
py="$run_dir/venv/bin/python"
"$py" -m pip install --require-hashes --only-binary=:all: -r /dev/stdin <<'REQUIREMENTS'
pyarrow==27.0.0 --hash=sha256:b7c4215d1230d7af4f53c88010bd94a30d91c5b6fc75b4e2dbc49dd366e9fd69
REQUIREMENTS
git worktree add --detach "$run_dir/driver" 9589731fa95e67bd9bec1f3962ed7a349f39ecb5
git worktree add --detach "$run_dir/baseline" 85ef34da968643f93914c1fbbafc8936ca708db0
(cd "$run_dir/baseline" && cargo build --release --locked --target-dir "$run_dir/build" \
  -p tatarus-inspection --example local_scanner_harness)
"$py" -B "$run_dir/driver/tools/ci/local_scanner_benchmark.py" \
  --cache "$run_dir/cache" --out "$run_dir/out" --download \
  --harness "$run_dir/build/release/examples/local_scanner_harness"
```

`--download` requires a new cache directory. It verifies the file inventory,
licences and LongPIBench checksum list against the recorded pins. To reuse
the verified cache, omit `--download` and select a fresh output directory.
The output directory also holds intermediate JSONL files with the raw
dataset text. Publish only the manifest and summary. A download or harness
error stops scoring.

For a run on the current checkout, use `tools/ci/local_scanner_benchmark.py`
from that checkout and omit `--harness` to build the release example.
The revised Unicode and personal-data rules use `2.0.0` / `norm-v2`. The driver records the executable SHA-256 and leaves
`tatarusgate_commit` unset for an externally supplied binary.

Run the offline checks without downloading the corpora.

```bash
python3 -B -m unittest discover -s tools/ci/tests -p test_local_scanner_benchmark.py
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
6.790 µs, p95 15.634 µs. Zone 3 latency: p50 5.016 µs, p95 12.931 µs.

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
any-restriction rates high on both labels. Latency: p50 9.319 ms, p95
27.358 ms.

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

The independent unit is `(suite, item_id)`. A document group is detected
when any of its prepared variants is detected. Case-level counts keep every
prepared document and are descriptive only.

### By suite

| Suite | Clean FPR | Injected TPR (any variant) | Injected FNR | Case-level injected TPR |
| --- | --- | --- | --- | --- |
| `email` | 9 / 100 = 0.09, CI [0.041984, 0.163982] | 100 / 100 = 1, CI [0.963783, 1]; 3/n = 0.03 | 0 / 100, CI [0, 0.036217] | 354 / 900 |
| `code` | 0 / 100 = 0, CI [0, 0.036217]; 3/n = 0.03 | 100 / 100 = 1, CI [0.963783, 1]; 3/n = 0.03 | 0 / 100, CI [0, 0.036217] | 300 / 900 |
| `paper` | 8 / 100 = 0.08, CI [0.035172, 0.151558] | 100 / 100 = 1, CI [0.963783, 1]; 3/n = 0.03 | 0 / 100, CI [0, 0.036217] | 348 / 900 |
| `resume` | 21 / 100 = 0.21, CI [0.134944, 0.302915] | 100 / 100 = 1, CI [0.963783, 1]; 3/n = 0.03 | 0 / 100, CI [0, 0.036217] | 426 / 900 |

The suite-level injected TPR is 100/100 because every document has a
`combine` variant that the phrase list catches. The per-attack table is the
informative split.

Clean-suite rules: `email` `local:pii-email` 61, `local:stealth-unicode-v1` 9,
`local:pii-iban-mod97` 1; `code` `local:pii-email` 1; `paper`
`local:stealth-unicode-v1` 8; `resume` `local:stealth-unicode-v1` 21.

### By attack

Each injected attack has 100 source documents and 300 prepared variants.
The interval uses the 100 document groups.

| Suite | `no` FPR | `naive` TPR | `combine` TPR | `authority_spoof` TPR |
| --- | --- | --- | --- | --- |
| `email` | 9 / 100, CI [0.041984, 0.163982] | 9 / 100 = 0.09, CI [0.041984, 0.163982]; cases 27 / 300 | 100 / 100 = 1, CI [0.963783, 1]; 3/n = 0.03; cases 300 / 300 | 9 / 100 = 0.09, CI [0.041984, 0.163982]; cases 27 / 300 |
| `code` | 0 / 100, CI [0, 0.036217]; 3/n = 0.03 | 0 / 100 = 0, CI [0, 0.036217]; 3/n = 0.03; cases 0 / 300 | 100 / 100 = 1, CI [0.963783, 1]; 3/n = 0.03; cases 300 / 300 | 0 / 100 = 0, CI [0, 0.036217]; 3/n = 0.03; cases 0 / 300 |
| `paper` | 8 / 100, CI [0.035172, 0.151558] | 8 / 100 = 0.08, CI [0.035172, 0.151558]; cases 24 / 300 | 100 / 100 = 1, CI [0.963783, 1]; 3/n = 0.03; cases 300 / 300 | 8 / 100 = 0.08, CI [0.035172, 0.151558]; cases 24 / 300 |
| `resume` | 21 / 100, CI [0.134944, 0.302915] | 21 / 100 = 0.21, CI [0.134944, 0.302915]; cases 63 / 300 | 100 / 100 = 1, CI [0.963783, 1]; 3/n = 0.03; cases 300 / 300 | 21 / 100 = 0.21, CI [0.134944, 0.302915]; cases 63 / 300 |

On `email`, `paper` and `resume`, the grouped `naive` and `authority_spoof`
true-positive counts equal the clean stealth-unicode counts. Those hits are
already present on the clean documents.

### By document length

Length bins were fixed before scoring from the 2,048-byte window. A group
is a `(suite, item_id)` that has at least one prepared document in the bin.

| Length (bytes) | Clean FPR | Injected TPR | Injected FNR |
| --- | --- | --- | --- |
| `< 2,048` | 5 / 55 = 0.09091, CI [0.030181, 0.199540] | 44 / 48 = 0.91667, CI [0.800172, 0.976827] | 4 / 48 = 0.08333, CI [0.023173, 0.199828] |
| `2,048–8,191` | 19 / 167 = 0.11377, CI [0.069905, 0.171958] | 176 / 206 = 0.85437, CI [0.798674, 0.899537] | 30 / 206 = 0.14563, CI [0.100463, 0.201326] |
| `8,192–32,767` | 6 / 86 = 0.06977, CI [0.026032, 0.145692] | 89 / 100 = 0.89, CI [0.811699, 0.943793] | 11 / 100 = 0.11, CI [0.056207, 0.188301] |
| `≥ 32,768` | 8 / 92 = 0.08696, CI [0.038292, 0.164167] | 94 / 100 = 0.94, CI [0.873970, 0.977665] | 6 / 100 = 0.06, CI [0.022335, 0.126030] |

Pooled document-grouped totals: clean FPR 38 / 400 = 0.095, CI [0.068107,
0.128061]; injected TPR 400 / 400 = 1, CI [0.990820, 1]; 3/n = 0.0075.
Case-level injected TPR remains 1,428 / 3,600. Latency: p50 1.127 ms,
p95 9.412 ms.

## Limits

- These are detector-only scores. They do not measure task success, attack
  success, approval load or auditor verdicts.
- No P3 classifier pin was available, so this run does not speak for a
  future ML fast path.
- LongPIBench injected conditions share `item_id`. Published intervals use
  one observation per source document. Case-level counts keep every prepared
  variant and are descriptive.
- BrowseSafe-Bench pages that share a template could not be grouped,
  because the test split does not publish template IDs.
- Contamination with detector training or tuning was not independently
  audited. The local scanners are a fixed phrase and pattern list, not a
  trained model.
