# Qualify Pre-Release 1a on one Linux host

Use the **single-host** profile for a private test deployment. The runner starts nine processes from five Linux amd64 executables and stock Envoy, including three receipt WAL replicas and the connector's separate record store. It also runs a stock Envoy pilot for the approved write path and a short revocation drill. The report binds all three exercises to one candidate revision. [Recorded run](../engineering-results/5bb3930-local.md)

The processes share a user, kernel, clock and filesystem. Only use an isolated test account with reviewed code and disposable data. The operator can read the backend credential for direct comparisons. The agent and proxy receive no backend credential, but filesystem isolation from a hostile process under this user is outside the test. Loopback mTLS uses temporary test identities. The runner removes the identities and service state on exit.

## What qualifies

Every row requires its named Rust tests from the [local checker](../../tools/ci/local_1a.py). It checks 50 distinct cases including the normally ignored Envoy cases. A missing case, failing observation, process exit during measurement or inconsistent summary stops qualification. There is no partial pass.

| Claim | Required single-host observations and tests |
| --- | --- |
| RC-1 | The socket refuses absent and incorrect credentials with HTTP 401. The authenticated connector reads the seeded record. Peer identity and direct credential refusal tests pass. |
| RC-2 | The processor loads the signed policy. The recorded floor hash matches the candidate Git blob. Tests reject floor substitution, evaluation errors and missing permits. |
| RC-3 | Each of 203 distinct roots has the expected issuer, subject, agent certificate, scope, audience, two hops and lifetime of at most 60 seconds. The WAL confirms 100 read exchanges with the intended scope. |
| RC-4 | The unenrolled annotation returns HTTP 403 at gate 4 and leaves the record unchanged. Separate tests check task grants, actors and restrictive advice. |
| RC-5 | Each successful read matches the request ID and entire seeded record. The separate approval pilot checks the exact operation, one effect and operator retraction. |
| RC-6 | For 50 fresh kills both watchers must deny. Across all 100 observations the p99 time from durable commit to first denial must be below one second. Recovery and stale heartbeat boundary tests pass. |
| RC-7 | Stop two replicas, require HTTP 503 with `record_unavailable` at gate 7, restart and read successfully. The pilot recovers an unrecorded approved write without repeating it. |
| RC-8 | The fixture publishes the floor and the processor accepts its signed bundle. Tests check probes, rule removal, structural scope and exception signatures. |
| RC-9 | After shutdown, verify signed records on disk. Join each successful request digest to its intent, exchange and committed outcome on a two-of-three quorum. The failed probe may leave one minority intent with no exchange. Reconciliation tests cover omissions and write recovery. |
| RC-10 | Record 100 serial direct and gateway pairs in each condition. Healthy requests return HTTP 200. With the connector stopped, every routed request returns HTTP 503 with `dependency_unavailable` at gate 4. Each routed nearest-rank p99 must be at most five seconds. |

The direct read uses a Unix socket. Gateway time includes a fresh TLS connection and excludes root issuance. Only healthy pairs have a latency difference. The five-second ceiling is a test budget, with no production overhead claim. A short watcher drill cannot measure the last mint, dispatch or backend arrival over 30 days.

## Build and exercise

Use Linux x86-64, Python 3.12 with venv, Git, curl, OpenSSH with SSH signature support, a native compiler and the exact toolchain from `rust-toolchain.toml`. Allow several GiB for five isolated release builds and the test harnesses. Temporary storage must allow execution and Unix sockets. No cluster, container daemon or signing service is needed.

Start in a trusted policy checkout with the candidate Git object available locally. The build checks the canonical HTTPS origin. Choose the full commit to test. For the recorded run it was `5bb3930d8e9c580803ddc0e14cfc6fd7747d4077`. Keep build products outside both checkouts.

```bash
set -euo pipefail
umask 077
policy="$(pwd -P)"
commit="$(git rev-parse --verify 'HEAD^{commit}')"
work="$(mktemp -d)"
export CARGO_HOME="${CARGO_HOME:-$HOME/.cargo}" RUSTUP_HOME="${RUSTUP_HOME:-$HOME/.rustup}"
export CARGO_TARGET_DIR="$work/test-target" CARGO_INCREMENTAL=0
export CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_BUILD_JOBS=3
python3.12 -m venv "$work/venv"
py="$work/venv/bin/python"
"$py" -I -m pip install --require-hashes --only-binary=:all: -r tools/ci/requirements-traceability.txt
curl --fail --location --proto '=https' --proto-redir '=https' --max-time 180 \
  -o "$work/envoy" https://github.com/envoyproxy/envoy/releases/download/v1.40.2/envoy-1.40.2-linux-x86_64
printf '%s  %s\n' 1d64506e25c1844f146162ddb2ece7010fa4e784faddb40a079021491f1f03cc "$work/envoy" | sha256sum -c -
git worktree add --detach "$work/source" "$commit"
cargo fetch --locked
(
  cd "$work/source"
  cargo fetch --locked
  "$py" -I -B "$policy/tools/traceability/build_candidate.py" --commit "$commit" --output "$work/build"
)
mv "$work/build/candidate" "$work/candidate"
"$py" -I -B tools/traceability/package_candidate.py --candidate "$work/candidate" --output "$work/distribution"
"$py" -I -B tools/ci/local_1a.py "$work/evidence.json" --source "$work/source" \
  --commit "$commit" --candidate "$work/candidate" --envoy "$work/envoy"
```

The runner checks hashes before and after the run. The test executables come from the clean candidate. The commissioning helper and validation policy come from the trusted checkout. Preserve that version of the checker to reproduce the collector digest. The packaged service processes exercise the read route and the denied write. The approved write pilot has embedded components built from the same source.

## Sign and verify

The engineering builder labels its inputs `unsigned-unqualified`. Preserve those original bytes. A detached SSH Ed25519 signature in namespace `local-engineering-v1@tatarusgate` covers a SHA-256 manifest of the five executables, their CycloneDX files, native tar and Debian packages, build contexts, metadata and evidence. There are no OCI images in this profile.

Run the following after testing. It creates a disposable signing key outside the outputs, retains the public key and removes the private key on exit. Keep the printed fingerprint separately. Never reuse a release key here.

```bash
(
  keydir="$(mktemp -d)"
  trap 'rm -f -- "$keydir/key" "$keydir/key.pub" && rmdir -- "$keydir"' EXIT
  ssh-keygen -q -t ed25519 -N '' -C pre-release-1a-local-only -f "$keydir/key"
  cp "$keydir/key.pub" "$work/local.pub"
  "$py" -I -B tools/traceability/local_signing.py sign --candidate "$work/candidate" \
    --distribution "$work/distribution" --evidence "$work/evidence.json" \
    --signer "$keydir/key" --public-key "$work/local.pub" --output "$work/signed"
  mkdir "$work/package-signatures"
  for pkg in "$work"/distribution/*.{deb,tar.gz}
  do
    ssh-keygen -q -Y sign -n local-engineering-file-v1@tatarusgate -f "$keydir/key" \
      < "$pkg" > "$work/package-signatures/${pkg##*/}.sig"
  done
)
ssh-keygen -lf "$work/local.pub" -E sha256
```

For an existing bundle, set `work` to its extracted directory and `py` to the pinned Python interpreter. Compare the public key fingerprint with the one saved at signing. A key supplied alongside a package cannot establish the publisher's identity by itself.

```bash
"$py" -I -B tools/traceability/local_signing.py verify --candidate "$work/candidate" \
  --distribution "$work/distribution" --evidence "$work/evidence.json" \
  --public-key "$work/local.pub" --signed "$work/signed"
"$py" -I -B tools/traceability/acceptance.py --single-host "$work" --public-key "$work/local.pub" --json
```

The first command verifies every artifact and reconstructs the package contents. The second authenticates the compact evidence, checks the signed digest bindings and recomputes all ten results without opening executables or archives. It reports `artifact_bytes_verified: false` even if the first command just passed.

The two native packages also carry individual detached signatures. With the fingerprint already checked, verify these directly with OpenSSH.

```bash
allowed="$(mktemp)"
printf 'local %s\n' "$(cat "$work/local.pub")" > "$allowed"
for pkg in "$work"/distribution/*.{deb,tar.gz}
do
  ssh-keygen -Y verify -n local-engineering-file-v1@tatarusgate -I local -f "$allowed" \
    -s "$work/package-signatures/${pkg##*/}.sig" < "$pkg"
done
```

The local signature establishes integrity under a test key. The profile always reports `release_authorized: false`. The [cluster qualification](qualify-release-1a.md) and [protected distribution review](verify-release-distribution.md) still require separate evidence, independent rebuilding and maintainer authorization. No command above creates a tag or publishes a package.
