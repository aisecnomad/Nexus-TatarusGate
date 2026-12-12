# SPIFFE Workload API rehearsal

The test starts a disposable SPIRE 1.16.0 server and agent. It pins the server's public bundle during agent bootstrap and enrolls two identities for the local test workload. The Rust network layer selects the expected identity over the agent's Unix socket, verifies mutual TLS and waits for the identity to rotate. The rehearsal then withdraws the server registration and checks that new handshakes stop while its last certificate is still valid.

A second trial pauses the disposable agent while the server holds a short-lived
SVID. The server accepts a request on an existing HTTP/2 connection before
expiry. At expiry it refuses the existing request path and new handshakes.
After the agent resumes, the client sees a new serving certificate and the
service handles a new request.

Run on Linux amd64 with Python 3.11+, Rust and the workspace dependencies.

```sh
scratch=$(mktemp -d)
gh release download v1.16.0 --repo spiffe/spire \
  --pattern spire-1.16.0-linux-amd64-musl.tar.gz --dir "$scratch"
cargo test --locked -p tatarus-net --test workload_api --no-run \
  --message-format=json > "$scratch/build.json"
binary=$(jq -sr 'map(select(.reason == "compiler-artifact" and .target.name == "workload_api" and .executable)) | if length == 1 then .[0].executable else error("expected one Workload API test binary") end' "$scratch/build.json")
python3 -B examples/spire-workload-api/rehearse.py \
  "$scratch/spire-1.16.0-linux-amd64-musl.tar.gz" "$binary"
```

The rehearsal verifies the published archive digest before extracting the pinned binaries. It runs under local Unix attestation with a loopback-only server and ends all subprocesses. The workload test keys pass directly from the agent to the Rust process in memory. The report contains public build digests and the observed outcomes.

The hosted workflow also passes `--revocation-cli` and `--revocation-fixture` with the built `tatarusctl` and `revocation_fixture` paths. It enrolls an authority and two readers, then verifies both watchers deny each of three durably committed kills. The fixture uses synthetic pod UID names in SPIRE registrations. Kubernetes pod attestation has its own deployment gate.

The runner snapshots both executables, supplies their SHA-256 digests to the collector
and reopens the closed history read-only. Each printed sample and rolling summary
must match the replay. The runner also checks that every round falls within this
collector invocation and finishes before the next commit.
In `native_revocation_cli`, compare `binaries` with the two
reviewed builds and `latencies_ns` with `p99_ns`. Each row contains watcher 1 and
watcher 2 in that order. For six observations p99 is the maximum. A mismatch,
missed denial or p99 at or above one second fails the job. Check the build and
collector together, then repeat on a fresh runner. This same-host check cannot
establish independent provenance or the 30-day deployment result.

Use `tatarus_net::IdentitySource::from_workload_api` with the mounted agent socket path, the exact SPIFFE ID, a clock and a startup deadline. Construct and bind serving listeners after this call succeeds. The native source enforces revocation of the selected SVID and retires it at certificate expiry when the agent is unreachable. This integration currently accepts a single trust domain and refuses snapshots that require CRL enforcement. The [Phase 0 network configuration](../../docs/phase-0.md#enable-network-distribution) shows how to select the native source in the revocation CLI.
