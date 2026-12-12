# Compare the stock and forked HTTP proxies

Run both binaries on the same machine with the same compiler, release profile, client identity, token policy, backend and 2,048-byte request body. The measurement spans the client, TLS, proxy, local HTTP backend and return path. Each result records the requests actually completed, elapsed time, achieved rate, and p50, p95 and p99 round-trip latencies.

## Run

Use a Linux host with cgroup v2, Python 3.11 or later, the repository's Rust and Go toolchains, Git, the upstream native build prerequisites and a local Docker Engine. The first run fetches the pinned sources, locked Cargo dependencies and the two images pinned in the Dockerfile. Both binaries are built locally with the upstream release profile. Allow time and disk for link-time optimization. Set `CARGO_TARGET_DIR` to a trusted local directory to reuse compiler output across invocations.

```sh
python3 examples/fork-benchmark/run.py --profile smoke > proxy-roundtrip.json
```

| Profile | Offered rate | Client connections | Requested warmup / timed requests per trial | Order |
| --- | ---: | ---: | ---: | --- |
| `smoke` | 100/s | 4 | 100 / 200 | stock, fork |
| `reference` | 10,000/s | 64 | 30,000 / 100,000 | stock, fork, fork, stock, stock, fork |

Pass `--profile reference` on a host with at least eight effective vCPUs. The driver binds the container to eight eligible CPUs. Both host and container report the Linux CPU model, affinity, kernel and visible enclosing quotas. An undersized host refuses this profile before building the proxies. Use a dedicated idle host for a comparison intended for publication.

## What runs

The source rehearsal peels the upstream tag to its reviewed commit and stages the reviewed compatibility patch on the integration fork. The report records both source trees, Cargo lockfile and executable digests, the compiler versions, the fixture executable digest and the private image ID. Fortio 1.77.0 and the runtime base are pinned by image digest. The build context contains only the three executables and their Dockerfile. Runtime credentials are generated inside the disposable container's tmpfs.

The benchmark runs inside a read-only, unprivileged container with only loopback networking. It creates a private CA, two workload certificates carrying the same SPIFFE identity with different keys, a server certificate and an ES256 token issuer. Before every trial, the authenticated route must return the fixture's reply. Missing client credentials, an absent token, a different scope, the wrong signed certificate thumbprint and a different authenticated peer must each be refused without a request reaching the backend.

Each timed call uses TLS 1.3, a client certificate, a signed token and a route policy checking the actor, scope, verified peer certificate and token confirmation. The backend checks every method, path and body. A failed request, a malformed histogram or a backend count mismatch fails the run. Fortio uses fixed offered load without catch-up. It reports interpolated percentiles with a 10 µs base bucket. Inspect achieved RPS alongside timing. Each reference summary uses the median of the three trial percentiles for each binary. The JSON includes all six trials.

## Relation to the Phase 0 exit

RMP-022 compares the **in-process** warm gates 1–3 on eight vCPUs at 10,000 requests/s. This fixture measures the **end-to-end** HTTP path of a single configured route, including the client and backend. It uses a pinned test identity and static route policy. Live revocation, the complete gate sequence, identity-keyed limits and a collector at the in-process boundary still require separate evidence. Every report sets `phase_0_exit_qualified` to `false`, including when reference-sized hardware runs this workload. The pinned workflow retains the numerical smoke report; distribution of the fork executable follows the separate release licence decision. [Architecture targets](../../docs/spec/architecture.md#performance-targets) · [Phase 0 roadmap](../../docs/roadmap.md#phase-0--foundations)

## Check the same authenticated requests on stock Envoy and the fork

The smoke workflow also runs an independent replay after the timing trials.
To repeat it on an isolated development machine, pass the Linux Envoy
1.40.2 executable to the driver.

```sh
python3 examples/fork-benchmark/run.py --profile smoke --wire-envoy /absolute/path/to/envoy > proxy-roundtrip.json
```

The driver copies the file into private staging, verifies the digest from
[the Envoy baseline](../envoy-baseline/main.go) and mounts it read-only in
a fresh network-isolated container. It reuses the exact fork build. One
ephemeral issuer signs one corpus for both listeners. The servers run in
sequence behind the same client and in front of the same counting backend.
The backend verifies each request's method, path and 2,048-byte body.

Check `wire_replay` for both sets of eleven observations. The harness and
report reader each verify the responses and independent backend counts.

| Case | Expected HTTP | Backend calls per plane |
| --- | ---: | ---: |
| Authorized before and after denials | 200 | 1 per request |
| Missing, expired, incorrectly signed or wrong-audience token | 401 | 0 |
| Other subject, scope, confirmation, peer key or forged forwarded certificate | 403 | 0 |

The Envoy fixture uses verified JWT metadata for the claims. Its local
reply mapper applies 401 only to token verification failures. TLS replaces
the forwarded certificate header before authorization checks the peer hash.
Investigate the first mismatched row against the recorded executable hashes.
Keep failed candidates out of promotion and rerun the complete pair after
a fix. Never publish generated keys or request headers.

This is the HTTP authentication portion of RMP-056 and RMP-064. The two
fixtures enforce one fixed client policy. They do not run a full fork
integration with the Engine, delegated exchange, WAL or all MCP, A2A and
inference operations. The report cannot qualify Phase 2 or the Phase 0 rig.
