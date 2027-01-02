# Changelog

All notable changes to Nexus TatarusGate are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
This project uses milestone pre-release identifiers (e.g. `1a`, `1b`)
until the first stable release.

## [Unreleased]

### Changed
- **Breaking Rust API change.** `ExchangeSource` in `tatarus-extproc-server`
  has a new required method, `carries_annotation_task`. A source says whether
  it holds the signed annotation task. A source that wraps another answers for
  the one it wraps.
- **Breaking Rust API change.** In `tatarus-connector`, `BackendError` has a
  new variant, `Spent`, and `ArrivalKind` a new variant, `Refused`. An
  exhaustive match on either needs the new arm.
- **Breaking:** a legacy-era `tools/call` through `tatarus-extproc-server`
  needs an `Mcp-Session-Id` that the gateway issued at `initialize`. A
  well-formed but unknown or expired identifier receives HTTP 404, and
  the client initializes again (ADR 0033).
- **Breaking Rust API change.** Embedders must set `EngineCallRequest.route`
  to `Some(&route_id)` for the route that admitted the call. Use `None` only
  at an enforcement point without routes. `TreeCounters` now has private
  fields. Replace struct literals with `TreeCounters::new()` for a fixed
  profile or `TreeCounters::retaining(largest_window_limit, longest_window_ms)`
  when sharing counters across profiles (ADR 0034).
- A team policy must permit `tools/list` for a tool to be listed.
- `tatarus-devproxy` performs the handshake itself and no longer reads a
  `session` input file.
- The processing server no longer holds the Decision Engine while it waits for
  OPA, or the relationship cache while it waits for OpenFGA. Calls wait for each
  of them side by side, up to the 32 in flight that each adapter allows. Before,
  the gateway asked about one call at a time. Budgets, limits and the grant
  debit are still counted under one lock (`SharedEngine`,
  `SharedRelationshipAdapter`).
- If the policy, advisor setting or Engine changes during evaluation, the
  Engine rejects a stale permit with `503 stale_bundle` and `Retry-After`
  before reserving resources. Holds, denials and outages stand.
- For a cumulative task grant, both policy rulings use the same record
  lookup. The second ruling treats `task_grant.covered` as false and applies
  if the Engine cannot confirm the debit, including when the allowance is
  exhausted or the journal is unavailable.
- `RelationshipGate::new` (`tatarus-extproc-server`) takes a store that can be cloned
  (`RelationshipStoreHandles`). `EngineDecisionRecord` has a new field,
  `floor_version`. The `DecisionEngine` methods `new`, `with_advisor` and
  `policy_store` can no longer be called in a const context.
- The README describes what the binaries do today and lists the rest as
  planned. The problem statement, control plane design, platform comparison,
  design diagrams and proposed editions moved to `docs/background.md`.
- If `tatarusctl reconcile-wal` refuses an event of the receipt stream, the
  error names its position, and the node and the sequence number that it
  claims, each where the event states it in a valid form. A stream refused as
  a whole, for example for a duplicate member name, says so and names no
  event. What is refused is unchanged.

### Added
- The Helm chart supports automatic signing certificate refresh. Set
  `refreshWorkingCertificates: true` to let the processor and connector follow
  key rotations and Token Service restarts. This allows the entire connector
  Pod, including the records backend and init containers, to reach the Token
  Service and cluster DNS. The default remains isolated and requires manual
  restaging after each rotation or restart. Both modes require an initial
  certificate file for the processor.
- `tatarus-extproc-server` answers `initialize`, `ping`, the legacy
  notifications, `server/discover` and `tools/list`, after identity, token and
  rate admission and the revocation check. The list shows only tools whose
  served definition matches its signed pin, that the agent is granted and that
  policy lets it list. Listing a tool does not authorize a call. The agent
  needs a grant on the server. Discovery temporarily reserves a call slot
  until the gateway classifies the body. On a rate-limited route, discovery
  then uses a separate allowance equal to the route rate or six requests
  a minute, whichever is higher. Each agent pod gets half the route rate,
  bounded between three and 120 requests a minute. Without a route rate,
  the per-pod limit is 120 a minute on that route (ADR 0033).
- A Registry route may sign `behaviour` thresholds. It raises one only for a
  call to a tool that opted into `batched_reads` and lowers one for any call,
  within fixed ceilings. Upgrade every service that loads the Registry before
  signing the member; an older one refuses the file (ADR 0034).
- `examples/mcp-client`, the official MCP Python client with hash-pinned
  dependencies, and a stock Envoy workflow step that runs it in both protocol
  eras.
- JSON Schema definitions for TaskGrant, Refusal, KillSwitchSignal,
  AgentManifest and GatewayRequest wire types (`schemas/`).
- The gateway now limits concurrent requests per caller namespace and per
  delegation tree within that namespace. With 256 workers the defaults are
  64 and 16. The tenant default rounds one quarter of `--max-in-flight` up.
  The tree default is the smaller of 16 and the tenant limit. See
  [deployment settings](docs/deployment.md#gateway-concurrency-limits)
  and [GW1](docs/kernel/known-limits.md#tatarus-extproc-server).
  Embedders must set the new `DeploymentConfig.caller_limits` field.
- Community health files: CODE_OF_CONDUCT.md, GOVERNANCE.md, SUPPORT.md,
  pull request template, issue templates.
- `tatarusctl export-wal` reads every Receipt WAL replica as an enrolled
  reader and writes the records that verify to `records.json`. It signs
  nothing and holds no checkpoint key, so it also runs under trust roots that
  declare hardware custody. It reads under the strict custody profile unless
  its configuration sets `test_environment_evaluation_custody`. The listing
  names the profile, the digest and custody of the pinned trust roots, and the
  replicas that hold each record. It is not a history check and updates no
  acceptance record. See
  [List the verified records](docs/how-to/reconcile-replicas.md#list-the-verified-records).
- The Helm chart can admit enrolled WAL readers. Set both
  `walReader.namespaceLabels` and `walReader.podLabels` to open TCP 8443 on
  the three WAL replicas to the selected Pods and on no other workload. The
  default, and a release whose values predate the setting, open no path.
- The commissioned three-node rehearsal enrols an audit reader. It checks
  that the reader reaches the three WAL replicas and no other service, and
  that its listing holds the records of the sample read. The receipt of the
  test-environment diagnostics, `commissioned-read.json`, carries the result as
  `audit_export_confirmed`. The run remains a rehearsal and authorizes no
  release.
- `tatarusctl policy verify` prints `floor_sha256` for a platform bundle, the
  SHA-256 of the Cedar floor that the bundle holds. An operator can compare the
  installed floor with the reviewed source without unpacking the signed payload.
- Known limits QL-5 to QL-17 record what the Release 1a qualification path
  still lacks, each checked against the code
  ([register](docs/kernel/known-limits.md#release-artifacts-and-qualification)).

### Fixed
- The floor check no longer accepts a new floor that drops, or moves, a
  condition that denies by raising an error, such as a sum that overflows.
  Before, two signers could publish it without an exception, and the new floor
  permitted calls that the old one denied. A rule that can fail now needs the
  same conditions in the new floor, or the exception. A rollback lists it in
  its exceptions. No rule of the shipped floor can fail
  ([policy guide](docs/policy-guide.md#publish-time-proofs-and-rollout-lifecycle)).
- `tatarus-connector`: a spent credential stays spent across a restart. The
  connector remembered it in memory only, so after a restart, or at a second
  connector on the same record store, an unexpired read credential returned
  the record again. The store now reads a record only once for the operation
  of a call, also after its own restart, and a write it refused as full, stale
  or expired is not made later
  ([limit](docs/kernel/known-limits.md#tatarus-connector)). A library caller
  of `BackendPort` sees the new `BackendError::Spent`. Such a refused write
  shows in `export-arrivals` as `refused`. An older backend does not open a
  ledger that holds that line; reads alone never write one.
- `tatarus-connector`: a read whose answer is lost or unreadable after it was
  sent to the backend keeps its credential spent. Before, the same credential
  could read again.
- The commissioning fixtures no longer state that the connector checks
  revocation with its commit, which it does not. The policy review fixture still
  states it: without it the Registry refuses the annotation before the floor is
  asked (known limit QL-18).
- `qualify_1a.py` checks RC-7 only together with RC-5, and RC-9 only together
  with both. `--claim` can be repeated. Before, RC-7 checked alone passed for a
  recovery of the RC-5 read, and RC-9 for operations that no one dispatched.
- The cluster record accepts the Envoy image index as the `imageID` of the
  gateway. containerd reports it once a node also holds the index, and an honest
  gateway was refused.
- The cluster record now compares each Pod with the chart's render of the
  deployment manifest's values: every argument, volume, mount, variable, probe
  and securityContext. Before, it accepted a Pod that ran the listed images
  with a directory mounted over the programs, `LD_PRELOAD`, a hook, a host
  namespace, added privileges, another gateway configuration, one log replica
  with no quorum, a replica outside the release, a replaced readiness probe or
  an `emptyDir` in place of a state claim. In the test environment the
  processor may also set the options of the approval pilot, and the connector
  of that deployment `--annotation-task`.
- The chart and the cluster record take `spiffeCsi.mountPath` only as a
  directory of its own under `/run/`. Before, a CSI driver could serve files
  over `/lib` or `/bin` in the gateway and in every service.
- The processor's write authority no longer opens an approval ceremony for
  `annotate_record` when it was started without `--annotation-task`, as on the
  chart. Before, a person was asked to approve a write that the token exchange
  then refused. It now answers 403 `no_annotation_task` and makes no ticket or
  notice. `annotate_record` does not complete on the chart under any key
  custody ([known limit QL-19](docs/kernel/known-limits.md#release-artifacts-and-qualification)).
- `known_limits.py` refuses a row number used twice in one section of the known
  limits. Before, two changes could each take the next free number, and a merge
  that kept both rows passed.
- The verifiers of an engineering build refuse a Sigstore file that is not a
  v0.3 bundle. Before, one crafted provenance file could show cosign a genuine
  signed statement, by the member names of the older form, and show the Python
  check an invented statement that it accepted.
- Those verifiers and the evaluation installer print a refusal as lines of
  printable ASCII, each starting as a refusal and none holding a command to
  the Actions runner. Before, text from the download or from cosign could move
  the cursor, print a line that read as success, or give the runner a command.
- Both signing workflows take the two uploads of the build and the unverified
  signature by the ID of the upload, not by name. The rehearsal takes the
  per-service build the same way. The provenance is still taken by name and is
  now downloaded first, so that it cannot replace a file taken by ID.
- The release signing workflow publishes the checksum file, its signature and
  the provenance, named one by one. Before, it published everything in the
  folder, so another file in the provenance download went out with them.
- The getting started, deployment, known limits and engineering distribution
  pages no longer say that no build is signed. Limit REL-3 records what the
  engineering signature does not show.
- The gateway now accepts complete, single-page `tools/list` responses with
  `resultType`, `ttlMs`, `cacheScope` and `_meta` as defined by the 2026-07-28
  revision. Previously it rejected this response shape from the MCP Python SDK.
  The transport still requires [a stateless JSON response](docs/kernel/known-limits.md#tatarus-extproc-server).
- A 2026-07-28 `tools/call` result from a tool server that leaves out
  `resultType` now reaches the caller as `complete`. Clients of that revision
  require the member and rejected the result without it.
- `tools/ci/collect_route_latency.py` sends the `Mcp-Method` and `Mcp-Name`
  headers that the gateway's MCP transport compares with each body.
  `--authority` names the route's host, which the connector behind the gateway
  requires. Before, the gateway refused every call the collector sent, so a
  collection recorded only errors. The collector now refuses, before it
  samples, a case that does not name a tool by a name the gateway accepts, or
  does not declare MCP revision 2026-07-28 and its client capabilities.
- The manual [read diagnostics](.github/workflows/test-environment-qualification.yml)
  of the test environment pass the requested window as a string through both
  workflows. The build accepts only one or two decimal digits from 0 to 60.
  The workflow tests also check numeric inputs in other reusable workflows.
- The reader behind `tatarusctl reconcile-wal` and `tatarusctl export-wal`
  refuses a Receipt WAL copy larger than 64 KiB, the most a replica stores.
  Before, a compromised replica could pad the certificate chain of each
  record up to the 2 MiB page limit, and the reader kept one copy of each
  record in memory.
- A Receipt WAL replica keeps at most four pages that one enrolled reader has
  asked for and not taken, and refuses its next read as overloaded. Before, a
  reader that took none of its pages could fill the memory of every replica,
  and the gateway's writes then found no quorum.
- A pipe in place of a workload's certificate, key or trust bundle file is
  refused at once. Before, the process waited for a writer without a deadline.
- The publication check of the platform floor judges each call of a recorded
  corpus by the previous and the candidate floor. Before, the engine denied a
  call between real teams for want of a team bundle and read neither floor, so
  the corpus could not reveal a weakened rule. The refusal now names the check
  that found the rule: `probe`, `recorded_input` or `subsumption`. A recorded
  call that either floor cannot judge prevents publication. Each approval
  must cover its own rule ID unless a denial or an authorized exception applies. For
  embedders of `tatarus-pap`, `FloorCounterexample` has a new field, `found_by`,
  and `ProofError` a new variant, `RecordedInputNotJudged`.
- The Release 1a guides. The observation checker runs at the root of a clone
  that holds the candidate commit, which the qualification guide now says.
  The qualification, candidate review, rebuild and distribution commands run
  Python with `-B` and no longer write bytecode into a checkout. The policy
  advisor, relationship store and Vault guides describe `--security-adapters`.
  The audit-reader guide gives the configuration's digest form that the
  command accepts, and the WAL replica guide names the chart's
  `walAccess` values.
- A unit test of the image scan check read the wall clock against a fixed
  expiry date and would have failed the required `Verified CI` check for every
  pull request from 2027-01-17. Its exception now expires relative to the
  clock the test reads.

## [Engineering checkpoint] - 2026-12-19

Engineering checkpoint on `main`. Release 1a is not qualified: README and
SECURITY.md record that none of its claims are shown on a deployment, and the
`v0.1.0` tags are not that release.

### Added
- 70-crate Rust workspace with layered architecture:
  core, canon, crypto, policy, token, pep, trust, engine, extproc, envoy,
  sidecar.
- Single crypto gateway (`tatarus-crypto`) backed by `aws-lc-rs`.
  `ring`, `openssl` and `native-tls` banned via `deny.toml`.
- Cedar policy engine with forbid-only platform floor and team permit
  bundles (`tatarus-policy`).
- Proof-carrying types: `Permit` records canonical digest; `VerifiedPayload`
  prevents unverified data from reaching dispatch.
- RFC 8785 canonical JSON parser with strict limits (`tatarus-canon`).
- Hash-chained decision receipts (`tatarus-audit-ledger`).
- Delegation-tree taint tracking with exfiltration-risk detection
  (`tatarus-core`).
- Kill-switch with signed arm/trip/disarm and replay protection
  (`tatarus-core`).
- MCP protocol adapter (`tatarus-mcp`).
- Envoy external processor (`tatarus-extproc`, `tatarus-extproc-server`).
- OPA advisor integration (`tatarus-advisor-opa`).
- SPIRE workload identity integration (`tatarus-trust`).
- Token service with RFC 9068 delegation tokens (`tatarus-token`).
- Revocation service with cluster-wide propagation
  (`tatarus-revocation`, `tatarus-revocation-global`).
- Approval workflow with semantic blast-radius estimation
  (`tatarus-approval`).
- Inspection engine for model output validation
  (`tatarus-inspection`, `tatarus-inspectd`).
- Discovery service with signed webhook and mTLS scanner auth
  (`tatarus-discovery`, `tatarus-governance`).
- 4,600+ tests across all languages.
- Verified CI: 17 jobs covering fmt, clippy, test, deny, gitleaks and zizmor.
  CodeQL runs as its own workflow. There is no osv-scanner workflow.
- JSON Schema definitions for DelegationToken, Receipt and PolicyRule.
- Getting-started guide, architecture docs, security model, policy guide,
  ADR log, contributing guide, security policy.

### Security
- `unsafe_code = "forbid"` at workspace level.
- Exact dependency version pins in `[workspace.dependencies]`.
- Hash-pinned Python requirements.
- SHA-pinned GitHub Actions with 7-day Dependabot quarantine.
- OpenSSF Scorecard. SLSA provenance covers the source archive on a final
  version tag. No binary or image is published.

[Unreleased]: https://github.com/aisecnomad/Nexus-TatarusGate/compare/main...HEAD
[Engineering checkpoint]: https://github.com/aisecnomad/Nexus-TatarusGate/commits/main
