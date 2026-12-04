# 0019. A tool definition with a member the pin does not cover is refused

Status: Accepted by the ledger votes V11, `Refuse`, and V10, `Split`, each 6 of 6
ballots ([approval](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1#issuecomment-7404179139)).
Supersedes item 7 of [0013](0013-mcp-mediation.md) in part. It ends the
trimming that the vote call named a proposed deviation from the architecture,
and it adds nothing to the deviations register.

## Context

Item 7 of 0013 rebuilds every `tools/list` result from the Registry's pins and
keeps only the members of a tool that the pin covers: `name`, `title`,
`description`, `inputSchema`, `outputSchema`, `annotations` and `_meta`. A
member outside those seven (`icons`, `execution`, or one that a later protocol
revision adds) was dropped and counted. The reason was availability. MCP
2025-11-25 and 2026-07-28 define `icons`, and 2025-11-25 `execution`, as
top-level tool fields, so a strict list makes conformant tools unregistrable
(spec issue S5).

The architecture lists "a descriptor with an unknown field" among the cases
that a Phase 0 fixture must reject, and the pinned reference runtime
(Nexus-Symbiote at `76c28be`) refuses it: the case is `unknown-field` in the
shared contract of tool pins. The 27 descriptors of that contract were replayed
through the Registry. It differed on two. It pinned `unknown-field` after
trimming the member, and it refused `description-null`, which the reference
pins under a digest of its own.

The two differences were put to the ledger as V11 and V10 on 4 December 2026.
The reasons given in the ballots that matter here:

- A pin that ignores a member never sees that member change, so the reviewed
  bytes and the served bytes can drift under one digest.
- The inventory fingerprint is checked by a verifier this repository does not
  write, so it has to reproduce the reference's digest for every descriptor the
  reference accepts. Admission is a different boundary: MCP types `description`
  as an optional string, so a present `null` is not a valid descriptor. The
  fingerprint function is never the admission check.

## Decision

**V11, `Refuse`.** A tool definition with a top-level member outside
`COVERED_MEMBERS` has no pin (`PinError::UnsupportedMember`, which does not name
the member, because the name comes from the tool server). The check runs as
soon as the definition is known to be an object, before `name` or the type of
any covered member is read. Three places apply it:

- **Registration.** A Registry file with such a tool is refused
  (`ValidationError::DefinitionNotPinnable`).
- **Live observation.** The tool is hidden (`HiddenInvalid`) and the other tools
  of the list are served.
- **Serving.** The gateway's `tools/list` filter refuses a visible tool that
  carries such a member, and the list is not served. A tool that is hidden from
  the caller is never read beyond its name. The count of dropped members is
  gone.

A later profile covers a new member by adding it to `COVERED_MEMBERS` explicitly.
It needs a scheme name of its own, because the digest of a definition that has
the member differs from any digest of the current scheme.

**V10, `Split`, for the Registry's side.** A description that is present and
not a string, `null` included, is refused at registration, on live observation
and at serving, with a named test at each. The digest the reference computes for
an explicit `null` description is the inventory fingerprint's to reproduce, in
its own type in `tatarus-pin`, and it never admits a tool. A test gives a tool a
null description and that digest as its pin and shows that the Registry refuses
the definition first.

## Consequences

- **Cost.** A tool that carries `icons` or `execution` cannot be registered, and
  a registered tool whose server starts showing one is hidden, until a profile
  covers the member. A tool server that sends them has to stop, or the profile
  has to move. This is what the pinned reference runtime does.
- **Replay.** All 27 descriptors of the shared contract replay through the
  Registry. 26 agree with the contract's recorded outcome (17 digests, 9
  refusals). The 27th is `description-null`, which V10 keeps different on
  purpose.
- **Two lists of seven.** The Registry and the gateway keep their own lists of
  the covered members, because the gateway does not depend on the Registry. A
  test that links both crates compares the two as sets, so a member that one
  gained and the other did not fails it, whatever the member is called. The same
  test file also serves each of the seven through the filter and checks that
  both refuse `icons`, `execution` and four other names.
- **One difference left, on the safe side.** The pin reads `null` as absent for
  `inputSchema`, `annotations`, `title`, `outputSchema` and `_meta`, as the
  reference tool's gateway path does. The `tools/list` filter refuses such a
  `null`. A registered tool whose server shows `"title": null` is therefore
  visible to the Registry and makes the filter refuse that page. It can only
  deny, but one such tool denies the whole page. A test records the difference
  so that a change to either side is a decision.
- **Not decided here.** Whether a later profile covers `icons` and `execution`.
  The inventory fingerprint is the job of `tatarus-pin`, which will replace the
  Registry's `pin` module.

## Alternatives considered

No ballot chose any of these.

- **V11 `Project`.** Pin and serve only the covered fields, as the Registry did.
  The vote call described it as selecting a proposed deviation from the
  architecture and from the upstream verifier. It also leaves a member outside
  the pin free to change.
- **V10 `Strict`.** The fingerprint and the live profile both refuse an
  explicit `null`, and the upstream digest is kept in fixtures as a documented
  interoperability exception. The cross-check against the upstream digest would
  then fail on an input that upstream accepts.
- **V10 `Upstream`.** The fingerprint and the live profile both accept the
  explicit `null` under the upstream digest rules. MCP types `description` as an
  optional string, so this would relax live admission and needs an MCP
  compatibility treatment that nobody proposed.
