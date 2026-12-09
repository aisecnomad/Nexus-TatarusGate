# Issues found in the architecture specification

Found while building from it. Each has a recommendation. The requirements
register records many more questions per section (the `issues` list at the
top of each file under `docs/traceability/requirements/`); this page holds
the ones that changed what was built.

## S1. The licence contradicts itself

The capability table labels the core "Core (MIT)". The "Licences" section
says the project's own code is Apache-2.0. The repository's `LICENSE` is MIT.
**Recommendation:** decide before the first release. Apache-2.0 carries an
express patent grant that MIT lacks. Record: [0016](../adr/0016-licence.md).

## S2. Companion material the document refers to is missing

The text refers to a Control matrix tab, a Configuration reference tab, a
Fork decision record tab and "Open questions". The supplied document has none
of them. The Control matrix is said to carry the acceptance tests that
condition each guarantee, so no guarantee here is checked against it.
**Recommendation:** supply the tabs. Until then, the verification statement on
each register entry is this project's reading.

## S3. "Envelope compatible with runtime-receipt/v1" and the field list cannot both hold in one record

The Nexus-Symbiote v1 verifier rejects a record with any member beyond its
28. The specification's receipt has more fields. Resolution: the amendment of
2026-12-09 to [0009](../adr/0009-receipts.md). A receipt is not a v1 record:
it is the Audit Ledger's DSSE envelope over a `tatarusgate/receipt/v1` body
that carries the specification's fields directly. The two-layer design (a v1
record committing to a detail record) is withdrawn, and compatibility with
the Nexus-Symbiote verifier is not claimed. The exported chain is verified by
Go `VerifyExport` and Rust `verify_chain_export` against one fixture corpus;
the flat v1 verifier stays only for chains Nexus-Symbiote produces.
**Recommendation:** drop the "envelope compatible with runtime-receipt/v1"
sentence from the specification and name the DSSE envelope and the
`tatarusgate/receipt/v1` body instead.

## S4. JSON-RPC `-32080` is inside a range MCP 2026-07-28 reserves

MCP revision 2026-07-28 reserves `-32020` to `-32099` for the protocol and
forbids other uses. The specification mandates `-32080` for refusals, and
justifies it by avoiding `-32001` and `-32042`. **Recommendation:** pick a
code outside `-32768..-32000` for refusals. `-32020` for a header/body
mismatch is correct: MCP defines it with the same meaning. Record:
[0013](../adr/0013-mcp-mediation.md). As built (CR-25 and the amendment of
2026-12-09 to that record): the code is `-31080` everywhere, from
`tatarus_mcp::GATEWAY_REFUSAL_CODE` and `tatarus_core::JSONRPC_REFUSAL`
alike, in the application block `-31099..=-31000` that keeps the
specification's `80`; `-32080` is emitted by nothing (deviation D14). The
specification text is still to be amended (open question C-3).

## S5. The tool-definition allowlist rejects conformant tools

The pin covers `name`, `title`, `description`, `inputSchema`,
`outputSchema`, `annotations` and `_meta`. MCP 2025-11-25 and 2026-07-28 also
define `icons` (and 2025-11-25 `execution`) as top-level tool fields. The
specification, and the reference release the scheme comes from, refuse a
definition with a member the pin does not cover, so a tool that carries one
cannot be registered. An earlier version of this release dropped the members
instead. The ledger decided on 4 December 2026 (V11, `Refuse`) that they are
refused: [0019](../adr/0019-unsupported-tool-members.md). **Recommendation:**
decide whether a later profile covers `icons` and `execution`, under a scheme
name of its own, or whether tools that carry them are out of scope. Until then
the cost falls on a tool server that sends them.

## S6. "Mint-time revocation check in the same transaction" assumes a database

The Token Service and the Revocation service share PostgreSQL in the
specification's design. A deployment without that has a bounded window in
which a mint can race a kill (see [0017](../adr/0017-trust-service-state.md)).
**Recommendation:** state the acceptable window as a requirement.

## S7. Which process signs receipts is stated three ways

The components table says the enforcement point holds the node audit key. The
lifecycle section says the Engine signs the dispatch intent. The cooperative
modes run the "enforcement point" in a process the agent controls. This
release has the process that links the Engine sign, and the threat model must
say what a compromised middleware process can sign. See register entry
ARCH-Q16.

## S8. High-assurance proof format is left open

"DPoP or an HTTP message signature (RFC 9421)" is named without a choice. The
two have different coverage and different replay handling.
[0006](../adr/0006-delegation-tokens-at-a-gateway.md) implements the DPoP
shape.

## S9. "Keys live only in the key manager" against the key tables

Signer roots on hardware tokens, node audit keys of up to 30 days and
unwrapped data keys held for 15 minutes each qualify the sentence. Register
entry ARCH-Q19 to ARCH-Q21.

## S10. The number of denials that suspends a tree is not given

"Repeated denials suspend the tree." This release suspends after three
denied tickets in one tree and says so. **Recommendation:** give the number.

## S11. Content in third-party repositories addressed to AI agents

Not a defect of the specification. While reading the Model Context Protocol
repository for protocol facts, files in it (`AGENTS.md` and similar) held
instructions addressed to AI coding agents. They were treated as data and not
followed. Anyone running an AI agent over that repository should know they
exist.
