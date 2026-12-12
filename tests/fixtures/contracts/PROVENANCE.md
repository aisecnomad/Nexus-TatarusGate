# Phase 0 contract fixture provenance

`SHA256SUMS` records the exact bytes of each checked-in sample below. Run `sha256sum --check --strict SHA256SUMS` from this directory. These samples use synthetic inputs and a disposable Ed25519 fixture key.

Verified CI runs the pinned Nexus-Symbiote inventory producer offline against a disposable copy of `input/.mcp.json`. It regenerates the native inventory and its CycloneDX 1.7 projection byte for byte. The peer verifies the captured DSSE envelopes against the regenerated files, the pinned fixture signer and the `generated` purpose. Changing the subject bytes or asking for a `reviewed` attestation must fail. Only the native inventory carries a content attestation that can survive harmless JSON reformatting. [Inventory replay](../../replay_symbiote.py)

| Fixture | Producer and pinned source |
| --- | --- |
| `symbiote-agentbom.json`, `symbiote-agentbom.dsse.json`, `symbiote-cyclonedx.json`, `symbiote-cyclonedx.dsse.json`, `symbiote-fixture.pub.pem` | Nexus-Symbiote v0.2.0 at `5be645f2baef2f300ad983ce45992b2dd164b434`. The native inventory was generated from `input/.mcp.json` in a synthetic target directory. The exporter produced the CycloneDX 1.7 projection. The fixture key signed each file's exact bytes with purpose `generated`. [Pinned source](https://github.com/aisecnomad/Nexus-Symbiote/tree/5be645f2baef2f300ad983ce45992b2dd164b434) |
| `shadow-clean.json`, `shadow-invalid.stderr`, `shadow-finding.json`, `shadow-incomplete.json`, `shadow-card-stub.yaml` | Nexus-ShadowScan package version 0.1.4 at capture commit `cecf6775edf99b39a03ad60da7eb59be4fe35889`. The four scan cases use the inputs below. The stub was generated from the complete unmatched finding. [Pinned source](https://github.com/aisecnomad/Nexus-ShadowScan/tree/cecf6775edf99b39a03ad60da7eb59be4fe35889) |
| `input/.mcp.json`, `input/clean.md`, `input/invalid-inventory.yaml`, `input/unrelated-card.yaml` | Locally authored synthetic fixture inputs recorded in `8bf6f71564bed2673357749b172d82d2893bf24d`. The MCP and unrelated-card samples use reserved domains. [Fixture capture commit](https://github.com/aisecnomad/Nexus-TatarusGate/commit/8bf6f71564bed2673357749b172d82d2893bf24d) |

The original captures contain timestamps and synthetic paths. A fresh capture will produce different bytes. Update the associated signatures and digests together when adopting fresh captures.

Verified CI installs the ShadowScan capture commit with its hash-locked build and runtime dependencies. Its replay runs the local file connector on disposable copies of these inputs. It requires exit 0 for the clean tree, exit 1 and the captured diagnostic for malformed inventory, exit 2 for the complete unmatched finding, and exit 3 for the incomplete triage result. It regenerates the card and ingests it in a second scan that must match the same finding to `mcp-json`.

The checker validates scan intervals, the form of the per-run collection fingerprint, and the path-derived v2 finding IDs. It replays in the capture directory, `/tmp/tatarus-shadowscan`, because ShadowScan derives the reason for an incomplete scan from warning text that names the absolute scan root. It compares the remaining report fields and the generated card against the captures. The exact bytes of the committed samples are also checked against `SHA256SUMS`. The public `v0.1.4` tag resolves to `94fda063307c2c0c402a0610f378544b6189f809`. Reproduce the capture with the commit in the table. [Live replay](../../replay_shadowscan.py)

## Coverage check

Run `python3 -I tests/check_contracts.py` from the repository root. It checks every required manifest and data file, pins the public key independently of the envelopes, verifies both signatures and checks the capture profiles. It also requires all seven authored discovery cases and their original hold and freeze expectations. These checks run even under optimized Python. They do not establish the behavior of a deployed findings service.

For an intentional fixture change, review the producer commit, capture and negative cases together. Update the relevant manifest from its directory. Add new files to `REQUIRED` in the checker and exercise them in the consuming test. A missing file, extra data file, symlink, or unknown or repeated manifest path stops the replay. Restore the complete prior corpus and pins together if the new capture fails.
