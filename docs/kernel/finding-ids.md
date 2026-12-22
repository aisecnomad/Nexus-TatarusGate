# Finding IDs in the code

Comments in the code cite findings by ID, for example `TG-AUD-003`. Each ID names
a finding of one of the project's reviews. The comment says what the code does
about it. The report says what was wrong and where.

AI sessions under the maintainer's account did all of these reviews, in December
2026. Nobody outside the project has checked them
([code provenance](../governance/code-provenance.md)). What a review found and
the project has not fixed is in the [known limits](known-limits.md).

IDs such as `POL-047` and `MED-026` are not findings. They are requirements of
the architecture specification, listed under [traceability](../traceability/README.md).

## Reports on the coordination ledger

The ledger is [issue #1](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1).

| ID | Review | Report |
|---|---|---|
| `TG-AUD-n` | Pull requests #2 to #155, 7 December | [Index](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1#issuecomment-7487868375), findings [1](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1#issuecomment-7487872048) and [2](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1#issuecomment-7487874990), [coverage](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1#issuecomment-7487878252) |
| `Grok-n` | Selected Rust crates and documentation, 7 December | [One comment](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1#issuecomment-7487571398) |
| `AG-AUD-n` | Pull requests #2 to #157, 7 December | [High](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1#issuecomment-7490832529), [medium](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1#issuecomment-7490835871), [low and informational](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1#issuecomment-7490839178) |
| `NTG-SWARM-n` | The same pull requests, 7 December. Only what the reviews above had missed or understated | [High](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1#issuecomment-7491342077), [medium and lower](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1#issuecomment-7491342626) |
| `CC-SWARM-n` | Closed pull requests, 8 December | [Summary](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1#issuecomment-7501393548), [001–012](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1#issuecomment-7501393937), [013–029](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1#issuecomment-7501394360), [030–046](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1#issuecomment-7501394823) and [follow-up index](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1#issuecomment-7501398978) |
| `CCA-n` | Pull requests #2 to #174 and three more, 8 December | [Method](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1#issuecomment-7503940402), [medium](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1#issuecomment-7503941355), low [1](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1#issuecomment-7503942329) and [2](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1#issuecomment-7503945131), [informational](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1#issuecomment-7503946077) and [coverage](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1#issuecomment-7503947127) |

The inspection code also cites `TG-AUD-B8-022`. This identifier first appears
in [commit 8c16f8a6](https://github.com/aisecnomad/Nexus-TatarusGate/commit/8c16f8a6e1f914a4d92662911bb2f6cb9536525a).
Its source remains unverified because the linked TG-AUD index does not list it.

## IDs that name a pull request

`F105-4` is finding 4 on pull request #105. `M-148-1` is a medium finding on
#148, and `L-128-2` a low one on #128. `#87-M1` and `#92-L1` are written the other
way round: a medium finding on #87 and a low one on #92.

## Later reviews

| ID | Review |
|---|---|
| `T-n` | A critique, 10 December (#233) |
| `R2-Hn`, `R2-Mn`, `R2-Ln` | A second audit round, 18 December. The letter is the severity: high, medium or low |
| `D4-n`, `D5-n`, `G2-n` | Reviews of the journals, of the canonical JSON and conformance code, and of the gateway's adapters, 18 December |
| `CA-Hn`, `CA-Mn`, `CA-Ln`, `CP-Mn` | The closed pull requests again, 19 and 20 December |

For these, and for an ID that is not on this page, the commit that first cites it
describes the finding:

```sh
git log --reverse -S'CA-H5'
```
