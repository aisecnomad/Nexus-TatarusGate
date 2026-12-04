# JSONTestSuite parsing test vectors

These files test `tatarus_canon::parse` against Nicolas Seriot's JSON parsing
test suite. They are read by `tests/json_test_suite.rs`.

| | |
|---|---|
| Source | <https://github.com/nst/JSONTestSuite> |
| Commit | `1ef36fa` (the short hash of the clone the files were copied from) |
| Licence | MIT. The upstream licence is in `LICENSE` |
| Copyright | 2016 Nicolas Seriot |

## Copied unmodified

| Here | Upstream path | Content |
|---|---|---|
| `test_parsing/*.json` | `test_parsing/` | All 318 files of the parsing suite |
| `LICENSE` | `LICENSE` | The upstream licence |

The first letter of a file name says what a parser must do with it:

| Prefix | Files | Meaning |
|---|---|---|
| `y_` | 95 | Valid JSON. A parser must accept it |
| `n_` | 188 | Not JSON. A parser must reject it |
| `i_` | 35 | RFC 8259 leaves the result to the implementation |

Many of these files are deliberately not valid UTF-8, and two are deeply
nested. Read them as bytes, never as text.

`tatarus_canon::parse` is stricter than RFC 8259 on purpose, so it rejects a
few `y_` files. `tests/json_test_suite.rs` names each one with the reason, and
records how every `i_` file is decided.

## Checking the files

`SHA256SUMS` lists the checksum of every file in this directory:

```console
$ cd crates/tatarus-canon/tests/fixtures/jsontestsuite
$ sha256sum --check SHA256SUMS
```
