# RFC 8785 (JSON Canonicalization Scheme) test vectors

These files test `tatarus_canon::to_canonical_bytes` against the reference
implementation of RFC 8785. They are read by `tests/rfc8785.rs`.

| | |
|---|---|
| Source | <https://github.com/cyberphone/json-canonicalization> |
| Commit | `32a4819` (the short hash of the clone the files were copied from) |
| Licence | Apache-2.0. The upstream notice is in `LICENSE` and the licence text in `LICENSE-APACHE-2.0` |
| Copyright | 2018 Anders Rundgren, and WebPKI.org for the generator |

## Copied unmodified

| Here | Upstream path | Content |
|---|---|---|
| `input/*.json` | `testdata/input/` | Six JSON documents that are not in canonical form |
| `output/*.json` | `testdata/output/` | The canonical form of each, as UTF-8 |
| `outhex/*.txt` | `testdata/outhex/` | The same canonical form, as hexadecimal bytes |
| `LICENSE` | `LICENSE` | The upstream licence notice |

`input/x.json` must canonicalise to exactly the bytes of `output/x.json`, and
those bytes must be the ones `outhex/x.txt` spells.

## Generated from upstream's algorithm

`es6testfile10000.txt` is the first 10,000 lines of upstream's number
serialisation test vector, `es6testfile100m.txt`. Upstream does not keep that
file in its repository (it is 4 GB). It publishes the algorithm that generates
it, in `testdata/README.md` and `testdata/numgen.js`, together with the SHA-256
checksum of the first 1,000, 10,000, 100,000 and more lines.

The file here was produced with Node.js v22.23.5 by a script that follows that
algorithm and reads the table of static values out of `testdata/numgen.js`. Its
SHA-256 checksum is the one upstream publishes for 10,000 lines:

```text
b9f7a8e75ef22a835685a52ccba7f7d6bdc99e34b010992cbc5864cd12be6892
```

Each line is `<IEEE 754 bits in hexadecimal>,<ECMAScript Number-to-string>`.
The first 168 lines are upstream's hand-picked edge cases, the next 2,000 are
the smallest normal doubles, and the rest are pseudo-random bit patterns.

## Checking the files

`SHA256SUMS` lists the checksum of every file in this directory:

```console
$ cd crates/tatarus-canon/tests/fixtures/jcs
$ sha256sum --check SHA256SUMS
```
