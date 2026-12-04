# JSON Schema Test Suite fixtures

These files test `tatarus_schema::compile` and `tatarus_schema::validate`
against the official JSON Schema Test Suite. They are read by
`tests/conformance.rs`.

| | |
|---|---|
| Source | <https://github.com/json-schema-org/JSON-Schema-Test-Suite> |
| Commit | `e2a68a15cd490750fd6b95e604e4054d7d978d1f` (`test(email): limit RFC 5321-only rejections to 2020-12 and later (#1271)`) |
| Licence | MIT. The upstream notice is in `LICENSE`. |
| Copyright | 2012 Julian Berman |

## Copied unmodified

Every file is a byte-for-byte copy of the file of the same name in
`validation/tests/` of the commit above. `SHA256SUMS` lists the digests. The
runner does not check them. To check that no fixture has been edited, run this
in this directory:

```sh
sha256sum -c SHA256SUMS
```

| Directory | Upstream files | What the runner requires |
|---|---|---|
| `supported/` | The keyword files for the subset that `tatarus-schema` implements (`type`, `enum`, `const`, `properties`, `required`, `additionalProperties`, `minProperties`, `maxProperties`, `items` (which holds the `prefixItems` cases), `minItems`, `maxItems`, `uniqueItems`, `minLength`, `maxLength`, `minimum` and `maximum` (which hold the exclusive forms), `multipleOf`, `allOf`, `anyOf`, `oneOf`, `not`, `ref`, `boolean_schema`, `default`, `infinite-loop-detection`) and every `format-*.json` | A case whose schema compiles must give the expected verdict for every instance. A case whose schema uses something outside the subset must fail to compile. |
| `refused/` | The keyword files for what the subset refuses (`pattern`, `patternProperties`, `propertyNames`, `if-then-else`, `contains`, `dependentRequired`, `dependentSchemas`, `unevaluatedProperties`, `unevaluatedItems`, `anchor`, `dynamicRef`, `id`, `vocabulary`, `content`) | Every case must fail to compile: nothing here may compile and then answer. |

## What the runner skips, and why

- A case whose `compatibility` does not include Draft 2020-12.
- A case tagged `format-assertion`: `tatarus-schema` treats `format` as an
  annotation, which is the default of Draft 2020-12.
- A single instance that cannot be represented as a `tatarus_canon::Value`
  (an integer beyond 2^53 - 1): the gateway's parser refuses such a request
  before validation. The runner counts these.

The runner prints a summary of cases run and cases refused at compile, by
keyword.
