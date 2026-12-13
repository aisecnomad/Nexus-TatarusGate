# Interop: a second implementation of Envoy's wire, to check this one against

The Rust crate encodes and decodes the Envoy v3 messages by hand. A mistake in a field number or a
wire type would be repeated, not caught, by a test that uses the same code on both ends. So this
directory holds two Go programs built on `go-control-plane` and `grpc-go`, which share nothing with
the Rust code but the protobuf definitions Envoy publishes.

This is test tooling. Nothing here is linked into, or shipped with, the server.

| Program | What it does |
|---|---|
| `cmd/golden` | Encodes the answers the server must send (and the Check and stream messages it must read) with `go-control-plane`, and prints them as JSON. The output is committed as `../tests/golden/vectors.json`, and `../tests/golden.rs` compares it byte for byte with what the server's own builders produce. |
| `cmd/client` | A `grpc-go` client that connects to a live server over mutual TLS 1.3 with a SPIFFE identity and runs eleven checks: the handshake, a Check and its claim, a refusal and the way it comes back through `Process`, a whole governed call, a claim that is spent, forged or shown by a peer that is not Envoy, the size cap and compression. It prints one `ok <name>` line per check. |

## Prerequisites

- A Go toolchain, 1.24 or newer. `go.mod` asks for 1.26.12, and the `go` command fetches that
  toolchain itself (`GOTOOLCHAIN=auto`, the default). Do not set `GOTOOLCHAIN=local`.
- The modules in `go.sum`, from the module cache or through a proxy. The build uses
  `-mod=readonly`, so it never edits `go.mod` or `go.sum`, and Go checks every module against
  `go.sum` and the checksum database.

## Run the live interop test

From the repository root:

```bash
cargo test -p tatarus-envoy-grpc --lib interop -- --ignored
```

The test starts the server over mutual TLS on a loopback port, builds the client, runs it against
the server, and then checks the transcript line by line (a client that quietly skips a check
fails the test) and that every call it made was settled.

## Regenerate the golden vectors

Only when a message the server reads or writes has changed on purpose:

```bash
cd crates/tatarus-envoy-grpc/interop
GOFLAGS=-mod=readonly go run -buildvcs=false ./cmd/golden > ../tests/golden/vectors.json
```

Then run `cargo test -p tatarus-envoy-grpc --test golden`. The test that lists every vector fails
if a vector no test uses is added, so a vector cannot be generated and forgotten.

Read the diff of `vectors.json` before committing it: it is the contract with Envoy.

## Check the Go sources

```bash
cd crates/tatarus-envoy-grpc/interop
gofmt -l .
GOFLAGS=-mod=readonly go vet ./...
```

## Beyond this directory

The same server runs against the stock Envoy executable in
`../src/path/tests/wire/envoy_live.rs`, which needs the binary and is described in the crate's
documentation. This client is the cheaper of the two: it needs only Go, and it covers what Envoy's
own client would not do, such as an intruder's certificate or a compressed message.
