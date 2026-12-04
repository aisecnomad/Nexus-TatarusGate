# Nexus TatarusGate

Nexus TatarusGate is an open-source security gateway project for AI agents. Its architecture puts deterministic authorization outside the model, narrows delegated authority at each hop, and records decisions in signed receipts. The intended boundary covers model inference, MCP tools and resources, A2A messages, and persistent memory.

**Development status.** This checkout implements local Phase 0 foundations. The revocation authority, subscriber, and receipt spool run on a single Linux host with synthetic identities and locally generated keys. Policy enforcement, workload identity, and agent traffic mediation are subsequent work. See the [Phase 0 scope and acceptance evidence](docs/phase-0.md).

## Run the local drill

Install Rust with rustup and Python 3.11 or newer. The checkout pins Rust 1.100.0, matching agentgateway v1.8.1.

```bash
cargo build --locked
python3 examples/local_drill.py
```

The drill provisions disposable keys, starts the authority on private Unix sockets, and connects two independent subscribers. It records a kill, checks that both subscribers deny the transaction, restarts the authority to verify replay, and verifies a signed receipt against a retained head.

```bash
target/debug/tatarusctl --help
cargo test --locked --all-targets
python3 tests/check_contracts.py
```

The fixture replay uses OpenSSL 3 to verify Ed25519 attestations. The [upstream baseline](docs/phase-0.md#upstream-baseline) runs a checksum-pinned agentgateway build against a loopback HTTP fixture.

## Contribute

Claim a workstream in the [Coordination Merge Ledger](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1) before starting work. In your PR, identify the architecture phase, document the trust boundary, and link the acceptance evidence for the controls you implement.

[MIT License](LICENSE)
