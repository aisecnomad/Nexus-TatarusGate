# Agentgateway Thin Fork

This directory holds the tooling to maintain the TatarusGate thin fork of
[agentgateway](https://github.com/agentgateway/agentgateway). The fork
closes five hook gaps required for gates 1–3 enforcement while staying
within a 20-file patch budget and rebasing weekly onto upstream releases.

## Prerequisites

- A GitHub fork at `aisecnomad/agentgateway` (created from the upstream
  repository's Fork button, or `gh repo fork agentgateway/agentgateway`)
- Rust toolchain (the agentgateway project's `rust-toolchain.toml` pins it)
- The upstream remote named `upstream`, the fork remote named `origin`

## One-time setup

```bash
# Fork the upstream repository (do this on github.com or with gh CLI)
gh repo fork agentgateway/agentgateway --clone=false

# Clone your fork
git clone git@github.com:aisecnomad/agentgateway.git
cd agentgateway

# Add upstream remote
git remote add upstream https://github.com/agentgateway/agentgateway.git
git fetch upstream

# Create the patch branches from the pinned release
tools/fork/create_patch_branches.sh
```

## Patch branches

Each gap is a separate branch based on the pinned upstream tag. The
branches are designed to be rebased independently onto new upstream
releases.

| Branch | Gap | Files touched | Description |
|--------|-----|---------------|-------------|
| `tatarusgate/gap1-mutation-digest` | 1 | 1–2 | Byte-exact mutation re-serialization check |
| `tatarusgate/gap2-denial-mapping` | 2 | 2–3 | Consistent denial mapping (401/403/503/504) |
| `tatarusgate/gap3-nonterminal-mcp` | 3 | 1–2 | Non-terminal MCP message mediation |
| `tatarusgate/gap4-extproc-ordering` | 4 | 1–2 | Route-level ext_proc ordering after translation |
| `tatarusgate/gap5-peer-credential` | 5 | 1 | Unix socket SO_PEERCRED check |
| `tatarusgate/all` | 1–5 | 5–10 | Integration branch: all patches merged |

## Weekly rebase

```bash
tools/fork/rebase_onto_upstream.sh v1.9.0  # or whatever the new tag is
```

The script rebases each patch branch onto the new tag, runs the upstream
test suite, and reports conflicts. After a successful rebase, update
`tools/ci/agentgateway.lock` in the TatarusGate repository to point at
the new fork release.

## Release

After rebasing and testing, tag the `tatarusgate/all` branch:

```bash
git checkout tatarusgate/all
git tag tatarusgate-v1.9.0  # matching the upstream version
git push origin tatarusgate-v1.9.0
```

Then build the release binary (the GitHub Actions workflow in this fork
handles this) and update `tools/ci/agentgateway.lock` in
Nexus-TatarusGate with the new version and SHA-256.
