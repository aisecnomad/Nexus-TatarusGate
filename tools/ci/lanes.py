#!/usr/bin/env python3
"""Report which Verified CI lanes have something to check in this tree.

Each lane is a directory or manifest that a workstream lands. A lane that is
absent is reported ``false`` and its job is skipped; the aggregate job accepts
``skipped`` only for these lanes, never for the repository-wide checks.

Prints ``name=true|false`` lines in the format ``$GITHUB_OUTPUT`` expects.
Standard library only.
"""

from __future__ import annotations

import sys
from pathlib import Path

LANES = {
    # Rust: a root manifest, package or workspace (items B and D of the ledger).
    "cargo": ["Cargo.toml"],
    # Sanitizer-instrumented parser smoke tests in the separate fuzz workspace.
    "fuzz": ["fuzz/Cargo.toml"],
    # Go control plane module (ADR-0001 / amended D6).
    "controller": ["controller/go.mod"],
    # Python reference gateway, the differential oracle (PR 2).
    "reference": ["reference/tests", "tests/fixtures/contracts/symbiote-tool-pins"],
    # Cross-tool contract fixtures and their replay script (item C).
    "contracts": ["tests/fixtures/contracts", "tests/check_contracts.py"],
    # TypeScript conformance vectors (Grok lane).
    "conformance": ["conformance/package.json"],
    # Pilot deployment and its mandatory API and packet rehearsal.
    "sidecar": ["deploy/sidecar"],
    # Requirements register, component map and evidence (PR 20's traceability).
    "traceability": ["docs/traceability/requirements", "tools/traceability"],
}


def main(argv: list[str]) -> int:
    root = Path(argv[1]) if len(argv) > 1 else Path.cwd()
    for name, markers in LANES.items():
        present = any((root / marker).exists() for marker in markers)
        print(f"has_{name}={'true' if present else 'false'}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
