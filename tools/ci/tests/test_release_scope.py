"""Frozen 1a build ceiling. Regenerating crate-status cannot raise it."""

from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools" / "ci"))
import crate_status  # noqa: E402


# Keep this independent of the generated inventory. Retire packages freely.
# Adding a package, promoting a library, or adding a default binary requires
# an explicit release-scope decision even when the package count stays flat.
LINKED = frozenset("""
    tatarus-advisor-opa
    tatarus-approval
    tatarus-approval-verifier
    tatarus-audit-ledger
    tatarus-behaviour-detector
    tatarus-canon
    tatarus-connector
    tatarus-core
    tatarus-crypto
    tatarus-dispatch-record
    tatarus-edge-auth
    tatarus-engine
    tatarus-engined
    tatarus-envoy
    tatarus-exchange-proof
    tatarus-extproc
    tatarus-extproc-server
    tatarus-federation
    tatarus-idp-events
    tatarus-idp-session
    tatarus-inference
    tatarus-inspectd
    tatarus-inspection
    tatarus-keymanager-pkcs11
    tatarus-mcp
    tatarus-middleware
    tatarus-net
    tatarus-node-state
    tatarus-pap
    tatarus-pep
    tatarus-policy
    tatarus-postgres-replay
    tatarus-receipt-spool
    tatarus-registry
    tatarus-relationship
    tatarus-relationship-openfga
    tatarus-revocation
    tatarus-revocation-api
    tatarus-revocation-state
    tatarus-schema
    tatarus-sidecar
    tatarus-state-store
    tatarus-token
    tatarus-token-api
    tatarus-token-service
    tatarus-tokend
    tatarus-trace
    tatarus-trust
    tatarus-vault
    tatarus-vault-hashicorp
    tatarus-wal
    tatarus-wald
    tatarusctl
""".split())

LIBRARY_ONLY = frozenset("""
    tatarus-agentbom
    tatarus-approval-drill
    tatarus-dataplane-diff
    tatarus-devpki
    tatarus-discovery
    tatarus-egress
    tatarus-envoy-grpc
    tatarus-governance
    tatarus-hook-daemon
    tatarus-legal-hold
    tatarus-memory
    tatarus-memory-guard
    tatarus-middleware-adapter
    tatarus-revocation-global
    tatarus-sandbox-model
    tatarus-sdk
    tatarus-shim
    tatarus-watch-store
""".split())

BINARIES = frozenset("""
    tatarus-approval-verifier
    tatarus-connector
    tatarus-devproxy
    tatarus-engined
    tatarus-extproc-server
    tatarus-hook
    tatarus-inspectd
    tatarus-sidecar
    tatarus-tokend
    tatarus-wald
    tatarusctl
""".split())


class ReleaseScope(unittest.TestCase):
    def test_workspace_stays_within_the_reviewed_ceiling(self):
        crates = crate_status.survey(ROOT)
        self.assertFalse(LINKED & LIBRARY_ONLY)
        self.assertLessEqual(set(crates), LINKED | LIBRARY_ONLY)
        linked = {name for name, data in crates.items() if data["linked_by"]}
        self.assertLessEqual(linked, LINKED)
        self.assertLessEqual({b for c in crates.values() for b in c["binaries"]}, BINARIES)
        for name, info in crates.items():
            self.assertEqual(info["path"], f"crates/{name}")
        self.assertEqual(crate_status.default_members(ROOT), crate_status.shipped_paths(crates))
