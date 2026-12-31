"""Expected ordered argv for every container in a qualified Helm workload.

This mirrors the argument lists in templates/workloads.yaml and tg.roleArgs in
templates/_helpers.tpl. A renewal snapshot must compare the *whole* list: a
check of selected flags alone permits changes to WAL replication and bootstrap.
The qualified image inventory deliberately excludes optional security peers,
the approval verifier and the reconciler; unknown roles fail closed here.
"""

from __future__ import annotations


def _object(value, name: str) -> dict:
    if not isinstance(value, dict):
        raise ValueError(f"{name} must be an object")
    return value


def _text(value, name: str) -> str:
    if not isinstance(value, str) or not value:
        raise ValueError(f"{name} must be nonempty text")
    return value


def _number(value, name: str) -> str:
    if type(value) is not int or value <= 0:
        raise ValueError(f"{name} must be a positive integer")
    return str(value)


def _flag(value, name: str) -> bool:
    if type(value) is not bool:
        raise ValueError(f"{name} must be a boolean")
    return value


def _items(value, name: str) -> list[str]:
    if not isinstance(value, list) or not all(isinstance(item, str) and item for item in value):
        raise ValueError(f"{name} must be a list of nonempty strings")
    return value


def expected(role: str, container: str, values: dict, release: str) -> list[str]:
    """Return exact chart args for a qualified Pod container, or refuse it."""
    values = _object(values, "Helm values")
    release = _text(release, "release")
    if role == "gateway":
        if container == "stage-gateway":
            return ["stage-runtime", "--copy-dir", "/source/gateway:/work/identity",
                    "--copy-dir", "/source/envoy-client:/work/envoy-client"]
        if container == "gateway":
            return ["-c", "/etc/tatarus/envoy.yaml", "--concurrency", "2",
                    "--disable-hot-restart", "--log-level", "warning"]
        raise ValueError("unknown gateway container")

    if role not in ("processor", "connector", "tokend", "revocation",
                    "wal-0", "wal-1", "wal-2"):
        raise ValueError("unknown qualified workload")
    wal = role.startswith("wal-")
    service = "wal" if wal else role
    bootstrap = _object(values.get("bootstrap", {}), "bootstrap")
    adapters_value = values.get("securityAdaptersConfig", "")
    if not isinstance(adapters_value, str):
        raise ValueError("securityAdaptersConfig must be a string")
    armed = bool(adapters_value)
    budget = values.get("revocationJournalBudget", "")
    encrypted = _flag(_object(values.get("securitySidecars", {}), "securitySidecars").get("enabled", False),
                      "securitySidecars.enabled")
    if container == "stage-inputs":
        args = ["stage-runtime", "--copy-dir", "/source/identity:/work/identity",
                "--copy-dir", "/source/config:/work/config"]
        if role != "connector":
            args += ["--mkdir", "0700:/var/lib/tatarus/private"]
        if role == "processor":
            if armed:
                args += ["--mkdir", "0700:/var/lib/tatarus/private/spool",
                         "--mkdir", "0700:/var/lib/tatarus/private/accounting"]
            grant = _object(values.get("grantCounter", {}), "grantCounter")
            grant_mode = grant.get("mode", "")
            if grant_mode not in ("", "dir", "postgres"):
                raise ValueError("unknown grantCounter.mode")
            if grant_mode == "dir":
                args += ["--mkdir", "0700:/var/lib/tatarus/private/grant-counters"]
            args += ["--copy-dir", "/source/envoy-client:/work/envoy-client"]
        if role == "revocation":
            args += ["--mkdir", "0700:/var/lib/tatarus/private/operator"]
            if _flag(bootstrap.get("revocation", False), "bootstrap.revocation"):
                args += ["--bootstrap-journal", "/var/lib/tatarus/private/journal",
                         "--bootstrap-not-after", _number(bootstrap.get("notAfter"), "bootstrap.notAfter")]
        if wal:
            args += ["--mkdir", "0700:/var/lib/tatarus/private/log",
                     "--mkdir", "0700:/var/lib/tatarus/private/guard"]
        if role == "tokend":
            args += ["--copy-dir", "/source/keystore:/work/keystore"]
            desk = _object(_object(values.get("tokend", {}), "tokend").get("approvalDesk", {}),
                           "tokend.approvalDesk")
            if _flag(desk.get("enabled", False), "tokend.approvalDesk.enabled"):
                args += ["--copy-file", "/source/approval-code-master/code-master.key:/work/approval/code-master.key"]
        if role == "connector":
            args += ["--copy-file", "/source/backend/credential:/work/private/credential"]
        return args
    if role == "processor" and armed and encrypted and container != "processor":
        if container == "stage-opa":
            return ["stage-runtime", "--copy-dir", "/source/config:/work/config",
                    "--mkdir", "0750:/run/opa/private"]
        if container == "stage-ledger":
            return ["stage-runtime", "--copy-dir", "/source/config:/work/config",
                    "--copy-dir", "/source/secrets:/work/secrets", "--mkdir", "0750:/run/ledger/private",
                    "--mkdir", "0700:/var/lib/ledger/data/private", "--mkdir", "0700:/var/lib/ledger/head/private"]
        if container == "opa":
            return ["run", "--server", "--skip-version-check", "--addr=unix:///run/opa/private/opa.sock",
                    "--unix-socket-perm=660", "--config-file=/run/tatarus/config/opa.yaml",
                    "/run/tatarus/config/policy.rego"]
        if container == "ledger":
            return ["audit-ledger", "serve", "--config", "/run/tatarus/config/ledger.json"]
        raise ValueError("unknown encrypted audit container")
    if role == "processor" and armed and container == "stage-opa":
        return ["stage-runtime", "--mkdir", "0710:/run/opa/private"]
    if role == "processor" and armed and container == "stage-receipt-ledger":
        return ["stage-runtime",
                "--copy-file", "/source/config/trust-roots.json:/work/config/trust-roots.json",
                "--copy-file", "/source/config/node-chain.json:/work/config/node-chain.json",
                "--mkdir", "0710:/run/receipt-ledger/private",
                "--mkdir", "0700:/var/lib/tatarus/receipt-ledger/private"]
    if role == "processor" and armed and container == "opa":
        return ["run", "--server", "--addr=unix:///run/opa/private/opa.sock",
                "--unix-socket-perm=660", "--skip-version-check", "/run/opa/policy"]
    if role == "processor" and armed and container == "receipt-ledger":
        return ["receipt-ledger", "serve",
                "--socket", "/run/receipt-ledger/private/ledger.sock",
                "--processor-uid", "10011", "--socket-group", "12001",
                "--state-dir", "/var/lib/tatarus/receipt-ledger/private",
                "--trust-roots", "/run/tatarus/config/trust-roots.json",
                "--trust-roots-sha256", _text(values.get("trustRootsSha256"), "trustRootsSha256"),
                "--node-chain", "/run/tatarus/config/node-chain.json",
                "--ledger-identity",
                f"spiffe://{_text(values.get('trustDomain'), 'trustDomain')}/ns/audit/sa/receipt-ledger"]
    if role == "connector" and container == "stage-backend":
        return ["stage-runtime", "--copy-file", "/source/backend/credential:/work/private/credential",
                "--mkdir", "0710:/run/backend/private"]

    if container == "backend" and role == "connector":
        args = ["backend", "--socket", "/run/backend/private/records.sock", "--credential",
                "/run/tatarus/private/credential", "--connector-uid", "10012", "--socket-group",
                "12000", "--state-dir", "/var/lib/tatarus/store", "--require-attribution"]
        if _flag(bootstrap.get("backend", False), "bootstrap.backend"):
            args += ["--bootstrap-seed", "/seed/records.json", "--bootstrap-not-after",
                     _number(bootstrap.get("notAfter"), "bootstrap.notAfter")]
        return args

    if container != service:
        raise ValueError("unknown container for qualified workload")
    config = "/run/tatarus/config"
    identity = "/run/tatarus/identity"
    identities = _object(values.get("identities"), "identities")
    if role == "processor":
        access = _object(values.get("walAccess"), "walAccess")
        args = [
            "serve", "--listen", "0.0.0.0:9443",
            "--certificate-chain", f"{identity}/tls.crt", "--private-key", f"{identity}/tls.key",
            "--envoy-client-certificate-chain", "/run/tatarus/envoy-client/tls.crt",
            "--envoy-client-private-key", "/run/tatarus/envoy-client/tls.key",
            "--trust-bundle", f"{identity}/ca.crt",
            "--trust-domain", _text(values.get("trustDomain"), "trustDomain"),
            "--envoy", _text(identities.get("gateway"), "identities.gateway"),
            "--issuer", _text(values.get("issuer"), "issuer"),
            "--token-service", _text(identities.get("tokenService"), "identities.tokenService"),
            "--token-service-address", f"{release}-tokend:8443",
            "--trust-roots", f"{config}/trust-roots.json",
            "--trust-roots-sha256", _text(values.get("trustRootsSha256"), "trustRootsSha256"),
            "--registry", f"{config}/registry.json",
            "--working-certificates", f"{config}/working-certificates.json",
            "--policy-bundle", f"{config}/policy-bundle.json",
            "--state-dir", "/var/lib/tatarus/private",
            "--revocation-authority", f"{release}-revocation:8443",
            "--revocation-authority-id", _text(identities.get("revocation"), "identities.revocation"),
            "--revocation-cluster", _text(values.get("revocationCluster"), "revocationCluster"),
            "--revocation-entry-key", f"{config}/entry.pub",
            "--revocation-freshness-key", f"{config}/freshness.pub",
        ]
        pkcs11 = values.get("processorWalPkcs11Config", "")
        if pkcs11:
            args += ["--node-pkcs11", f"{config}/{_text(pkcs11, 'processorWalPkcs11Config')}"]
        else:
            args += ["--node-key", f"{identity}/node.key"]
        args += ["--node-chain", f"{config}/node-chain.json", "--message-timeout-ms", "5000",
                 "--wal-deadline-ms", "500", "--inventory-deadline-ms", "1000",
                 "--exchange-deadline-ms", "1000", "--wal-quorum", "2",
                 "--wal-access-version", _number(access.get("version"), "walAccess.version"),
                 "--wal-access-sha256", _text(access.get("sha256"), "walAccess.sha256")]
        if _flag(values.get("refreshWorkingCertificates", False), "refreshWorkingCertificates"):
            args.append("--refresh-working-certificates")
        adapters = values.get("securityAdaptersConfig", "")
        if adapters:
            args += ["--security-adapters", f"{config}/{_text(adapters, 'securityAdaptersConfig')}"]
            args += ["--accounting-dir", "/var/lib/tatarus/private/accounting"]
        else:
            args.append("--evaluation-adapters")
            if _flag(values.get("testEnvironmentPublicationCheck", False),
                     "testEnvironmentPublicationCheck"):
                args.append("--test-environment-publication-check")
        if budget:
            args += ["--revocation-journal-budget", f"{config}/{_text(budget, 'revocationJournalBudget')}"]
        grant = _object(values.get("grantCounter", {}), "grantCounter")
        grant_mode = grant.get("mode", "")
        if grant_mode not in ("", "dir", "postgres"):
            raise ValueError("unknown grantCounter.mode")
        if grant_mode == "dir":
            args += ["--grant-counter-dir", "/var/lib/tatarus/private/grant-counters"]
        elif grant_mode == "postgres":
            args += ["--grant-counter-postgres",
                     f"{config}/{_text(grant.get('postgresConfig'), 'grantCounter.postgresConfig')}"]
        authority = _object(_object(values.get("processor", {}), "processor").get("writeAuthority", {}),
                            "processor.writeAuthority")
        if _flag(authority.get("enabled", False), "processor.writeAuthority.enabled"):
            desk = _object(_object(values.get("tokend", {}), "tokend").get("approvalDesk", {}),
                           "tokend.approvalDesk")
            args += ["--write-authority-listen",
                     f"0.0.0.0:{_number(authority.get('port', 9444), 'processor.writeAuthority.port')}",
                     "--approval-desk-address", f"{release}-tokend:{_number(desk.get('port', 8444), 'tokend.approvalDesk.port')}",
                     "--approval-origin", _text(authority.get("approvalOrigin"), "processor.writeAuthority.approvalOrigin"),
                     "--approval-rp-id", _text(authority.get("approvalRpId"), "processor.writeAuthority.approvalRpId")]
            for caller in _items(authority.get("taskGrantSpiffeIds", []), "taskGrantSpiffeIds"):
                args += ["--task-grant-caller", caller]
            for caller in _items(authority.get("writeCeremonySpiffeIds", []), "writeCeremonySpiffeIds"):
                args += ["--write-ceremony-caller", caller]
        for number, spiffe_id in enumerate(_items(identities.get("wal"), "identities.wal")):
            args += ["--wal-replica", f"{release}-wal-{number}:8443={spiffe_id}"]
        return args

    if role == "connector":
        args = ["serve", "--listen", "0.0.0.0:8443",
                "--certificate-chain", f"{identity}/tls.crt", "--private-key", f"{identity}/tls.key",
                "--trust-bundle", f"{identity}/ca.crt",
                "--trust-domain", _text(values.get("trustDomain"), "trustDomain"),
                "--resource", _text(values.get("resource"), "resource"),
                "--issuer", _text(values.get("issuer"), "issuer"),
                "--token-service", _text(identities.get("tokenService"), "identities.tokenService"),
                "--trust-roots", f"{config}/trust-roots.json",
                "--trust-roots-sha256", _text(values.get("trustRootsSha256"), "trustRootsSha256"),
                "--entry-catalog", f"{config}/catalog.json",
                "--decision-versions", f"{config}/versions.json",
                "--working-certificates", f"{config}/working-certificates.json",
                "--backend-socket", "/run/backend/private/records.sock",
                "--backend-credential", "/run/tatarus/private/credential", "--backend-uid", "10013"]
        if _flag(values.get("testEnvironmentDelegationCheck", False), "testEnvironmentDelegationCheck"):
            args.append("--test-environment-delegation-check")
        if _flag(values.get("refreshWorkingCertificates", False), "refreshWorkingCertificates"):
            args += ["--token-service-address", f"{release}-tokend:8443"]
        return args

    if role == "tokend":
        args = ["serve", "--config", f"{config}/tokend.json", "--expected-token-port", "8443"]
        desk = _object(_object(values.get("tokend", {}), "tokend").get("approvalDesk", {}),
                       "tokend.approvalDesk")
        if _flag(desk.get("enabled", False), "tokend.approvalDesk.enabled"):
            args += ["--expected-desk-port", _number(desk.get("port", 8444), "tokend.approvalDesk.port")]
        return args

    if role == "revocation":
        args = ["serve", "--dir", "/var/lib/tatarus/private/operator", "--journal",
                "/var/lib/tatarus/private/journal", "--cluster",
                _text(values.get("revocationCluster"), "revocationCluster"),
                "--key", f"{identity}/entry.key", "--freshness-key", f"{identity}/freshness.key",
                "--network-config", f"{config}/network.json"]
        if budget:
            args += ["--journal-budget", f"{config}/{_text(budget, 'revocationJournalBudget')}"]
        if _flag(values.get("revocationDrillTiming", False), "revocationDrillTiming"):
            args.append("--drill-timing")
        return args

    if wal:
        return ["serve", "--config", f"{config}/wal.json"]
    raise ValueError("unknown container for qualified workload")
