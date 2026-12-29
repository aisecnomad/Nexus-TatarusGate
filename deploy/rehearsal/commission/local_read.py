"""Exercise the packaged services on one Linux host with disposable workload identities."""

import base64
from contextlib import ExitStack
import hashlib
import http.client
import json
import os
from pathlib import Path
import secrets
import socket
import ssl
import subprocess
import tempfile
import time
from types import SimpleNamespace
import uuid

import kind_read
import read_smoke

LOOPBACK = "127.0.0.1"
SAMPLES = 100
TEMPLATE = kind_read.REPO / "deploy/helm/tatarusgate/files/envoy.yaml"
ENV = {"PATH": "/usr/bin:/bin", "TOKIO_WORKER_THREADS": "2"}
ROLES = {**{wal: "tatarus-wald" for wal in kind_read.WALS}, "revocation": "tatarusctl",
         "processor": "tatarus-extproc-server", "tokend": "tatarus-tokend",
         "connector": "tatarus-connector", "backend": "tatarus-connector", "gateway": "envoy"}


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def bootstrap(identities, ports, ids):
    """Use the chart's buffered route, but replace service DNS and mounted paths locally."""
    import yaml

    listener, peers = TEMPLATE.read_text().split("{{- range $peer :=")
    listener = listener.replace("{{ .Values.identities.agent | quote }}", json.dumps(ids["agent"]))
    listener = listener.replace("{{ .Values.route | quote }}", '"records-v1"')
    template, end = peers.split("\n", 1)[1].split("{{- end }}")
    if end.strip():
        raise ValueError("unexpected Envoy template suffix")
    for name, role, key in (("gate", "processor", "identity"), ("records", "connector", "envoy-client")):
        cluster = template
        for token, value in (("name", name), ("kind", "STATIC"), ("key", key),
                             ("id | quote", json.dumps(ids[role])), ("host | quote", LOOPBACK),
                             ("port", str(ports[role]))):
            cluster = cluster.replace("{{ $peer." + token + " }}", value)
        listener += cluster
    if "{{" in listener:
        raise ValueError("unsupported Envoy template")
    # Resolve filenames as data, so a directory name cannot alter YAML structure.
    config = yaml.safe_load(listener)
    resources = config["static_resources"]
    gateway, = resources["listeners"]
    gateway["address"]["socket_address"] = {"address": LOOPBACK, "port_value": ports["gateway"]}
    contexts = [gateway["filter_chains"][0], *resources["clusters"]]
    for context in contexts:
        tls = context["transport_socket"]["typed_config"]["common_tls_context"]
        cert, = tls["tls_certificates"]
        for item in (cert["certificate_chain"], cert["private_key"], tls["validation_context"]["trusted_ca"]):
            directory, path = Path(item["filename"]).relative_to("/run/tatarus").parts
            role = "gateway" if directory == "identity" else directory
            item["filename"] = str(identities / role / path)
    return config


def stop(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)


def wait_for(process, role, port, backend):
    until = time.monotonic() + 20
    while time.monotonic() < until:
        if process.poll() is not None:
            raise ValueError(f"{role} stopped during startup (exit {process.returncode})")
        if role == "backend":
            if backend.is_socket():
                return
        else:
            try:
                with socket.create_connection((LOOPBACK, port), timeout=0.5):
                    return
            except OSError:
                pass
        time.sleep(0.05)
    raise ValueError(f"{role} did not start")


def backend_read(path, credential=None):
    """The operator's direct baseline. Neither the agent nor Envoy gets the credential."""
    with socket.socket(socket.AF_UNIX) as client:
        client.settimeout(5)
        client.connect(str(path))
        header = "" if credential is None else f"Authorization: Bearer {credential}\r\n"
        client.sendall(f"GET /records/sample-1 HTTP/1.1\r\nHost: localhost\r\n{header}\r\n".encode())
        with http.client.HTTPResponse(client) as reply:
            reply.begin()
            data = reply.read(65537)
            if len(data) > 65536:
                raise ValueError("oversized local backend reply")
            return reply.status, json.loads(data) if data else None


def refusal(payload, reason, stage):
    info = json.loads(payload)["error"]["data"]
    if info.get("reason") != reason or info.get("stage") != stage:
        raise ValueError("unexpected refusal on local route")
    return {"reason": reason, "stage": stage}


def observe_root(authorization, agent_uid, binding):
    """Observe the mTLS endpoint's reply. The gateway separately verifies the submitted JWS."""
    if not authorization.startswith("Bearer "):
        raise ValueError("expected bearer token")
    header, encoded, signature = authorization.removeprefix("Bearer ").split(".")
    if not header or not signature:
        raise ValueError("incomplete signed root")
    data = json.loads(base64.b64decode(encoded + "=" * (-len(encoded) % 4), altchars=b"-_", validate=True))
    if (data["iss"] != "https://tokens.dev.example" or data["aud"] != "https://refund-agent.internal/a2a"
            or data["scope"] != "a2a:invoke" or data["pod_uid"] != agent_uid
            or data["sub"] != "spiffe://drill.example/ns/finance/sa/scheduler"
            or not isinstance(data["txn"], str) or not data["txn"]
            or any(type(data[k]) is not int for k in ("iat", "exp", "hops_left"))
            or data["cnf"] != {"x5t#S256": binding} or data["hops_left"] != 2
            or not 0 < data["exp"] - data["iat"] <= 60 or "act" in data):
        raise ValueError("unexpected root authority")
    return data["txn"]


def exercise(root, ports, processes, agent_uid, record, restart):
    endpoint = SimpleNamespace(gateway_host=LOOPBACK, gateway_port=ports["gateway"],
                               token_host=LOOPBACK, token_port=ports["tokend"], pod_uid=agent_uid)
    agent, edge = (root / "identities" / name for name in ("agent", "edge"))
    gateway = (LOOPBACK, ports["gateway"], agent, read_smoke.GATEWAY, "/mcp")
    credential = (root / "credential").read_text()
    backend = root / "records.sock"
    denials = [backend_read(backend, value)[0] for value in (None, secrets.token_hex(32))]
    if denials != [401, 401]:
        raise ValueError("backend accepted an unauthenticated request")

    leaf = ssl.PEM_cert_to_DER_cert((agent / "tls.crt").read_text())
    binding = base64.urlsafe_b64encode(hashlib.sha256(leaf).digest()).decode("ascii").rstrip("=")
    roots = set()

    def headers():
        result = read_smoke.mint_headers(endpoint, agent, edge)
        txn = observe_root(result["authorization"], agent_uid, binding)
        if txn in roots:
            raise ValueError("repeated root transaction")
        roots.add(txn)
        return result

    session = read_smoke.open_session(endpoint, agent, headers())
    call = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "get_record", "arguments": {"record_id": record["id"]}}}
    unauthorized = {**call, "params": {"name": "annotate_record",
                                        "arguments": {"record_id": record["id"], "note": "ungranted",
                                                      "idempotency_key": "local-denied-1"}}}
    refused, reply, _ = read_smoke.exchange(*gateway, unauthorized, {**session, **headers()})
    if refused != 403 or backend_read(backend, credential) != (200, record):
        raise ValueError(f"expected an ungranted write denial and no effect (HTTP {refused})")
    write = refusal(reply, "tool_unavailable", "gate4")
    ready = {**session, **headers()}
    for wal in kind_read.WALS[1:]:
        if processes[wal].poll() is not None:
            raise ValueError("WAL stopped before quorum loss")
        stop(processes.pop(wal))
    call["id"] += 1
    wal_status, payload, _ = read_smoke.exchange(*gateway, call, ready)
    loss = refusal(payload, "record_unavailable", "gate7")
    if wal_status != 503:
        raise ValueError(f"quorum loss returned HTTP {wal_status}")
    for wal in kind_read.WALS[1:]:
        restart(wal, "serve", "--config", root / "inputs/configs" / wal / "wal.json")
    measurements = {}
    for condition, expected in (("healthy", 200), ("connector_offline", 503)):
        if condition == "connector_offline":
            if processes["connector"].poll() is not None:
                raise ValueError("connector stopped before the outage")
            stop(processes.pop("connector"))
        direct, governed = [], []
        for index in range(SAMPLES):
            call["id"] += 1
            auth = {**session, **headers()}
            start = time.monotonic_ns()
            baseline = backend_read(backend, credential)
            direct.append(time.monotonic_ns() - start)
            if baseline != (200, record):
                raise ValueError("direct read failed or record changed")
            start = time.monotonic_ns()
            status, raw, _ = read_smoke.exchange(*gateway, call, auth)
            governed.append(time.monotonic_ns() - start)
            if status != expected:
                raise ValueError(f"{condition} read {index + 1} returned HTTP {status}")
            if status == 200:
                reply = json.loads(raw)
                result = reply["result"]
                if (reply["id"] != call["id"] or result.get("isError", False) is not False
                        or result["structuredContent"] != record):
                    raise ValueError("gateway response does not match the seeded record")
            else:
                outage = refusal(raw, "dependency_unavailable", "gate4")
        if any(process.poll() is not None for process in processes.values()):
            raise ValueError("unexpected service exit during local measurement")
        measurements[condition] = {"http_status": expected, "backend_ns": direct, "route_ns": governed}
    measurements["connector_offline"]["refusal"] = outage
    return {"roots_checked": len(roots),
            "wal_quorum_loss": {"http_status": wal_status, **loss}, "backend_denials": denials,
            "ungranted_write": {"http_status": refused, **write}, "runs": measurements}


def configure(root, ports, role, filename):
    """Translate only the service's own generated, unsigned runtime configuration."""
    conf = root / "inputs/configs" / role
    state = root / "private" / role
    path = conf / filename
    config = json.loads(path.read_text())
    config["bind"] = f"{LOOPBACK}:{ports[role]}"
    names = {f"{kind_read.RELEASE}-{r}": r for r in (*kind_read.WALS, "revocation")}
    locations = {"/run/tatarus/identity": root / "identities" / role, "/run/tatarus/config": conf,
                 "/var/lib/tatarus/private": state, "/run/tatarus/keystore": root / "inputs/secrets/tokend-keystore"}

    def local(value):
        if isinstance(value, dict):
            mapped = {k: local(v) for k, v in value.items()}
            if "host" in value:
                if value["host"] not in names:
                    raise ValueError("unexpected service host")
                mapped.update(host=LOOPBACK, port=ports[names[value["host"]]])
            return mapped
        if isinstance(value, list):
            return list(map(local, value))
        if isinstance(value, str) and value.startswith("/"):
            if ".." in Path(value).parts:
                raise ValueError("unexpected runtime path")
            if value == "/run/tatarus/identity/node.key":
                return str(root / "inputs/secrets/tokend/node.key")
            for prefix, directory in locations.items():
                if value == prefix or value.startswith(prefix + "/"):
                    return str(directory / Path(value).relative_to(prefix))
            raise ValueError("unexpected runtime path")
        return value

    path.write_text(json.dumps(local(config)))
    return path


def capture(binaries, fixture, envoy):
    """Start separate services, run every observation and tear down even on refusal."""
    with tempfile.TemporaryDirectory() as temporary, ExitStack() as cleanup:
        root = Path(temporary).resolve()
        reservations = {}
        for role in kind_read.ROLES:
            sock = cleanup.enter_context(socket.socket())
            sock.bind((LOOPBACK, 0))
            reservations[role] = sock
        ports = {name: sock.getsockname()[1] for name, sock in reservations.items()}
        addresses = {role: f"{LOOPBACK}:{port}" for role, port in ports.items()}
        release = kind_read.RELEASE
        env = {**ENV, "FIXTURE_OUTPUT": str(root), "FIXTURE_RELEASE": release,
               "FIXTURE_CONNECTOR_PORT": str(ports["connector"]),
               "FIXTURE_CONNECTOR_SHA256": sha(binaries / "tatarus-connector"),
               "FIXTURE_CLIENT_SHA256": sha(Path(read_smoke.__file__))}
        subprocess.run([fixture, "generate-local"], env=env, check=True, timeout=60)
        # Synthetic instance IDs for test SVIDs only. No Kubernetes inventory is produced.
        workloads = [kind_read.CHECKER, release + "-gateway",
                     *(release + "-" + role + "-0" for role in kind_read.STATEFUL_ROLES)]
        uids = {name: str(uuid.uuid4()) for name in workloads}
        (root / "uids.json").write_text(json.dumps(uids))
        subprocess.run([fixture, "issue"], env={**env, "FIXTURE_POD_UIDS": str(root / "uids.json")},
                       check=True, timeout=30)
        config, keys, identities = root / "inputs/configs", root / "inputs/secrets", root / "identities"
        pin = (root / "trust-root-sha256.txt").read_text().strip()
        access = (root / "wal-access-sha256.txt").read_text().strip()
        settings = kind_read.values(None, None, pin, access)
        ids = settings["identities"]
        state = root / "private"
        for role in kind_read.STATEFUL_ROLES:
            (state / role).mkdir(mode=0o700)
        processes = {}

        def start(role, *args):
            executable = envoy if role == "gateway" else binaries / ROLES[role]
            if role in reservations:
                reservations[role].close()
            proc = subprocess.Popen([executable, *args], cwd=root, env=ENV, stdin=subprocess.DEVNULL,
                                    stdout=subprocess.DEVNULL)
            cleanup.callback(stop, proc)
            processes[role] = proc
            wait_for(proc, role, ports.get(role), root / "records.sock")

        deadline = str(int(time.time() + 600) * 1000)
        rev = state / "revocation"
        (rev / "operator").mkdir(mode=0o700)
        subprocess.run([binaries / "tatarusctl", "stage-runtime", "--bootstrap-journal", rev / "journal",
                        "--bootstrap-not-after", deadline], env=ENV, check=True, timeout=15)
        start("revocation", "serve", "--dir", rev / "operator", "--journal", rev / "journal",
              "--cluster", settings["revocationCluster"], "--key", keys / "revocation/entry.key",
              "--freshness-key", keys / "revocation/freshness.key", "--network-config",
              configure(root, ports, "revocation", "network.json"))
        for wal in kind_read.WALS:
            for directory in ("log", "guard"):
                (state / wal / directory).mkdir(mode=0o700)
            start(wal, "serve", "--config", configure(root, ports, wal, "wal.json"))
        start("tokend", "serve", "--config", configure(root, ports, "tokend", "tokend.json"))
        token = (LOOPBACK, ports["tokend"], identities / "edge", read_smoke.TOKEN_SERVICE)
        status, published = read_smoke.request(*token, "/v1/token/keys")
        if status != 200 or not published.get("certificates"):
            raise ValueError("working certificate retrieval failed")
        for role in ("connector", "processor"):
            (config / role / "working-certificates.json").write_text(json.dumps(published["certificates"]))
        record = {"id": "sample-1", "body": secrets.token_hex(32), "notes": []}
        (root / "credential").write_text(secrets.token_hex(32))
        (root / "credential").chmod(0o600)
        (root / "seed.json").write_text(json.dumps([record]))
        start("backend", "backend", "--socket", root / "records.sock", "--credential", root / "credential",
              "--state-dir", state / "store", "--bootstrap-seed", root / "seed.json",
              "--bootstrap-not-after", deadline)

        def common(role):
            cert, directory = identities / role, config / role
            return ["serve", "--listen", addresses[role], "--certificate-chain", cert / "tls.crt",
                    "--private-key", cert / "tls.key", "--trust-bundle", cert / "ca.crt",
                    "--trust-domain", settings["trustDomain"], "--issuer", settings["issuer"],
                    "--trust-roots", directory / "trust-roots.json", "--trust-roots-sha256", pin,
                    "--token-service", ids["tokenService"], "--token-service-address", addresses["tokend"],
                    "--working-certificates", directory / "working-certificates.json"]

        start("connector", *common("connector"), "--resource", settings["resource"],
              "--entry-catalog", config / "connector/catalog.json",
              "--decision-versions", config / "connector/versions.json",
              "--backend-socket", root / "records.sock", "--backend-credential", root / "credential")
        c = config / "processor"
        replicas = [arg for i, wal in enumerate(kind_read.WALS)
                    for arg in ("--wal-replica", addresses[wal] + "=" + ids["wal"][i])]
        start("processor", *common("processor"), "--envoy", ids["gateway"],
              "--envoy-client-certificate-chain", identities / "envoy-client/tls.crt",
              "--envoy-client-private-key", identities / "envoy-client/tls.key",
              "--registry", c / "registry.json", "--policy-bundle", c / "policy-bundle.json",
              "--state-dir", state / "processor", "--revocation-authority", addresses["revocation"],
              "--revocation-authority-id", ids["revocation"], "--revocation-cluster", settings["revocationCluster"],
              "--revocation-entry-key", c / "entry.pub", "--revocation-freshness-key", c / "freshness.pub",
              "--node-key", keys / "processor/node.key", "--node-chain", c / "node-chain.json",
              "--message-timeout-ms", "5000", "--wal-deadline-ms", "2000", "--inventory-deadline-ms", "1000",
              "--exchange-deadline-ms", "2000", "--wal-quorum", "2", "--wal-access-version", "1",
              "--wal-access-sha256", access, "--evaluation-adapters", *replicas)
        bootstrap_path = root / "envoy.json"
        bootstrap_path.write_text(json.dumps(bootstrap(identities, ports, ids)))
        start("gateway", "-c", bootstrap_path, "--concurrency", "2", "--disable-hot-restart", "--log-level", "error")
        until = time.monotonic() + 45
        while True:
            health, data = read_smoke.request(*token, "/v1/token/health")
            if health == 200 and data.get("revocation_current") is True and data.get("catalog_version") == 1:
                break
            if time.monotonic() >= until:
                raise ValueError("Token Service is not ready")
            time.sleep(0.2)
        observations = exercise(root, ports, processes, uids[kind_read.CHECKER], record, start)
        # Reopen the logs only after all writers and servers have exited.
        cleanup.close()
        wal = json.loads(subprocess.check_output(
            [fixture, "verify-local-wal"], cwd=root, timeout=120,
            env={**ENV, "FIXTURE_OUTPUT": str(root), "FIXTURE_ROOT_SHA256": pin,
                 "FIXTURE_READS": str(SAMPLES)}))
        return {"roles": ROLES, "trust_root_sha256": pin, "wal_access_sha256": access,
                "signed_policy_sha256": sha(c / "policy-bundle.json"), "registry_sha256": sha(c / "registry.json"),
                "envoy_config_sha256": sha(bootstrap_path), "fixture_sha256": sha(fixture),
                "wal": wal, **observations}
