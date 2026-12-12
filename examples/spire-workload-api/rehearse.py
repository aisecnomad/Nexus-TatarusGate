"""Verify the native credential source against a disposable SPIRE server and agent."""

import argparse
import contextlib
import hashlib
import json
import os
from pathlib import Path
import re
import select
import shutil
import signal
import socket
import subprocess
import sys
import tarfile
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import revocation_latency as latency


DOMAIN = "spire-rehearsal.test"
AGENT = f"spiffe://{DOMAIN}/rehearsal/node"
VERSION = "1.16.0"
ARCHIVE_SHA256 = "7bcf5e167151a1fc58293768462b44e155ba8784214582aefa6adf18c633d1d5"


# What a failure may print goes to a public CI log. The credentials here are disposable, and
# the habit of printing them is not one to keep, so everything shaped like one is masked:
# a compact JWT, a run of hexadecimal (an identifier or a join token) together with whatever
# base64 follows it, and a run of base64 (key or certificate material) that mixes upper case,
# lower case and digits. A path is what makes the log worth reading, so a run that starts
# with "/" is read one segment at a time: a segment is masked only if it is shaped like a
# credential itself.
JWT_LIKE = r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*"
CREDENTIAL_LIKE = re.compile(
    rf"(?P<jwt>{JWT_LIKE})"
    r"|(?P<path>(?:/[A-Za-z0-9._+=-]+)+/?)"
    r"|(?P<hex>[A-Fa-f0-9-]{24,}[A-Za-z0-9+/_-]*={0,2})"
    r"|(?P<base64>[A-Za-z0-9+/_-]{32,}={0,2})")
HEX_RUN = re.compile(r"[A-Fa-f0-9-]{24,}")
CREDENTIAL_WORDS = ("token", "private", "secret", "password", "bearer")


def _mixed(text):
    return (any(c.isupper() for c in text) and any(c.islower() for c in text)
            and any(c.isdigit() for c in text))


def _hex_run(text):
    # At least sixteen hexadecimal digits: a line of dashes is not an identifier.
    return any(sum(c != "-" for c in run) >= 16 for run in HEX_RUN.findall(text))


def _segment(segment):
    if re.search(JWT_LIKE, segment) or _hex_run(segment) or (len(segment) >= 20 and _mixed(segment)):
        return "<redacted>"
    return segment


def redact(text):
    def mask(match):
        run = match[0]
        if match["path"]:
            return "/".join(_segment(segment) for segment in run.split("/"))
        if match["hex"] and not _hex_run(run):
            return run
        if match["base64"] and not _mixed(run):
            return run
        return "<redacted>"
    return CREDENTIAL_LIKE.sub(mask, text)


def _cause(error, limit=200):
    # Why evidence was refused, for the same public log. Part of what an exception says can
    # come from the collector's output, so it is masked like any other line and then held to
    # one bounded line: with no line break or other unprintable character left in it, nothing
    # it says starts a log line of its own, where a command such as ::error:: would be read.
    detail = "".join(c if c.isprintable() else " " for c in redact(str(error))).strip()
    # The runner also reads its older ##[command] form, and that one anywhere in a line.
    detail = detail.replace("##[", "## [")
    if len(detail) > limit:
        detail = detail[:limit] + " [truncated]"
    return f"{type(error).__name__}: {detail}" if detail else type(error).__name__


def log_tail(text, lines=8):
    """The last `lines` lines of a log that may be printed: none that names a credential,
    and nothing in the others that is shaped like one."""
    kept = [line for line in text.splitlines()
            if not any(word in line.lower() for word in CREDENTIAL_WORDS)]
    return [redact(line) for line in kept[-lines:]]


def run(args, timeout=5):
    result = subprocess.run(args, text=True, capture_output=True, timeout=timeout)
    if result.returncode:
        # Masked before it is cut: a credential cut at the limit could leave a remainder too
        # short to be recognised.
        # A drill that exits 1 puts the cause on stdout and leaves stderr empty.
        # Print both, or the CI line is "python3 -B failed:" with no reason.
        reason = redact(result.stderr).strip()
        if not reason:
            reason = redact(result.stdout).strip()
        if not reason:
            reason = f"exit {result.returncode} with no output"
        raise RuntimeError(f"{Path(args[0]).name} {args[1]} failed: {reason[:600]}")
    return result.stdout


def wait_for(test, name, seconds=20):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        value = test()
        if value:
            return value
        time.sleep(.1)
    raise RuntimeError(f"{name} did not become ready")


@contextlib.contextmanager
def process(args, log):
    with log.open("w") as target:
        child = subprocess.Popen(args, stdout=target, stderr=target)
        try:
            yield child
        finally:
            if child.poll() is None:
                child.terminate()
                try:
                    child.wait(5)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait()


def read_until(child, line, seconds):
    end = time.monotonic() + seconds
    stream = child.stdout
    buffer = b""
    while time.monotonic() < end:
        if not select.select([stream], [], [], max(0, end - time.monotonic()))[0]:
            break
        data = os.read(stream.fileno(), 4096)
        if not data:
            break
        buffer += data
        if line in buffer:
            return
    raise RuntimeError(
        f"the Rust lifecycle test did not report {line.decode()}\n" + buffer.decode(errors="replace"))


def wait_for_identities(agent, workload_socket, identities):
    expected = set(identities)

    def issued():
        result = subprocess.run([agent, "api", "fetch", "x509", "-socketPath", workload_socket,
                                 "-output", "pretty", "-timeout", "1s"],
                                text=True, capture_output=True, timeout=3)
        if result.returncode:
            return False
        present = {line.removeprefix("SPIFFE ID:").strip() for line in result.stdout.splitlines()
                   if line.startswith("SPIFFE ID:")}
        return expected <= present

    wait_for(issued, "all registered SPIRE workload identities", seconds=30)


def rehearse_revocation(server, agent, private_socket, workload_socket, parent, binary, fixture):
    readers, rounds = 2, 3
    identities = []
    for role in ["authority", *(f"reader-{index}" for index in range(readers))]:
        identity = f"spiffe://{DOMAIN}/ns/rehearsal/sa/{role}"
        run([server, "entry", "create", "-socketPath", private_socket,
             "-parentID", parent, "-selector", f"unix:uid:{os.getuid()}",
             "-spiffeID", identity, "-entryID", f"rehearsal-{role}",
             "-dns", f"{role}.pod.tatarusgate.internal", "-x509SVIDTTL", "60"])
        identities.append(identity)
    wait_for_identities(agent, workload_socket, identities)
    with tempfile.TemporaryDirectory(prefix="spire-drill-") as temporary:
        directory = Path(temporary)
        evidence = directory / "rounds.jsonl"
        try:
            pins = latency.stage_programs(directory, binary, fixture)
            if not pins:
                raise RuntimeError("missing revocation executable")
            started_ms = time.time_ns() // 1_000_000
            earliest_commit_ns = time.monotonic_ns()
            output = run([
                sys.executable, "-B", Path(latency.__file__), directory / "tatarusctl",
                "--gateways", str(readers), "--rounds", str(rounds), "--interval", "0",
                "--tls-fixture", directory / "revocation_fixture",
                "--binary-sha256", pins["tatarusctl"], "--fixture-sha256", pins["revocation_fixture"],
                "--fixture-workload-api", workload_socket, DOMAIN, "--evidence", evidence,
            ], timeout=45)
            finished_ns = time.monotonic_ns()
            finished_ms = time.time_ns() // 1_000_000
            with latency.evidence_file(evidence, readonly=True) as history:
                if os.fstat(history.fileno()).st_size > rounds * latency.MAX_EVIDENCE_LINE:
                    raise ValueError("oversized rehearsal history")
                if sum(1 for _ in history) != rounds:
                    raise ValueError("unexpected rehearsal record count")
                history.seek(0)
                rows = latency.load_evidence(history, finished_ms, latency.MTLS_SCHEMA, readers)
            if len(rows) != rounds or any(row.get("binaries") != pins for row in rows):
                raise ValueError("wrong number of rounds or different executable")
            summary = latency.summarize(rows)
            printed = output.splitlines()
            if (len(printed) != rounds or not summary["meets_local_target"]
                    or summary["outcomes"]["denied"] != readers * rounds):
                raise ValueError("incomplete or slow rehearsal")
            # The generic replay accepts a 30-day history. Here all rounds run
            # sequentially on this host within one collector invocation.
            for i, line in enumerate(printed):
                row = rows[i]
                last_denial_ns = max(g["denied_monotonic_ns"] for g in row["gateways"])
                if (row["unix_ms"] < started_ms or row["committed_monotonic_ns"] < earliest_commit_ns
                        or last_denial_ns > finished_ns):
                    raise ValueError("observation outside live rehearsal or overlapping rounds")
                earliest_commit_ns = last_denial_ns
                result = json.loads(line, object_pairs_hook=latency.unique_members)
                observed = [result["sample"], result["rolling"]]
                replayed = [rows[i], latency.summarize(rows[:i + 1])]
                if json.dumps(observed, sort_keys=True) != json.dumps(replayed, sort_keys=True):
                    raise ValueError("revocation observations and summary disagree")
        except (OSError, KeyError, TypeError, ValueError, RecursionError) as error:
            raise RuntimeError(f"invalid SPIRE revocation drill evidence ({_cause(error)})") from error
    # Export only the recomputed result, public build digests and per-reader
    # durations. Never transfer arbitrary values from the collector's output.
    return {"rounds": rounds, "readers": readers, "binaries": pins,
            "signed_denials": summary["outcomes"]["denied"], "p99_ns": summary["p99_ns"],
            "latencies_ns": [[g["latency_ns"] for g in sorted(row["gateways"], key=lambda g: g["gateway"])]
                             for row in rows]}


def rehearse_expiry(server, agent, agent_process, private_socket, workload_socket, parent, test, env):
    identities = []
    for role, ttl in [("outage-server", "40"), ("outage-client", "120")]:
        identity = f"spiffe://{DOMAIN}/workload/{role}"
        run([server, "entry", "create", "-socketPath", private_socket,
             "-parentID", parent, "-selector", f"unix:uid:{os.getuid()}",
             "-spiffeID", identity, "-entryID", f"rehearsal-{role}", "-x509SVIDTTL", ttl])
        identities.append(identity)
    wait_for_identities(agent, workload_socket, identities)
    args = [test, "live_spire_outage_stops_serving_at_expiry_and_recovers_after_renewal",
            "--exact", "--ignored", "--nocapture", "--color", "never"]
    with subprocess.Popen(args, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT) as child:
        try:
            read_until(child, b"SPIRE_OUTAGE_READY", 20)
            agent_process.send_signal(signal.SIGSTOP)
            try:
                wait_for(lambda: os.waitid(os.P_PID, agent_process.pid, os.WSTOPPED | os.WNOHANG),
                         "paused SPIRE agent", seconds=5)
                child.stdin.write(b"\n")
                child.stdin.flush()
                read_until(child, b"SPIRE_EXPIRY_REFUSED", 65)
            finally:
                agent_process.send_signal(signal.SIGCONT)
            result = child.communicate(timeout=40)[0]
            if child.returncode or result.count(b"test result: ok. 1 passed; 0 failed; 0 ignored;") != 1:
                raise RuntimeError(result.decode(errors="replace"))
        finally:
            if child.poll() is None:
                child.kill()
                child.wait()


def rehearse(directory, server, agent, test, cli, fixture):
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    private_socket = directory / "server.sock"
    workload_socket = directory / "workload.sock"
    bundle = directory / "bundle.pem"
    server_config = directory / "server.conf"
    agent_config = directory / "agent.conf"
    join_file = directory / "join-token"
    server_config.write_text(f"""
server {{
    bind_address = "127.0.0.1"
    bind_port = "{port}"
    trust_domain = "{DOMAIN}"
    data_dir = "{directory}/server"
    socket_path = "{private_socket}"
    log_level = "WARN"
    ca_ttl = "24h"
    default_x509_svid_ttl = "1h"
}}
plugins {{
    DataStore "sql" {{
        plugin_data {{
            database_type = "sqlite3"
            connection_string = "{directory}/server/datastore.sqlite3"
        }}
    }}
    KeyManager "disk" {{
        plugin_data {{
            keys_path = "{directory}/server/keys.json"
        }}
    }}
    NodeAttestor "join_token" {{
        plugin_data {{}}
    }}
}}
""")
    # Pin the server bundle before starting the agent. Workload keys reach Rust
    # on the Unix socket; the workstation has no workload credential files.
    agent_config.write_text(f"""
agent {{
    data_dir = "{directory}/agent"
    log_level = "WARN"
    trust_domain = "{DOMAIN}"
    server_address = "127.0.0.1"
    server_port = {port}
    socket_path = "{workload_socket}"
    trust_bundle_path = "{bundle}"
}}
plugins {{
    KeyManager "memory" {{
        plugin_data {{}}
    }}
    NodeAttestor "join_token" {{
        plugin_data {{}}
    }}
    WorkloadAttestor "unix" {{
        plugin_data {{}}
    }}
}}
""")
    for name in ["server", "agent"]:
        (directory / name).mkdir()
    with process([server, "run", "-config", server_config], directory / "server.log"):
        wait_for(private_socket.is_socket, "SPIRE Server")
        bundle.write_text(run([server, "bundle", "show", "-format", "pem", "-socketPath", private_socket]))
        assert "-----BEGIN CERTIFICATE-----" in bundle.read_text()
        generated = run([server, "token", "generate", "-socketPath", private_socket,
                         "-spiffeID", AGENT, "-ttl", "90"])
        token = re.search(r"Token:\s+(\S+)", generated)
        if token is None:
            raise RuntimeError("SPIRE Server returned no join token")
        fd = os.open(join_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as stream:
            stream.write(token[1] + "\n")
        with process([agent, "run", "-config", agent_config, "-joinTokenFile", join_file],
                     directory / "agent.log") as agent_process:
            wait_for(workload_socket.is_socket, "SPIRE Workload API")

            def node_id():
                report = json.loads(run([server, "agent", "list", "-socketPath", private_socket,
                                         "-output", "json"]))
                if not report.get("agents"):
                    return None
                ids = [item.get("id", item.get("spiffe_id")) for item in report["agents"]]
                assert len(ids) == 1
                if isinstance(ids[0], str):
                    return ids[0]
                record = ids[0]
                assert record.get("trust_domain", record.get("trustDomain")) == DOMAIN
                return f"spiffe://{DOMAIN}{record['path']}"

            parent = wait_for(node_id, "attested SPIRE agent")
            join_file.unlink()
            identities = []
            for role in ["server", "client"]:
                identity = f"spiffe://{DOMAIN}/workload/{role}"
                run([server, "entry", "create", "-socketPath", private_socket,
                     "-parentID", parent, "-selector", f"unix:uid:{os.getuid()}",
                     "-spiffeID", identity, "-entryID", f"rehearsal-{role}",
                     "-x509SVIDTTL", "30"])
                identities.append(identity)

            wait_for_identities(agent, workload_socket, identities)
            env = {**os.environ, "TATARUS_SPIRE_SOCKET": str(workload_socket)}
            args = [test, "live_spire_socket_rotates_and_withdraws_the_selected_credential",
                    "--exact", "--ignored", "--nocapture", "--color", "never"]
            with subprocess.Popen(args, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as child:
                try:
                    read_until(child, b"SPIRE_ROTATION_VERIFIED", 65)
                    run([server, "entry", "delete", "-socketPath", private_socket,
                         "-entryID", "rehearsal-server"])
                    result = child.communicate(timeout=15)[0]
                    if child.returncode or result.count(b"test result: ok. 1 passed; 0 failed; 0 ignored;") != 1:
                        raise RuntimeError(result.decode(errors="replace"))
                finally:
                    if child.poll() is None:
                        child.kill()
                        child.wait()
            report = {"spire": VERSION, "archive_sha256": ARCHIVE_SHA256,
                      "identities_checked": 2, "mtls": "passed",
                      "rotation": "passed", "withdrawal_before_expiry": "passed"}
            rehearse_expiry(server, agent, agent_process, private_socket, workload_socket, parent, test, env)
            report["outage_expiry_refusal_and_recovery"] = "passed"
            if cli is not None:
                report["native_revocation_cli"] = rehearse_revocation(
                    server, agent, private_socket, workload_socket, parent, cli, fixture)
            print(json.dumps(report))


def extract_binaries(archive, directory):
    names = ("spire-server", "spire-agent")
    with archive.open("rb") as source:
        if hashlib.file_digest(source, "sha256").hexdigest() != ARCHIVE_SHA256:
            raise RuntimeError("SPIRE archive SHA-256 differs from the release pin")
        source.seek(0)
        with tarfile.open(fileobj=source, mode="r:gz") as package:
            for name in names:
                member = package.getmember(f"spire-{VERSION}/bin/{name}")
                if not member.isfile():
                    raise RuntimeError("SPIRE archive member is not a regular file")
                extracted = package.extractfile(member)
                if extracted is None:
                    raise RuntimeError("SPIRE archive is missing a binary")
                target = directory / name
                with extracted, target.open("xb") as output:
                    shutil.copyfileobj(extracted, output)
                target.chmod(0o700)
    return tuple(directory / name for name in names)


def existing_path(value):
    return Path(value).resolve(strict=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=existing_path)
    parser.add_argument("test_binary", type=existing_path)
    parser.add_argument("--revocation-cli", type=existing_path)
    parser.add_argument("--revocation-fixture", type=existing_path)
    args = parser.parse_args()
    if (args.revocation_cli is None) != (args.revocation_fixture is None):
        parser.error("--revocation-cli and --revocation-fixture are required together")
    with tempfile.TemporaryDirectory(prefix="tatarus-spire-", dir="/tmp") as temporary:
        directory = Path(temporary)
        try:
            server, agent = extract_binaries(args.archive, directory)
            rehearse(directory, server, agent, args.test_binary, args.revocation_cli, args.revocation_fixture)
        except (OSError, RuntimeError, subprocess.SubprocessError) as error:
            for name in ("server", "agent"):
                log = directory / f"{name}.log"
                if log.exists():
                    print("\n".join(log_tail(log.read_text())), file=sys.stderr)
            parser.exit(1, f"SPIRE rehearsal: {error}\n")


if __name__ == "__main__":
    main()
