"""Rehearse chart service inputs in disposable containers when kind is unavailable.

This is not a Kubernetes installation or a NetworkPolicy qualification. Images
are bound to the supplied binary bytes, the backend has no network, and the only
published listeners bind loopback. All created containers, volumes and networks
are removed on exit unless --keep is explicitly selected.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import sys
import time
import uuid

import yaml

ROOT = Path(__file__).resolve().parents[2]

# The chart this runner renders and inventories. It was folded into
# deploy/helm/tatarusgate, whose values have another shape, and this runner and
# the fixture it loads were not moved with it (known limit DOC-6).
PER_SERVICE_CHART = ROOT / "charts/tatarusgate"


def require_per_service_chart(chart: Path = PER_SERVICE_CHART) -> None:
    """Stop before anything is created when the chart this runner is for is gone."""
    if not (chart / "Chart.yaml").is_file() or not (chart / "values.yaml").is_file():
        raise SystemExit(
            f"{chart.relative_to(ROOT)} is not in this checkout: the per-service chart was "
            "folded into deploy/helm/tatarusgate and this rehearsal was not ported to it. "
            "Nothing was created. Use deploy/rehearsal/commission/README.md instead "
            "(docs/kernel/known-limits.md, DOC-6)."
        )

BINARIES = ("tatarus-connector", "tatarus-extproc-server", "tatarus-tokend", "tatarus-wald", "tatarusctl")
IMAGE_KEYS = dict(zip(("connector", "extproc", "tokend", "wald", "ctl"), BINARIES))
COMPONENTS = ("gateway", "envoy", "connector", "tokend", "revocation", "wal-0", "wal-1", "wal-2")
JOURNAL_INVENTORY_SCRIPT = """set -eu
for file in "$1"/*.log; do
  if [ ! -f "$file" ] || [ -L "$file" ]; then
    if [ ! -e "$file" ] && [ ! -L "$file" ]; then printf 'CHANGED\\n'; exit 0; fi
    printf 'INVALID\\n'; exit 1
  fi
  size=$(stat -c '%s' "$file" 2>/dev/null) || { printf 'CHANGED\\n'; exit 0; }
  printf '%s %s\\n' "${file##*/}" "$size"
done
"""


def digest(path):
    with Path(path).open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def journal_snapshot(data: bytes) -> dict:
    """Summarize current-generation segment sizes without reading record payloads."""
    rows = data.decode("ascii").splitlines()
    if not rows or len(rows) > 128:
        raise ValueError("outcome journal segment inventory is absent or exceeds its bound")
    segments = []
    names = set()
    for row in rows:
        match = re.fullmatch(r"([0-9]{10})-([0-9]{20})\.log ([0-9]{1,20})", row)
        if match is None or row.split()[0] in names:
            raise ValueError("invalid outcome journal segment inventory")
        names.add(row.split()[0])
        segments.append(tuple(map(int, match.groups())))
    generation = max(row[0] for row in segments)
    current = [row for row in segments if row[0] == generation]
    if min(row[1] for row in current) != 1:
        raise ValueError("outcome journal current generation has no first segment")
    if all(row[2] == 0 for row in current) and len(current) != 1:
        raise ValueError("empty outcome journal must have exactly one current segment")
    return {"generation": generation, "segments": len(current),
            "bytes": sum(row[2] for row in current)}


def cleanup_owned(docker, prefix: str, containers: list[str], volumes: list[str],
                  network: str, image_tags: list[str]) -> dict:
    """Remove only this run's resources, then verify absence through successful lists."""
    label = "io.tatarusgate.rehearsal=" + prefix
    result = {"requested": True, "ownership_label": label, "absence_verified": False, "query_errors": [],
              "removal_results": [], "remaining": {}}
    deadline = time.monotonic() + 120

    def invoke(*arguments, **kwargs):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("owned resource cleanup exceeded its budget")
        return docker(*arguments, timeout=min(remaining, 10), **kwargs)

    def inventory():
        found = {}
        for kind in ("container", "volume", "network"):
            command = [kind, "ls", "--filter", "label=" + label, "--format"]
            command += ["{{.Names}}" if kind == "container" else "{{.Name}}"]
            if kind == "container":
                command += ["--all", "--no-trunc"]
            names = invoke(*command).decode("ascii").splitlines()
            if len(names) > 128 or len(names) != len(set(names)):
                raise ValueError("invalid owned resource inventory")
            for name in names:
                valid = (re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}", name)
                         if kind == "container" else name.startswith(prefix + "-") and re.fullmatch(r"[a-z0-9-]+", name))
                if not valid:
                    raise ValueError("invalid owned resource identifier")
            found[kind] = names
        return found

    try:
        initial = inventory()
    except (OSError, UnicodeError, ValueError, subprocess.SubprocessError) as error:
        initial = {kind: [] for kind in ("container", "volume", "network")}
        result["query_errors"].append({"phase": "before", "type": type(error).__name__})
    resources = (("container", sorted(set(containers) | set(initial["container"]))),
                 ("volume", sorted(set(volumes) | set(initial["volume"]))),
                 ("network", sorted({network} | set(initial["network"]))),
                 ("image", image_tags))
    for kind, names in resources:
        for name in names:
            command = [kind, "rm"] + (["--force"] if kind == "container" else []) + [name]
            try:
                code = invoke(*command, check=False, capture=False)
                result["removal_results"].append({"kind": kind, "name": name, "exit_code": code})
            except (OSError, ValueError, subprocess.SubprocessError) as error:
                result["removal_results"].append({"kind": kind, "name": name,
                                                  "error_type": type(error).__name__})
    try:
        remaining = inventory()
        remaining["image"] = []
        for tag in image_tags:
            rows = invoke("image", "ls", "--filter", "reference=" + tag,
                          "--format", "{{.Repository}}:{{.Tag}}").decode("ascii").splitlines()
            if rows not in ([], [tag]):
                raise ValueError("invalid owned image inventory")
            remaining["image"].extend(rows)
        result["remaining"] = remaining
        result["absence_verified"] = not any(remaining.values())
    except (OSError, UnicodeError, ValueError, subprocess.SubprocessError) as error:
        result["query_errors"].append({"phase": "after", "type": type(error).__name__})
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fixture", type=Path, required=True)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--distribution", type=Path, help="complete verified engineering distribution directory")
    source.add_argument("--binaries", type=Path, help="unqualified local binaries; does not claim package installation")
    parser.add_argument("--probe", type=Path, required=True, help="compiled chart_fixture Rust helper")
    parser.add_argument("--helm", type=Path, required=True)
    parser.add_argument("--envoy-image", required=True, help="exact local sha256 image config ID")
    parser.add_argument("--output", type=Path, required=True, help="new private output directory")
    parser.add_argument("--docker-host", default="unix:///var/run/docker.sock")
    parser.add_argument("--gateway-port", type=int, default=19143)
    parser.add_argument("--token-port", type=int, default=19144)
    parser.add_argument("--keep", action="store_true")
    args = parser.parse_args()
    require_per_service_chart()
    os.umask(0o077)
    if not re.fullmatch(r"unix:///[^\s]+", args.docker_host):
        raise ValueError("use an explicit local Unix Docker endpoint")
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", args.envoy_image):
        raise ValueError("Envoy must be selected by its exact local image ID")
    fixture = args.fixture.resolve(strict=True)
    record = json.loads((fixture / "fixture.json").read_text())
    if record.get("status") != "test-trust-unqualified" or record["expires_at"] <= int(time.time()*1000):
        raise ValueError("fixture must be disposable and unexpired")
    release, namespace = record["release"], record["namespace"]
    for name in (release, namespace):
        if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,39}", name):
            raise ValueError("invalid fixture scope")
    for port in (args.gateway_port, args.token_port):
        if not 1024 < port < 65536:
            raise ValueError("use unprivileged loopback ports")
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", port))
    if args.gateway_port == args.token_port:
        raise ValueError("publish separate listeners")
    output = args.output.absolute()
    parent = output.parent.resolve(strict=True)
    if parent == ROOT or ROOT in parent.parents:
        raise ValueError("keep private rehearsal output outside the source checkout")
    output = parent / output.name
    output.mkdir(mode=0o700)
    logs = output / "private-logs"
    logs.mkdir(mode=0o700)
    docker = ["docker", "--host", args.docker_host]
    environment = {key:value for key,value in os.environ.items()
                   if key not in {"DOCKER_HOST","DOCKER_CONTEXT","DOCKER_TLS","DOCKER_TLS_VERIFY","DOCKER_CERT_PATH"}}
    counter = 0

    def run(command, *, capture=True, check=True, timeout=600, env=None, combined=False):
        nonlocal counter
        counter += 1
        result = subprocess.run(command, capture_output=True, timeout=timeout,
                                env=environment if env is None else env)
        if result.returncode and check:
            (logs / f"command-{counter}.log").write_bytes(result.stdout + result.stderr)
            raise ValueError(f"command {counter} failed; inspect private diagnostics")
        return (result.stdout + result.stderr if combined else result.stdout) if capture else result.returncode

    def d(*arguments, **kwargs):
        if arguments and arguments[0] == "run" and "io.tatarusgate.rehearsal=" + prefix not in arguments:
            arguments = ("run", "--label", "io.tatarusgate.rehearsal=" + prefix, *arguments[1:])
        return run([*docker, *arguments], **kwargs)

    prefix = "r1a-rehearsal-" + uuid.uuid4().hex[:12]
    network = prefix + "-control"
    volumes, containers, images, image_tags = [], [], {}, []
    evidence = {"schema":"tatarusgate/container-service-rehearsal/v1",
                "status":"test-trust-unqualified", "environment":"isolated Docker containers, not Kubernetes",
                "fixture_roots_sha256":record["trust_roots_sha256"],
                "synthetic_pod_uid":record["synthetic_pod_uid"], "images":{}, "binaries":{},
                "network_policy_qualification":False, "service_egress_isolation_measured":False,
                "release_qualification":False,
                "resources":{"containers":containers,"volumes":volumes,"network":network,"image_tags":image_tags}}
    try:
        evidence["probe_executable_sha256"] = digest(args.probe)
        evidence["helm_executable_sha256"] = digest(args.helm)
        chart_root = PER_SERVICE_CHART
        chart_files = {}
        for path in sorted(chart_root.rglob("*")):
            if path.is_symlink() or not (path.is_file() or path.is_dir()):
                raise ValueError("chart source contains a non-regular entry")
            if path.is_file():
                chart_files[str(path.relative_to(chart_root))] = digest(path)
        revision = run(["git", "-C", str(ROOT), "rev-parse", "HEAD", "HEAD^{tree}"]).decode().splitlines()
        if len(revision) != 2 or any(not re.fullmatch(r"[0-9a-f]{40}", item) for item in revision):
            raise ValueError("cannot bind the local chart source revision")
        evidence["chart_source"] = {"commit": revision[0], "tree": revision[1], "sha256": chart_files,
            "tracked_changes": bool(run(["git", "-C", str(ROOT), "status", "--porcelain", "--", str(PER_SERVICE_CHART.relative_to(ROOT))]))}
        if args.distribution:
            package = args.distribution.resolve(strict=True)
            manifest = json.loads(run([sys.executable, "-I", "-B", str(ROOT / "tools/traceability/package_candidate.py"),
                                       "--verify", str(package)]))
            evidence["artifact_origin"] = "verified engineering distribution"
            evidence["source_commit"] = manifest["commit"]
            evidence["distribution_sha256"] = digest(package / "distribution.json")
            evidence["binaries"] = manifest["build"]["build"]["sha256"]
            for name in BINARIES:
                image = manifest["images"][name]["image_config_digest"]
                d("load", "--input", str(package / "images" / (name+".docker.tar.gz")))
                if json.loads(d("image", "inspect", image))[0]["Id"] != image:
                    raise ValueError("loaded image differs from reviewed distribution")
                images[name] = image
                evidence["images"][name] = image
        else:
            evidence["artifact_origin"] = "supplied binary bytes; not a packaged candidate"
            base = json.loads((ROOT / "packaging/container/runtime.lock.json").read_text())["image"]
            if not re.search(r"@sha256:[0-9a-f]{64}$", base):
                raise ValueError("runtime base is not pinned")
            d("pull", "--platform", "linux/amd64", base)
            for name in BINARIES:
                source = args.binaries / name
                if source.is_symlink() or not source.is_file():
                    raise ValueError("expected a native binary: " + name)
                with source.open("rb") as binary:
                    if binary.read(4) != b"\x7fELF":
                        raise ValueError("expected an ELF binary: " + name)
                context = output / name
                context.mkdir()
                shutil.copyfile(source, context / "binary")
                (context / "Dockerfile").write_text(
                    f"FROM {base}\nCOPY --chown=0:0 --chmod=0555 binary /usr/local/bin/{name}\n"
                    f'USER 65532:65532\nENTRYPOINT ["/usr/local/bin/{name}"]\n'
                    'LABEL io.tatarusgate.status="test-trust-unqualified"\n')
                tag = f"tatarusgate-rehearsal/{name}:{prefix}"
                image_tags.append(tag)
                d("build", "--network=none", "--tag", tag, str(context))
                image = json.loads(d("image", "inspect", tag))[0]["Id"]
                images[name] = image
                evidence["images"][name] = image
                evidence["binaries"][name] = digest(source)
                d("run", "--rm", "--network=none", "--read-only", "--cap-drop=ALL",
                  "--security-opt=no-new-privileges", image, "--help")
        inspect = json.loads(d("image", "inspect", args.envoy_image))[0]
        if inspect["Id"] != args.envoy_image:
            raise ValueError("Envoy image differs")
        evidence["images"]["envoy"] = args.envoy_image
        values = json.loads((fixture / "values.json").read_text())
        # These references exist only to render the chart's commands/configuration.
        # Docker executes the separately recorded local image IDs below.
        values["images"] = {key:{"repository":"engineering.invalid/"+name,"digest":images[name]}
                            for key,name in IMAGE_KEYS.items()}
        values["images"]["envoy"] = {"repository":"engineering.invalid/envoy","digest":args.envoy_image}
        values["suspend"] = False
        render_values = output / "render-values.json"
        render_values.write_text(json.dumps(values))
        rendered_bytes = run([str(args.helm), "template", release,
            str(chart_root), "--namespace", namespace,
            "--kube-version", "1.35.0", "-f", str(render_values)])
        evidence["rendered_chart_sha256"] = hashlib.sha256(rendered_bytes).hexdigest()
        rendered = list(yaml.safe_load_all(rendered_bytes))
        workloads = {item["spec"]["template"]["metadata"]["labels"]["app.kubernetes.io/component"]:
                     item["spec"]["template"]["spec"] for item in rendered
                     if item and item["kind"] in {"Deployment","StatefulSet"}}
        config = next(item["data"]["envoy.yaml"] for item in rendered
                      if item and item["kind"] == "ConfigMap" and "envoy.yaml" in item.get("data",{}))
        (output / "envoy.yaml").write_text(config)
        helper = workloads["gateway"]["initContainers"][0]["image"]
        if not re.search(r"@sha256:[0-9a-f]{64}$", helper):
            raise ValueError("preparation image is not pinned")
        d("pull", helper)
        evidence["images"]["preparation"] = json.loads(d("image", "inspect", helper))[0]["Id"]
        volume = {}
        for name in (*("config-"+part for part in (*COMPONENTS,"backend","sender")),
                     *("data-"+part for part in COMPONENTS if part != "envoy"), "socket", "envoy-config"):
            actual = prefix + "-" + name
            d("volume", "create", "--label", "io.tatarusgate.rehearsal="+prefix, actual)
            volumes.append(actual)
            volume[name] = actual
        mounts = [argument for name,actual in volume.items()
                  for argument in ("--mount", f"type=volume,src={actual},dst=/volumes/{name}")]
        script = """set -eu
umask 077
for component in gateway envoy connector tokend revocation wal-0 wal-1 wal-2 sender; do
  cp -L /fixture/$component/* /volumes/config-$component/
  chmod 0700 /volumes/config-$component
  chmod 0400 /volumes/config-$component/*
  chown -R 65532:2000 /volumes/config-$component
  if [ "$component" != envoy ] && [ "$component" != sender ]; then
    mkdir -p /volumes/data-$component/$component/state
    chmod 0700 /volumes/data-$component/$component /volumes/data-$component/$component/state
    chown -R 65532:2000 /volumes/data-$component
  fi
done
cp /rendered-envoy.yaml /volumes/envoy-config/envoy.yaml
chown -R 65532:2000 /volumes/envoy-config
chmod 0700 /volumes/envoy-config
chmod 0400 /volumes/envoy-config/envoy.yaml
mkdir /volumes/config-envoy/sender
cp -L /fixture/sender/certificate-chain.pem /fixture/sender/private-key.pem /fixture/sender/trust-bundle.pem /volumes/config-envoy/sender/
chown -R 65532:2000 /volumes/config-envoy
chmod 0700 /volumes/config-envoy/sender
chmod 0400 /volumes/config-envoy/sender/*
mkdir /volumes/config-tokend/key-store
cp -L /fixture/key-store/* /volumes/config-tokend/key-store/
chmod 0700 /volumes/config-tokend/key-store
chmod 0400 /volumes/config-tokend/key-store/*
chown -R 65532:2000 /volumes/config-tokend/key-store
cp /fixture/credential/credential /volumes/config-connector/backend-credential
chown 65532:2000 /volumes/config-connector/backend-credential
cp /fixture/credential/credential /volumes/config-backend/backend-credential
cp /fixture/seed/records.json /volumes/config-backend/records.json
chmod 0700 /volumes/config-backend
chmod 0400 /volumes/config-backend/*
chown -R 65533:2000 /volumes/config-backend
mkdir -p /volumes/data-connector/backend /volumes/socket/backend
chown -R 65533:2000 /volumes/data-connector /volumes/socket
chmod 0750 /volumes/socket/backend
mkdir -p /volumes/data-revocation/revocation/operator
chown -R 65532:2000 /volumes/data-revocation
for component in wal-0 wal-1 wal-2; do
  mkdir /volumes/data-$component/$component/log
  chown -R 65532:2000 /volumes/data-$component
  chmod 0700 /volumes/data-$component/$component/log
done
"""
        d("run", "--rm", "--network=none", "--user=0:0", "--read-only", "--cap-drop=ALL",
          "--cap-add=CHOWN", "--cap-add=FOWNER", "--cap-add=DAC_OVERRIDE", "--security-opt=no-new-privileges", "--mount", f"type=bind,src={fixture},dst=/fixture,readonly",
          "--mount", f"type=bind,src={output / 'envoy.yaml'},dst=/rendered-envoy.yaml,readonly",
          *mounts, helper, "/bin/sh", "-ec", script)
        d("network", "create", "--label", "io.tatarusgate.rehearsal="+prefix, network)

        def mount(name, target, readonly=False):
            return ["--mount", f"type=volume,src={volume[name]},dst={target}" + (",readonly" if readonly else "")]

        def invocation(component, container=None):
            pod = workloads[component]
            candidates = [c for c in pod["containers"] if container is None or c["name"] == container]
            if len(candidates) != 1:
                raise ValueError("ambiguous chart container")
            return candidates[0].get("command", []) + candidates[0].get("args", [])

        def service(name, image, command, volumes_args, *, component=None, user="65532:2000", net=None, publish=None):
            cname = prefix + "-" + name
            arguments = ["run", "-d", "--name", cname, "--label", "io.tatarusgate.rehearsal="+prefix,
                         "--user", user, "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges",
                         "--pids-limit=128", "--memory=768m", "--network", net or network]
            if net is None:
                alias = release + "-" + (component or name)
                arguments += ["--network-alias", alias, "--network-alias", alias+"."+namespace+".svc.cluster.local"]
            if publish:
                arguments += ["--publish", publish]
            if not command or not command[0].startswith("/usr/local/bin/"):
                raise ValueError("unexpected chart executable")
            # Docker can create the named container before runtime startup
            # fails. Track it before invoking run so failure cleanup covers it.
            containers.append(cname)
            d(*arguments, *volumes_args, "--entrypoint", command[0], image, *command[1:])
            return cname

        def wait_for_listeners(ports):
            deadline = time.monotonic() + 90
            while True:
                states = [json.loads(d("inspect", name))[0]["State"] for name in containers]
                if not all(state["Running"] for state in states):
                    raise ValueError("a service exited during startup")
                try:
                    for port in ports:
                        with socket.create_connection(("127.0.0.1", port), timeout=1):
                            pass
                    return
                except OSError as error:
                    if time.monotonic() >= deadline:
                        raise ValueError("listeners did not become available") from error
                    time.sleep(0.2)

        def observe_outcome_journal(label):
            deadline = time.monotonic() + 20
            samples, empty_samples = [], 0
            observation = {"observed_empty": False, "samples": samples,
                "method": "two consecutive current-generation segment-size snapshots; no record payload exported"}
            evidence[label] = observation
            while True:
                data = d("run", "--rm", "--network=none", "--user=65532:2000",
                    "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges",
                    *mount("data-gateway", "/data", True), helper, "/bin/sh", "-ec",
                    JOURNAL_INVENTORY_SCRIPT, "journal-inventory", "/data/gateway/state/dispatch-outcomes")
                if b"CHANGED" in data.splitlines():
                    if time.monotonic() >= deadline:
                        raise ValueError("outcome journal inventory never stabilized")
                    empty_samples = 0
                    time.sleep(1)
                    continue
                sample = journal_snapshot(data)
                samples.append(sample)
                empty_samples = empty_samples + 1 if sample["bytes"] == 0 else 0
                if empty_samples >= 2:
                    observation["observed_empty"] = True
                    return observation
                if time.monotonic() >= deadline:
                    raise ValueError("signed outcome journal did not drain within the observation window")
                time.sleep(1)

        # Explicit one-time initialization on new, private volumes.
        d("run", "--rm", "--network=none", "--user=65533:2000", "--read-only", "--cap-drop=ALL",
          "--security-opt=no-new-privileges", *mount("data-connector", "/var/lib/tatarusgate"),
          *mount("config-backend", "/etc/tatarusgate/backend", True), images["tatarus-connector"],
          "backend-init", "--state-dir", "/var/lib/tatarusgate/backend/state", "--seed", "/etc/tatarusgate/backend/records.json")
        d("run", "--rm", "--network=none", "--user=65532:2000", "--read-only", "--cap-drop=ALL",
          "--security-opt=no-new-privileges", *mount("data-revocation", "/var/lib/tatarusgate"),
          images["tatarusctl"], "init-journal", "--journal", "/var/lib/tatarusgate/revocation/journal.jsonl")
        for component in ("wal-0","wal-1","wal-2","revocation","tokend"):
            image = images["tatarus-wald" if component.startswith("wal-") else "tatarusctl" if component == "revocation" else "tatarus-tokend"]
            service(component, image, invocation(component),
                    mount("config-"+component, "/etc/tatarusgate/"+component, True) + mount("data-"+component, "/var/lib/tatarusgate"),
                    publish=f"127.0.0.1:{args.token_port}:8443" if component == "tokend" else None)
        # Consumers authenticate their initial key fetch before binding. Wait
        # for the Token Service listener before starting those one-shot processes.
        wait_for_listeners([args.token_port])
        service("backend", images["tatarus-connector"], invocation("connector", "backend"),
                mount("config-backend", "/etc/tatarusgate/backend", True) + mount("data-connector", "/var/lib/tatarusgate") + mount("socket", "/run/tatarusgate"), user="65533:2000", net="none")
        service("connector", images["tatarus-connector"], invocation("connector", "connector"),
                mount("config-connector", "/etc/tatarusgate/connector", True) + mount("socket", "/run/tatarusgate", True))
        gateway = service("gateway", images["tatarus-extproc-server"], invocation("gateway", "processor"),
                          mount("config-gateway", "/etc/tatarusgate/gateway", True) + mount("config-sender", "/etc/tatarusgate/gateway-sender", True) + mount("data-gateway", "/var/lib/tatarusgate"),
                          publish=f"127.0.0.1:{args.gateway_port}:8443")
        envoy = next(c for c in workloads["gateway"]["containers"] if c["name"] == "envoy")
        service("envoy", args.envoy_image, ["/usr/local/bin/envoy", *envoy["args"]],
                mount("config-envoy", "/etc/tatarusgate/envoy", True) + mount("envoy-config", "/etc/envoy", True), net="container:"+gateway)
        wait_for_listeners([args.gateway_port, args.token_port])
        probe_env = {**environment, "TATARUS_RELEASE_1A_TEST_TRUST":"disposable-only",
                     "TATARUS_RELEASE_1A_FIXTURE_DIR":str(fixture),
                     "TATARUS_RELEASE_1A_TOKEN_ADDRESS":f"127.0.0.1:{args.token_port}",
                     "TATARUS_RELEASE_1A_GATEWAY_ADDRESS":f"127.0.0.1:{args.gateway_port}"}
        run([str(args.probe), "probe"], env=probe_env, timeout=120)
        evidence["probe"] = json.loads((fixture / "probe.json").read_text())
        evidence["outcome_journal_before_restart"] = observe_outcome_journal("outcome_journal_before_restart")
        # Keep the same enrolled identities and durable volumes. A new token
        # signing key is discovered by both consumers after Token Service restart.
        for component in ("wal-0", "backend", "tokend"):
            d("restart", "--time", "20", prefix+"-"+component)
        restarted_env = {**probe_env, "TATARUS_RELEASE_1A_PROBE_RESULT":"probe-after-restart.json"}
        run([str(args.probe), "probe"], env=restarted_env, timeout=120)
        evidence["after_restart"] = json.loads((fixture / "probe-after-restart.json").read_text())
        evidence["outcome_journal_after_restart"] = observe_outcome_journal("outcome_journal_after_restart")
        evidence["restarted_components"] = ["wal-0", "backend", "tokend"]
        evidence["functional_checks_completed"] = True
    finally:
        diagnostics_errors = []
        for name in containers:
            try:
                (logs / (name+".log")).write_bytes(d("logs", "--tail", "100", name, combined=True))
            except (OSError, ValueError, subprocess.SubprocessError) as error:
                diagnostics_errors.append({"container": name, "type": type(error).__name__})
        evidence["diagnostics_errors"] = diagnostics_errors
        if not args.keep:
            evidence["cleanup"] = cleanup_owned(d, prefix, containers, volumes, network, image_tags)
        else:
            evidence["cleanup"] = {"requested": False, "absence_verified": False}
        if args.keep or not evidence["cleanup"]["absence_verified"]:
            (output / "retained-resources.json").write_text(json.dumps({
                "created": evidence["resources"], "cleanup": evidence["cleanup"]}, indent=2)+"\n")
        evidence["completed"] = bool(evidence.get("functional_checks_completed")) and not diagnostics_errors and (
            args.keep or evidence["cleanup"]["absence_verified"])
        result_name = "rehearsal.json" if evidence["completed"] else "rehearsal-failed.json"
        (output / result_name).write_text(json.dumps(evidence, sort_keys=True, indent=2)+"\n")
    if not evidence["completed"]:
        raise ValueError("rehearsal cleanup or diagnostics failed; inspect retained resource inventory")
    print("Disposable service container rehearsal passed; result is unqualified test evidence.")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (KeyError, OSError, StopIteration, TypeError, ValueError, subprocess.SubprocessError) as error:
        print(f"container rehearsal refused: {error}", file=sys.stderr)
        sys.exit(1)
