#!/bin/bash
# Single-host engineering fixture for the stock Envoy path.
#
# Three network namespaces on one host:
#   tg-wl  10.88.1.2  the agent / workload
#   tg-px  10.88.1.1  Envoy and the processing server; the connector
#                    listens only on this namespace's loopback
#   tg-cn  10.88.2.2  present so a second segment exists; the workload
#                    route toward it is rejected at the proxy
#
# The workload may open TCP to 10.88.1.1:8080 only. Every other packet
# from that link is rejected. The connector has no address in the
# workload namespace.
set -euo pipefail

root="$(cd "$(dirname "$0")/../../.." && pwd)"
cd "$root"

envoy_bin="${TATARUS_ENVOY_BIN:?set TATARUS_ENVOY_BIN to the verified Envoy binary path}"
if [ ! -f "$envoy_bin" ] || [ -L "$envoy_bin" ]; then
  echo "missing or non-regular Envoy binary: $envoy_bin" >&2
  exit 1
fi
pinned="$(sed -n 's/^[[:space:]]*envoySHA[[:space:]]*=[[:space:]]*"\([0-9a-f]\{64\}\)"$/\1/p' examples/envoy-baseline/main.go)"
echo "${pinned}  ${envoy_bin}" | sha256sum --check --strict

# Compile with the caller's toolchain. GitHub-hosted runners install rustup
# under that user's home. Forcing RUSTUP_HOME=/usr/local/rustup after sudo
# makes cargo try to create a root-owned directory and fail.
if [ "${TATARUS_QUAL_BUILT:-}" != "1" ]; then
  # Select exactly the test executable produced by this build. A timestamp
  # glob can select a stale binary from a different compiler or feature set.
  bin="$(cargo test --locked -p tatarus-extproc-server --test isolated_qualification --no-run \
    --message-format=json-render-diagnostics | python3 -I -c '
import json,sys
matches = [m["executable"] for m in map(json.loads, sys.stdin)
           if m["reason"] == "compiler-artifact"
           and m["target"]["kind"] == ["test"]
           and m["target"]["name"] == "isolated_qualification" and m["executable"]]
if len(matches) != 1:
    raise SystemExit("expected one isolated qualification harness")
print(matches[0])')"
  cargo build --locked -p tatarus-extproc-server -p tatarus-connector -p tatarus-tokend
  target="$(cargo metadata --locked --no-deps --format-version 1 | python3 -I -c 'import json,sys;print(json.load(sys.stdin)["target_directory"])')"
  policy_case=an_evaluation_error_in_a_floor_forbid_is_a_deny_even_though_a_permit_matches
  policy_log="$(cargo test --locked -p tatarus-policy --test errors_deny -- --exact "$policy_case" --color never)"
  grep -Fx "test $policy_case ... ok" <<<"$policy_log"
  if [ "$(id -u)" -ne 0 ]; then
    # Only pass the paths this rehearsal uses. Keep the rest of the caller's
    # environment out of the privileged network setup.
    exec sudo -n env TATARUS_QUAL_BUILT=1 TATARUS_ENVOY_BIN="$envoy_bin" \
      TATARUS_QUAL_BIN="$bin" TATARUS_QUAL_TARGET="$target" GITHUB_OUTPUT="${GITHUB_OUTPUT:-}" \
      bash "$root/tools/qualification/isolated-envoy/run.sh"
  fi
else
  bin="${TATARUS_QUAL_BIN:?missing compiled test path}"
  target="${TATARUS_QUAL_TARGET:?missing Cargo target directory}"
fi
extproc_bin="$target/debug/tatarus-extproc-server"
connector_bin="$target/debug/tatarus-connector"
tokend_bin="$target/debug/tatarus-tokend"
for executable in "$bin" "$extproc_bin" "$connector_bin" "$tokend_bin"; do
  [[ -f "$executable" && -x "$executable" ]] || { echo "missing executable: $executable" >&2; exit 1; }
done

created=()
test_pid=""

kill_tree() {
  local pid="$1" child
  [[ "$pid" =~ ^[0-9]+$ ]] || return 0
  if [[ -r "/proc/${pid}/task/${pid}/children" ]]; then
    for child in $(cat "/proc/${pid}/task/${pid}/children"); do
      kill_tree "$child"
    done
  fi
  kill "$pid" 2>/dev/null || true
}

cleanup() {
  if [[ -n "$test_pid" ]]; then
    kill_tree "$test_pid"
    wait "$test_pid" 2>/dev/null || true
    test_pid=""
  fi
  for ns in "${created[@]}"; do
    ip netns del "$ns" 2>/dev/null || true
  done
}
trap cleanup EXIT
# A concurrent run or an existing namespace must be left untouched. Only
# remove namespaces created by this process. Never act on a stale PID file.
for ns in tg-wl tg-px tg-cn; do
  ip netns add "$ns"
  created+=("$ns")
done

ip link add tg-wl-px type veth peer name tg-px-wl
ip link set tg-wl-px netns tg-wl
ip link set tg-px-wl netns tg-px
ip link add tg-px-cn type veth peer name tg-cn-px
ip link set tg-px-cn netns tg-px
ip link set tg-cn-px netns tg-cn

for ns in tg-wl tg-px tg-cn; do
  ip netns exec "$ns" ip link set lo up
done
ip netns exec tg-wl ip addr add 10.88.1.2/30 dev tg-wl-px
ip netns exec tg-wl ip link set tg-wl-px up
ip netns exec tg-wl ip route add 10.88.2.0/30 via 10.88.1.1
ip netns exec tg-px ip addr add 10.88.1.1/30 dev tg-px-wl
ip netns exec tg-px ip link set tg-px-wl up
ip netns exec tg-px ip addr add 10.88.2.1/30 dev tg-px-cn
ip netns exec tg-px ip link set tg-px-cn up
ip netns exec tg-px sysctl -w net.ipv4.ip_forward=1 >/dev/null
ip netns exec tg-px sysctl -w net.ipv4.conf.all.rp_filter=0 >/dev/null
ip netns exec tg-px sysctl -w net.ipv4.conf.tg-px-wl.rp_filter=0 >/dev/null
ip netns exec tg-px sysctl -w net.ipv4.conf.tg-px-cn.rp_filter=0 >/dev/null
ip netns exec tg-cn ip addr add 10.88.2.2/30 dev tg-cn-px
ip netns exec tg-cn ip link set tg-cn-px up
ip netns exec tg-cn ip route add 10.88.1.0/30 via 10.88.2.1

# The workload has no IPv6 path out of its namespace.
ip netns exec tg-wl sysctl -w net.ipv6.conf.all.forwarding=0 >/dev/null
ip netns exec tg-wl sysctl -w net.ipv6.conf.default.forwarding=0 >/dev/null
ip netns exec tg-wl ip6tables -P FORWARD DROP
ip netns exec tg-wl ip6tables -P OUTPUT DROP

# Workload to Envoy is the only forwarded path. Match arrival interface,
# source and destination address for ACCEPT, and reject every other packet
# arriving on tg-px-wl regardless of spoofed source address.
ip netns exec tg-px iptables -A INPUT -i tg-px-wl -s 10.88.1.2/32 -d 10.88.1.1/32 -p tcp --dport 8080 -j ACCEPT
ip netns exec tg-px iptables -A INPUT -i tg-px-wl -j REJECT
ip netns exec tg-px iptables -A FORWARD -i tg-px-wl -j REJECT

qual="$(mktemp -d /tmp/tg-qual.XXXXXXXX)"
chmod 0700 "$qual"
mkdir -p "$qual/envoy" "$qual/bin"
chmod 0700 "$qual/envoy" "$qual/bin"

# Stage a root-owned copy of the Envoy binary into the 0700 qualification
# directory and re-verify its pinned SHA-256 there so an unprivileged caller
# cannot swap the binary between verification and root execution (TOCTOU).
staged_envoy="$qual/bin/envoy"
install -m 0500 -o 0 -g 0 "$envoy_bin" "$staged_envoy"
echo "${pinned}  ${staged_envoy}" | sha256sum --check --strict

# The Cargo target directory is writable by the caller. Root executes only
# root-owned copies in the 0700 qualification directory, and the manifest
# records the digests of exactly those copies, so a binary replaced in
# target/debug after the build is neither executed nor attested.
staged_harness="$qual/bin/isolated_qualification"
install -m 0500 -o 0 -g 0 "$bin" "$staged_harness"
bin="$staged_harness"
for name in tatarus-extproc-server tatarus-connector tatarus-tokend; do
  install -m 0500 -o 0 -g 0 "$target/debug/$name" "$qual/bin/$name"
done
extproc_bin="$qual/bin/tatarus-extproc-server"
connector_bin="$qual/bin/tatarus-connector"
tokend_bin="$qual/bin/tatarus-tokend"

python3 -I -B - "$qual/deployment.json" "$qual/baseline.json" \
  "$staged_envoy" "$extproc_bin" "$connector_bin" "$tokend_bin" "$bin" <<'PY'
import hashlib, json, pathlib, sys
deploy, baseline, envoy_bin, extproc_bin, connector_bin, tokend_bin, harness = sys.argv[1:]
def sha(path):
    return hashlib.sha256(pathlib.Path(path).read_bytes()).hexdigest()
manifest = {
    "schema": "tatarus.isolated-deployment.v1",
    "environment": "isolated-netns-envoy-1.40.2",
    "topology": "one-host-three-netns",
    "envoy_version": "1.40.2",
    "envoy_sha256": sha(envoy_bin),
    "extproc_server_sha256": sha(extproc_bin),
    "connector_sha256": sha(connector_bin),
    "tokend_sha256": sha(tokend_bin),
    "harness_sha256": sha(harness),
    "addresses": {
        "workload": "10.88.1.2",
        "envoy": "10.88.1.1:8080",
        "connector": "127.0.0.1 in tg-px only",
        "second_segment": "10.88.2.2",
    },
    "trust_boundary": "The connector listens on the proxy namespace loopback. Its record handler is an in-memory backend in the connector process. The workload namespace has no route to that socket. Packets from the workload link are accepted only to TCP 8080 on the proxy interface facing the workload, and rejected otherwise. IPv6 forwarding and output are dropped in the workload namespace. This is one host, not a multi-node cluster.",
}
base = {
    "schema": "tatarus.isolated-baseline.v1",
    "kind": "in-process record handler",
    "note": "Same MemoryBackend read, without Envoy or the processing server.",
}
path = pathlib.Path(deploy)
path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
pathlib.Path(baseline).write_text(json.dumps(base, indent=2, sort_keys=True) + "\n")
print(hashlib.sha256(path.read_bytes()).hexdigest())
PY
deployment_sha="$(python3 -I -B -c 'import hashlib,pathlib,sys; print(hashlib.sha256(pathlib.Path(sys.argv[1]).read_bytes()).hexdigest())' "$qual/deployment.json")"

export TATARUS_ENVOY_BIN="$staged_envoy"
export TATARUS_QUAL_DIR="$qual"
export TATARUS_DEPLOYMENT_SHA256="$deployment_sha"
export TATARUS_COMMIT="$(git rev-parse HEAD)"
export TATARUS_TREE="$(git rev-parse 'HEAD^{tree}')"
python3 -I -B tools/qualification/isolated-envoy/assemble.py "$qual" --prepare "$TATARUS_COMMIT"
ip netns exec tg-px "$bin" --exact isolated_envoy_qualification --ignored --test-threads=1 --nocapture &
test_pid=$!
status=0
wait "$test_pid" || status=$?
test_pid=""
if [[ "$status" -ne 0 ]]; then
  exit "$status"
fi

python3 -I -B tools/qualification/isolated-envoy/assemble.py "$qual"
if [[ -n "${SUDO_USER:-}" && "$SUDO_USER" != "root" ]]; then
  chown -R "$SUDO_USER:" "$qual"
fi
chmod 0700 "$qual"
if [[ -n "${GITHUB_OUTPUT:-}" ]]; then
  printf 'qual_dir=%s\n' "$qual" >> "$GITHUB_OUTPUT"
fi
echo "engineering fixture report: $qual/report.json"
