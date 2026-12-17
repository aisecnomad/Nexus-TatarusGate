#!/bin/bash
# Isolated Release 1a qualification for the stock Envoy path.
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

envoy_bin="${TATARUS_ENVOY_BIN:-/tmp/tg-envoy/envoy-linux-amd64}"
if [ ! -f "$envoy_bin" ]; then
  echo "missing Envoy binary: $envoy_bin" >&2
  exit 1
fi
pinned="$(sed -n 's/^[[:space:]]*envoySHA[[:space:]]*=[[:space:]]*"\([0-9a-f]\{64\}\)"$/\1/p' examples/envoy-baseline/main.go)"
echo "${pinned}  ${envoy_bin}" | sha256sum --check --strict

# Compile with the caller's toolchain. GitHub-hosted runners install rustup
# under that user's home. Forcing RUSTUP_HOME=/usr/local/rustup after sudo
# makes cargo try to create a root-owned directory and fail.
if [ "${TATARUS_QUAL_BUILT:-}" != "1" ]; then
  cargo test --locked -p tatarus-extproc-server --test isolated_qualification --no-run
  cargo build --locked -p tatarus-extproc-server -p tatarus-connector -p tatarus-tokend
  policy_log="$(mktemp)"
  if ! cargo test --locked -p tatarus-policy --test errors_deny -- --exact an_evaluation_error_in_a_floor_forbid_is_a_deny_even_though_a_permit_matches --color never \
    >"$policy_log" 2>&1; then
    cat "$policy_log" >&2
    rm -f "$policy_log"
    exit 1
  fi
  rm -f "$policy_log"
  if [ "$(id -u)" -ne 0 ]; then
    # Do not carry a caller-chosen output directory into the root process.
    unset TATARUS_QUAL_DIR
    exec sudo -n -E TATARUS_QUAL_BUILT=1 bash "$0" "$@"
  fi
fi

pidfile=/run/tatarus-isolated-qual.pid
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
  ip netns del tg-wl 2>/dev/null || true
  ip netns del tg-px 2>/dev/null || true
  ip netns del tg-cn 2>/dev/null || true
}
trap cleanup EXIT
if [[ -f "$pidfile" ]]; then
  kill_tree "$(cat "$pidfile")"
  rm -f "$pidfile"
fi
cleanup
trap cleanup EXIT
sleep 0.2

ip netns add tg-wl
ip netns add tg-px
ip netns add tg-cn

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

# Workload to Envoy is the only forwarded path. Match the arrival
# interface as well as the source address. A direct attempt at the
# connector port, or at the second segment, is rejected here.
ip netns exec tg-px iptables -A INPUT -i tg-px-wl -s 10.88.1.2/32 -p tcp --dport 8080 -j ACCEPT
ip netns exec tg-px iptables -A INPUT -i tg-px-wl -s 10.88.1.2/32 -j REJECT
ip netns exec tg-px iptables -A FORWARD -i tg-px-wl -s 10.88.1.2/32 -j REJECT

qual="$(mktemp -d /tmp/tg-qual.XXXXXXXX)"
chmod 0700 "$qual"
mkdir -p "$qual/envoy"
chmod 0700 "$qual/envoy"

bin="$(find target/debug -type f -name 'isolated_qualification-*' ! -name '*.d' -executable -printf '%T@ %p\n' | sort -n | awk 'END { print $2 }')"
if [ -z "$bin" ]; then
  echo "qualification test binary was not produced" >&2
  exit 1
fi

sha() { sha256sum "$1" | awk '{print $1}'; }
extproc_bin="$(find target/debug -maxdepth 1 -type f -name tatarus-extproc-server -executable | head -1)"
connector_bin="$(find target/debug -maxdepth 1 -type f -name tatarus-connector -executable | head -1)"
tokend_bin="$(find target/debug -maxdepth 1 -type f -name tatarus-tokend -executable | head -1)"

python3 - "$qual/deployment.json" "$qual/baseline.json" \
  "$envoy_bin" "$extproc_bin" "$connector_bin" "$tokend_bin" "$bin" <<'PY'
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
deployment_sha="$(python3 -c 'import hashlib,pathlib,sys; print(hashlib.sha256(pathlib.Path(sys.argv[1]).read_bytes()).hexdigest())' "$qual/deployment.json")"

export TATARUS_ENVOY_BIN="$envoy_bin"
export TATARUS_QUAL_DIR="$qual"
export TATARUS_DEPLOYMENT_SHA256="$deployment_sha"
export TATARUS_COMMIT="$(git rev-parse HEAD)"
export TATARUS_TREE="$(git rev-parse 'HEAD^{tree}')"
ip netns exec tg-px "$bin" --exact isolated_envoy_qualification --ignored --test-threads=1 --nocapture &
test_pid=$!
umask 077
printf '%s\n' "$test_pid" > "$pidfile"
wait "$test_pid"
status=$?
test_pid=""
rm -f "$pidfile"
if [[ "$status" -ne 0 ]]; then
  exit "$status"
fi

python3 tools/qualification/isolated-envoy/assemble.py "$qual"
if [[ -n "${SUDO_USER:-}" && "$SUDO_USER" != "root" ]]; then
  chown -R "$SUDO_USER:" "$qual"
fi
chmod 0700 "$qual"
if [[ -n "${GITHUB_OUTPUT:-}" ]]; then
  printf 'qual_dir=%s\n' "$qual" >> "$GITHUB_OUTPUT"
fi
echo "qualification report: $qual/report.json"
