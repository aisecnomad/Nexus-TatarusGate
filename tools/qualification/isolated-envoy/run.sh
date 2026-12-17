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

if [ "$(id -u)" -ne 0 ]; then
  exec sudo -n -E bash "$0" "$@"
fi

envoy_bin="${TATARUS_ENVOY_BIN:-/tmp/tg-envoy/envoy-linux-amd64}"
if [ ! -f "$envoy_bin" ]; then
  echo "missing Envoy binary: $envoy_bin" >&2
  exit 1
fi
pinned="$(sed -n 's/^[[:space:]]*envoySHA[[:space:]]*=[[:space:]]*"\([0-9a-f]\{64\}\)"$/\1/p' examples/envoy-baseline/main.go)"
echo "${pinned}  ${envoy_bin}" | sha256sum --check --strict

user_home=""
if [ -n "${SUDO_USER:-}" ] && [ "${SUDO_USER}" != "root" ]; then
  user_home="$(getent passwd "$SUDO_USER" | cut -d: -f6)"
fi
export PATH="/usr/local/cargo/bin:/usr/sbin:/usr/bin:/bin${user_home:+:${user_home}/.cargo/bin}:${PATH}"
export RUSTUP_HOME="${RUSTUP_HOME:-/usr/local/rustup}"
export CARGO_HOME="${CARGO_HOME:-/usr/local/cargo}"

cleanup() {
  pkill -f 'isolated_qualification-' 2>/dev/null || true
  ip netns del tg-wl 2>/dev/null || true
  ip netns del tg-px 2>/dev/null || true
  ip netns del tg-cn 2>/dev/null || true
}
trap cleanup EXIT
cleanup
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

# Workload to Envoy is the only forwarded path. A direct attempt at the
# connector port, or at the second segment, is rejected here.
ip netns exec tg-px iptables -A INPUT -s 10.88.1.2/32 -p tcp --dport 8080 -j ACCEPT
ip netns exec tg-px iptables -A INPUT -s 10.88.1.2/32 -j REJECT
ip netns exec tg-px iptables -A FORWARD -s 10.88.1.2/32 -j REJECT

qual="${TATARUS_QUAL_DIR:-/tmp/tg-qual}"
rm -rf "$qual"
mkdir -p "$qual/envoy"
chmod 0777 "$qual" "$qual/envoy"

# Build as the invoking user when sudo preserved SUDO_USER, so target/
# stays writable by later non-root commands. The test binary itself runs
# as root inside the proxy namespace.
builder="${SUDO_USER:-}"
build() {
  if [ -n "$builder" ] && [ "$builder" != "root" ]; then
    local home
    home="$(getent passwd "$builder" | cut -d: -f6)"
    runuser -u "$builder" -- env "PATH=${PATH}" "HOME=${home}" "RUSTUP_HOME=${RUSTUP_HOME}" "CARGO_HOME=${CARGO_HOME}" "$@"
  else
    "$@"
  fi
}
build cargo test --locked -p tatarus-extproc-server --test isolated_qualification --no-run
build cargo build --locked -p tatarus-extproc-server -p tatarus-connector -p tatarus-tokend

bin="$(find target/debug -type f -name 'isolated_qualification-*' ! -name '*.d' -executable -printf '%T@ %p\n' | sort -n | awk 'END { print $2 }')"
if [ -z "$bin" ]; then
  echo "qualification test binary was not produced" >&2
  exit 1
fi

sha() { sha256sum "$1" | awk '{print $1}'; }
extproc_bin="$(find target/debug -maxdepth 1 -type f -name tatarus-extproc-server -executable | head -1)"
connector_bin="$(find target/debug -maxdepth 1 -type f -name tatarus-connector -executable | head -1)"
tokend_bin="$(find target/debug -maxdepth 1 -type f -name tatarus-tokend -executable | head -1)"

python3 - "$qual/deployment.json" "$qual/baseline.json" <<PY
import hashlib, json, pathlib, sys
deploy, baseline = sys.argv[1:]
def sha(path):
    return hashlib.sha256(pathlib.Path(path).read_bytes()).hexdigest()
manifest = {
    "schema": "tatarus.isolated-deployment.v1",
    "environment": "isolated-netns-envoy-1.40.2",
    "topology": "one-host-three-netns",
    "envoy_version": "1.40.2",
    "envoy_sha256": sha("${envoy_bin}"),
    "extproc_server_sha256": sha("${extproc_bin}"),
    "connector_sha256": sha("${connector_bin}"),
    "tokend_sha256": sha("${tokend_bin}"),
    "harness_sha256": sha("${bin}"),
    "addresses": {
        "workload": "10.88.1.2",
        "envoy": "10.88.1.1:8080",
        "connector": "127.0.0.1 in tg-px only",
        "second_segment": "10.88.2.2",
    },
    "trust_boundary": "The connector listens on the proxy namespace loopback. The workload namespace has no route to that socket. Packets from the workload link are accepted only to TCP 8080 and rejected otherwise. This is one host, not a multi-node cluster.",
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

# Policy-engine falsifier for an evaluation error. This is the engine the
# path loads. The faulted rule is not installed on the route.
set +e
build cargo test --locked -p tatarus-policy --test errors_deny -- --exact an_evaluation_error_in_a_floor_forbid_is_a_deny_even_though_a_permit_matches --color never >"$qual/policy-error.log" 2>&1
policy_status=$?
set -e
if [ "$policy_status" -ne 0 ]; then
  echo "policy evaluation-error test failed" >&2
  cat "$qual/policy-error.log" >&2
  exit 1
fi

export TATARUS_ENVOY_BIN="$envoy_bin"
export TATARUS_QUAL_DIR="$qual"
export TATARUS_DEPLOYMENT_SHA256="$deployment_sha"
export TATARUS_COMMIT="$(git rev-parse HEAD)"
ip netns exec tg-px "$bin" --exact isolated_envoy_qualification --ignored --test-threads=1 --nocapture

python3 tools/qualification/isolated-envoy/assemble.py "$qual"
echo "qualification report: $qual/report.json"
