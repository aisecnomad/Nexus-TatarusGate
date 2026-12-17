#!/usr/bin/env bash
# Lint the chart and reject a rendered manifest that shares the processor key
# with Envoy or leaves private material group-readable.
set -euo pipefail
root=$(git -C "$(dirname "$0")" rev-parse --show-toplevel)
chart="$root/deploy/helm/commissioned-tatarusgate"
helm=${HELM:-helm}
"$helm" lint --strict "$chart" -f "$chart/ci/render-values.yaml"
rendered=$(mktemp)
trap 'rm -f "$rendered"' EXIT
"$helm" template review "$chart" -f "$chart/ci/render-values.yaml" > "$rendered"

"${CHART_PYTHON:-python3}" -I -B "$chart/ci/check_mounts.py" "$rendered"
python3 -I - "$rendered" <<'PY'
import sys
from pathlib import Path

text = Path(sys.argv[1]).read_text()
failures = []

def require(condition, message):
    if not condition:
        failures.append(message)

require("docker.io/library/tatarusgate" not in text, "rendered chart still names docker.io/library/tatarusgate")
require("forwarder" not in text, "rendered chart still shares a forwarder identity")
require("defaultMode: 288" not in text and "defaultMode: 0440" not in text, "a volume still requests mode 0440")
require("defaultMode: 256" in text or "defaultMode: 0400" in text, "private volumes do not request mode 0400")
require("/run/tatarus/identity/tls.key" in text, "processor server key path missing")
require("/run/tatarus/envoy-client/tls.key" in text, "envoy client key path missing")
require("--envoy-client-certificate-chain" in text, "processor is not given a distinct envoy client certificate")
require("--envoy-client-private-key" in text, "processor is not given a distinct envoy client key")
require('"--wal-access-version","1"' in text, "processor WAL version pin missing")
require('"--wal-access-sha256","' + '3' * 64 + '"' in text, "processor WAL digest pin missing")
require('"--security-adapters","/run/tatarus/identity/security-adapters.json"' in text, "security adapters missing")
require("--evaluation-adapters" not in text, "evaluation adapters enabled by default")
require("envoy-client-identity" in text, "envoy client secret is not projected")
require("/run/tatarus/envoy-client/" in text, "envoy upstream does not use the envoy client certificate")

if failures:
    print("\n".join(failures), file=sys.stderr)
    sys.exit(1)
print("chart render checks passed")
PY

# Both the signed identities and the mounted Secret references must differ.
for override in envoyClientSecret=review-processor-identity identitySecrets.gateway=review-processor-identity envoyClientSecret=review-gateway-identity; do
  if "$helm" template review "$chart" -f "$chart/ci/render-values.yaml" \
    --set-string "$override" >/dev/null 2>"$rendered"; then
    echo "duplicate identity Secrets were accepted" >&2
    exit 1
  fi
  grep -q "distinct identity Secrets" "$rendered"
done

if "$helm" template review "$chart" -f "$chart/ci/render-values.yaml" \
  --set identities.envoyClient=spiffe://tatarus.example/ns/gateway/sa/processor >/dev/null 2>"$rendered"; then
  echo "duplicate processor and envoy client SPIFFE IDs were accepted" >&2
  exit 1
fi
grep -q "distinct SPIFFE IDs" "$rendered"

"$helm" template review "$chart" -f "$chart/ci/render-values.yaml" --set adapterMode=evaluation > "$rendered"
"${CHART_PYTHON:-python3}" -I -B "$chart/ci/check_mounts.py" "$rendered"
grep -q -- '--evaluation-adapters' "$rendered"
if grep -q -- '--security-adapters' "$rendered"; then
  echo "both adapter modes were enabled" >&2
  exit 1
fi
for bad in wal.accessVersion=0 wal.accessSha256=invalid wal.accessSha256="$(printf '%064d' 0)" adapterMode=invalid; do
  if "$helm" template review "$chart" -f "$chart/ci/render-values.yaml" --set-string "$bad" >/dev/null 2>"$rendered"; then
    echo "invalid adapter mode or access pin was accepted" >&2
    exit 1
  fi
done
