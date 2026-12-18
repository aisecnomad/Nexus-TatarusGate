#!/usr/bin/env bash
# Lint the chart and reject a rendered manifest that shares the processor key
# with Envoy or leaves private material group-readable.
set -euo pipefail
root=$(git -C "$(dirname "$0")" rev-parse --show-toplevel)
chart="$root/deploy/helm/tatarusgate"
helm=${HELM:-helm}
"$helm" lint --strict "$chart" -f "$chart/ci/render-values.yaml"
rendered=$(mktemp)
trap 'rm -f "$rendered"' EXIT
"$helm" template review "$chart" -f "$chart/ci/render-values.yaml" > "$rendered"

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
require("envoy-client-identity" in text, "envoy client secret is not projected")
# The gateway container must not receive the processor identity secret.
gateway = text.split("name: gateway\n", 1)[-1].split("name: processor\n", 1)[0]
require("processor-identity" not in gateway, "gateway container spec references the processor identity")
require("/run/tatarus/envoy-client/" in text, "envoy upstream does not use the envoy client certificate")

if failures:
    print("\n".join(failures), file=sys.stderr)
    sys.exit(1)
print("chart render checks passed")
PY

yaml_python=${CHART_PYTHON:-python3}
if ! "$yaml_python" -I -c 'import yaml' >/dev/null 2>&1 && [[ -x /usr/bin/python3 ]]; then
  yaml_python=/usr/bin/python3
fi
"$yaml_python" -I "$chart/ci/check_mounts.py" "$rendered"
"$yaml_python" -I "$root/tools/helm/test_chart.py" --helm "$helm"

# Verify securityAdaptersConfig mode renders --security-adapters cleanly.
"$helm" template review "$chart" -f "$chart/ci/render-values.yaml" \
  --set evaluationAdapters=false \
  --set securityAdaptersConfig=security-adapters.json > "$rendered"
grep -q '"/run/tatarus/config/security-adapters.json"' "$rendered"

# Omitting both securityAdaptersConfig and evaluationAdapters must fail closed.
if "$helm" template review "$chart" -f "$chart/ci/render-values.yaml" \
  --set evaluationAdapters=false >/dev/null 2>"$rendered"; then
  echo "chart rendered without security adapters or explicit evaluationAdapters=true" >&2
  exit 1
fi
grep -q "securityAdaptersConfig" "$rendered"

# Combining securityAdaptersConfig with evaluationAdapters=true must fail closed.
if "$helm" template review "$chart" -f "$chart/ci/render-values.yaml" \
  --set securityAdaptersConfig=security-adapters.json >/dev/null 2>"$rendered"; then
  echo "chart accepted both securityAdaptersConfig and evaluationAdapters=true" >&2
  exit 1
fi
grep -q "cannot be combined" "$rendered"

# All-zero walAccess.sha256 must fail closed.
if "$helm" template review "$chart" -f "$chart/ci/render-values.yaml" \
  --set-string walAccess.sha256=0000000000000000000000000000000000000000000000000000000000000000 >/dev/null 2>"$rendered"; then
  echo "chart accepted an all-zero walAccess.sha256 pin" >&2
  exit 1
fi

# The envoy client SPIFFE ID is not printed into the manifest. It is still
# required, and it must not reuse the processor's ID.
if "$helm" template review "$chart" -f "$chart/ci/render-values.yaml" \
  --set identities.envoyClient=spiffe://tatarus.example/ns/gateway/sa/processor >/dev/null 2>"$rendered"; then
  echo "duplicate processor and envoy client SPIFFE IDs were accepted" >&2
  exit 1
fi
grep -q "distinct SPIFFE IDs" "$rendered"
