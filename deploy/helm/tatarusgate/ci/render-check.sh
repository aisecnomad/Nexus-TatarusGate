#!/usr/bin/env bash
# Lint the chart and reject a rendered manifest that shares the processor key
# with Envoy or leaves private material group-readable.
set -euo pipefail
root=$(git -C "$(dirname "$0")" rev-parse --show-toplevel)
chart="$root/deploy/helm/tatarusgate"
armed_values="$chart/ci/armed-render-values.yaml"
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
"$yaml_python" -I -B "$root/tools/helm/test_chart.py" --helm "$helm"

# Verify securityAdaptersConfig mode renders --security-adapters cleanly.
"$helm" template review "$chart" -f "$chart/ci/render-values.yaml" \
  -f "$armed_values" > "$rendered"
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
  -f "$armed_values" --set evaluationAdapters=true >/dev/null 2>"$rendered"; then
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

# Duplicate role Secrets, ConfigMaps, and PVCs must fail closed in all modes.
for override in \
  "identitySecrets.connector=review-tokend-identity" \
  "backendCredentialSecret=review-connector-identity" \
  "tokenKeyStoreSecret=review-tokend-identity" \
  "configMaps.connector=review-tokend-config" \
  "existingClaims.processor=shared-pvc,existingClaims.revocation=shared-pvc"; do
  if "$helm" template review "$chart" -f "$chart/ci/render-values.yaml" \
    --set-string "$override" >/dev/null 2>"$rendered"; then
    echo "unsafe override was accepted: $override" >&2
    exit 1
  fi
done

# The original role may have moved to a new claim since the PVC was created.
for override in \
  "existingClaims.processor=state-review-wal-0-0" \
  "existingClaims.connector=state-review-processor-0" \
  "existingClaims.processor=state-review-wal-0-0,existingClaims.wal-0=restored-wal" \
  "existingClaims.connector=state-review-processor-0,existingClaims.processor=restored-processor"; do
  if "$helm" template review "$chart" -f "$chart/ci/render-values.yaml" \
    --set-string "$override" >/dev/null 2>"$rendered"; then
    echo "cross-role PVC adoption was accepted: $override" >&2
    exit 1
  fi
  grep -q "cannot adopt PVC" "$rendered"
done

# A role may adopt the claim its own StatefulSet would have generated.
"$helm" template review "$chart" -f "$chart/ci/render-values.yaml" \
  --set-string "existingClaims.processor=state-review-processor-0" > "$rendered"

# Production mode (securityAdaptersConfig) must name caller namespaces with the
# immutable kubernetes.io/metadata.name label, and must reject caller/tokenEntry
# namespace collisions (even when extra labels differ) and release-namespace
# selection.
for override in \
  "client.namespaceLabels.role=agents,client.podLabels.app=agent" \
  "tokenEntry.namespaceLabels.role=edge,tokenEntry.podLabels.app=edge" \
  "client.namespaceLabels.role=shared,client.podLabels.app=agent,tokenEntry.namespaceLabels.role=shared,tokenEntry.podLabels.app=edge" \
  "client.namespaceLabels.kubernetes\\.io/metadata\\.name=agents,client.podLabels.app=agent,tokenEntry.namespaceLabels.kubernetes\\.io/metadata\\.name=agents,tokenEntry.namespaceLabels.tier=edge,tokenEntry.podLabels.app=edge" \
  "client.namespaceLabels.kubernetes\\.io/metadata\\.name=,client.podLabels.app=agent" \
  "client.namespaceLabels.kubernetes\\.io/metadata\\.name=default,client.podLabels.app=agent" \
  "tokenEntry.namespaceLabels.kubernetes\\.io/metadata\\.name=default,tokenEntry.podLabels.app=edge"; do
  if "$helm" template review "$chart" -f "$chart/ci/render-values.yaml" \
    -f "$armed_values" \
    --set-string "$override" >/dev/null 2>"$rendered"; then
    echo "unsafe production caller override was accepted: $override" >&2
    exit 1
  fi
  if ! grep -Eq 'namespaceLabels must name|must select distinct namespaces|must not select the release namespace' "$rendered"; then
    echo "production caller override failed for an unrelated reason: $override" >&2
    cat "$rendered" >&2
    exit 1
  fi
done

# Production mode accepts distinct non-release caller namespaces named by
# kubernetes.io/metadata.name, with or without further namespace labels.
"$helm" template review "$chart" -f "$chart/ci/render-values.yaml" \
  -f "$armed_values" \
  --set-string "client.namespaceLabels.kubernetes\\.io/metadata\\.name=agents,client.namespaceLabels.tier=agents,client.podLabels.app=agent,tokenEntry.namespaceLabels.kubernetes\\.io/metadata\\.name=edge,tokenEntry.podLabels.app=edge" > "$rendered"

# Isolated evaluation mode permits single-namespace rehearsal callers (kind_read.py).
"$helm" template review "$chart" -f "$chart/ci/render-values.yaml" \
  --namespace commissioned-read \
  --set-string "client.namespaceLabels.kubernetes\\.io/metadata\\.name=commissioned-read,client.podLabels.app=caller,tokenEntry.namespaceLabels.kubernetes\\.io/metadata\\.name=commissioned-read,tokenEntry.podLabels.app=caller" > "$rendered"

"$helm" template review "$chart" -f "$chart/ci/render-values.yaml" \
  --set bootstrap.backend=true --set bootstrap.notAfter=9999999999000 > "$rendered"
python3 -I - "$rendered" <<'PY'
import sys
from pathlib import Path

text = Path(sys.argv[1]).read_text()
idx = text.find("name: seed\n")
if idx < 0 or "defaultMode: 0400" not in text[idx : idx + 300]:
    raise SystemExit("seed ConfigMap volume missing defaultMode: 0400")
PY

# The envoy client SPIFFE ID is not printed into the manifest. It is still
# required, and it must not reuse the processor's ID.
if "$helm" template review "$chart" -f "$chart/ci/render-values.yaml" \
  --set identities.envoyClient=spiffe://tatarus.example/ns/gateway/sa/processor >/dev/null 2>"$rendered"; then
  echo "duplicate processor and envoy client SPIFFE IDs were accepted" >&2
  exit 1
fi
grep -q "distinct SPIFFE IDs" "$rendered"
