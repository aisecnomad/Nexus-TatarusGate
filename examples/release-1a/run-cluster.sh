#!/usr/bin/env bash
# Isolated, throwaway engineering cluster. Never uses the caller's kubeconfig.
set -euo pipefail
if [ "$#" != 5 ]; then
  echo "Usage: $0 ENGINEERING_ARTIFACT_DIR FIXTURE_TEST_BINARY HELM PYTHON OUTPUT_DIR" >&2
  exit 2
fi
exec "$4" -B "$(dirname "$0")/run_cluster.py" \
  --artifacts "$1" --fixture-test "$2" --helm "$3" --output "$5"
