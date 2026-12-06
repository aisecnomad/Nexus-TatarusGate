"""Inspect production Go dependency graphs for imports of the differential packages."""

import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DIFFERENTIAL = "github.com/aisecnomad/Nexus-TatarusGate/controller/internal/"
MAIN_DEPS = '{{if eq .Name "main"}}{{.ImportPath}} {{join .Deps " "}}{{end}}'


def main():
    manifests = subprocess.check_output(
        ["git", "ls-files", "-z", "--", "go.mod", ":(glob)**/go.mod"], cwd=ROOT)
    violations = []
    for manifest in manifests.decode().split("\0"):
        if not manifest:
            continue
        graph = subprocess.check_output(
            ["go", "list", "-buildvcs=false", "-mod=readonly", "-f", MAIN_DEPS, "./..."],
            cwd=(ROOT / manifest).parent, text=True)
        for line in graph.splitlines():
            if line.strip():
                binary, *dependencies = line.split()
                for package in [binary, *dependencies]:
                    if package.startswith(DIFFERENTIAL):
                        violations.append(f"{binary} imports {package}")
    if violations:
        raise SystemExit("\n".join(violations))
    print("Go binary dependency graphs exclude the differential packages.")


if __name__ == "__main__":
    main()
