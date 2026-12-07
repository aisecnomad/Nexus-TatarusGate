"""Inspect production Go dependency graphs for imports of the differential packages."""

import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DIFFERENTIAL = "github.com/aisecnomad/Nexus-TatarusGate/controller/internal/"
ALL_DEPS = '{{.ImportPath}} {{join .Deps " "}}'


def main():
    manifests = subprocess.check_output(
        ["git", "ls-files", "-z", "--", "go.mod", ":(glob)**/go.mod"], cwd=ROOT)
    violations = []
    for manifest in manifests.decode().split("\0"):
        if not manifest:
            continue
        graph = subprocess.check_output(
            ["go", "list", "-buildvcs=false", "-mod=readonly", "-f", ALL_DEPS, "./..."],
            cwd=(ROOT / manifest).parent, text=True)
        for line in graph.splitlines():
            if line.strip():
                package, *dependencies = line.split()
                if package.startswith(DIFFERENTIAL):
                    continue
                for dep in dependencies:
                    if dep.startswith(DIFFERENTIAL):
                        violations.append(f"{package} imports {dep}")
    if violations:
        raise SystemExit("\n".join(violations))
    print("Go production package dependency graphs exclude the differential packages.")


if __name__ == "__main__":
    main()
