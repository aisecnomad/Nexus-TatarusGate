"""Require reviewed license expressions for the Linux x86_64 dependency graph."""

import json
import sys

# Exact SPDX expressions avoid treating AND as OR. Legacy spellings get explicit review.
REVIEWED = {
    "(MIT OR Apache-2.0) AND Unicode-3.0",
    "Apache-2.0 OR BSL-1.0",
    "Apache-2.0 OR MIT",
    "Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT",
    "BSD-3-Clause",
    "MIT",
    "MIT OR Apache-2.0",
    "MIT/Apache-2.0",
    "Unlicense OR MIT",
}

metadata = json.load(sys.stdin)
resolved = {node["id"] for node in metadata["resolve"]["nodes"]}
unreviewed = sorted(
    f'{package["name"]}@{package["version"]}: {package["license"]}'
    for package in metadata["packages"]
    if package["id"] in resolved and package["license"] not in REVIEWED
)
if unreviewed:
    sys.exit("Unreviewed license declarations:\n" + "\n".join(unreviewed))
print(f"License declarations passed for {len(resolved)} resolved packages.")
