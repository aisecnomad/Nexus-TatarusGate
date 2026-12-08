#!/usr/bin/env python3
"""Fail unless every GitHub Actions workflow in this repository is pinned and least-privilege.

Rules (each failure names the file and line):

1. Every ``uses:`` of a remote action (block-style or flow-style) is pinned to a
   full 40-hex commit SHA. A tag or branch can be moved; a commit cannot.
   ``docker://`` images must carry a valid ``@sha256:<64-hex>`` digest. Local
   actions (``./``) are exempt.
   One reviewed exception: the SLSA reusable builders
   (``slsa-framework/slsa-github-generator/.github/workflows/*_slsa3.yml``)
   must be called by their release tag ``@vX.Y.Z``.
2. Every workflow declares a top-level ``permissions:`` block with strictly
   read-only or empty scopes (never ``write-all`` or top-level ``: write``).
   Job-level ``: write`` permissions are refused unless explicitly allowlisted
   in ``ALLOWED_WRITE_SCOPES``. ``pull_request_target:`` triggers are refused.
3. Every ``actions/checkout`` step sets ``persist-credentials: false`` inside
   its own step (outside YAML comments), so the token is not written into
   ``.git/config`` where later steps can read it.

A ``# vX.Y.Z`` comment after a pinned SHA is recommended so a reader can see
which release the SHA came from; its absence is reported as a warning only,
because the comment is documentation and the SHA is the control.

Standard library only: this script must run before anything is installed.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

SHA_RE = re.compile(r"^[0-9a-f]{40}$")
DOCKER_PIN_RE = re.compile(r"^docker://[^@\s]+@sha256:[0-9a-f]{64}$")
SLSA_BUILDER_RE = re.compile(
    r"^slsa-framework/slsa-github-generator/\.github/workflows/[a-z0-9_]+_slsa3\.yml$"
)
RELEASE_TAG_RE = re.compile(r"^v[0-9]+\.[0-9]+\.[0-9]+$")
TAG_COMMENT_RE = re.compile(r"#\s*v?\d+(\.\d+)*")
USES_ANY_RE = re.compile(
    r"""(?:^|[\s,{])uses:\s*(?P<quote>["']?)(?P<ref>[^\s"',}]+)(?P=quote)"""
)
BLOCK_USES_RE = re.compile(
    r"""^(?P<indent>\s*)(?P<dash>-\s+)?uses:\s*["']?(?P<ref>[^\s"'#]+)["']?\s*(?P<comment>#.*)?$"""
)
FLOW_USES_RE = re.compile(
    r"""^(?P<indent>\s*)(?P<dash>-\s+)?\{(?P<body>.*)\}\s*(?P<comment>#.*)?$"""
)
STEP_START_RE = re.compile(r"^(\s*)-\s")
TOP_PERMISSIONS_RE = re.compile(r"^permissions:\s*(?P<val>.*?)\s*$")
JOB_HEADER_RE = re.compile(r"^  (?P<name>[A-Za-z0-9_-]+):\s*$")
JOB_PERMISSIONS_RE = re.compile(r"^    permissions:\s*(?P<val>.*?)\s*$")
PERM_ENTRY_RE = re.compile(r"^\s*(?P<scope>[a-z][a-z0-9-]*)\s*:\s*(?P<level>\S+)\s*$")
BLOCK_SCALAR_START_RE = re.compile(r":\s*[|>][+-0-9]*\s*$")

# Explicit least-privilege allowlist for job-level write scopes.
# Top-level permissions may never contain write scopes.
ALLOWED_WRITE_SCOPES: dict[tuple[str, str], set[str]] = {
    ("slsa-provenance.yml", "provenance"): {"id-token", "contents"},
    ("scorecard.yml", "analysis"): {"id-token", "security-events"},
    ("pr-labeler.yml", "labeler"): {"pull-requests"},
}


def strip_yaml_comment(line: str) -> str:
    """Strip an unquoted YAML `#` comment while preserving quoted `#` characters."""
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if in_double and ch == "\\":
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or line[idx - 1].isspace():
                return line[:idx].rstrip()
    return line


def workflow_files(root: Path) -> list[Path]:
    directory = root / ".github" / "workflows"
    if not directory.is_dir():
        return []
    return sorted(p for p in directory.iterdir() if p.suffix in {".yml", ".yaml"} and p.is_file())


def yaml_code_mask(lines: list[str]) -> list[bool]:
    """Return True for lines that are YAML structure (not inside block scalars like `run: |`)."""
    mask: list[bool] = []
    scalar_indent: int | None = None
    for line in lines:
        stripped = line.strip()
        if scalar_indent is not None:
            if not stripped:
                mask.append(False)
                continue
            indent = len(line) - len(line.lstrip(" "))
            if indent > scalar_indent:
                mask.append(False)
                continue
            scalar_indent = None
        code = strip_yaml_comment(line)
        mask.append(True)
        if BLOCK_SCALAR_START_RE.search(code):
            scalar_indent = len(line) - len(line.lstrip(" "))
    return mask


def step_block(lines: list[str], is_yaml: list[bool], start: int, step_indent: int) -> list[str]:
    """YAML-stripped lines belonging to the step that starts at `start` (exclusive)."""
    block: list[str] = []
    for idx in range(start + 1, len(lines)):
        line = lines[idx]
        if not is_yaml[idx]:
            continue
        code = strip_yaml_comment(line)
        if not code.strip():
            continue
        indent = len(line) - len(line.lstrip(" "))
        if indent <= step_indent:
            break
        block.append(code)
    return block


def parse_inline_permissions(raw: str) -> dict[str, str] | str | None:
    val = raw.strip()
    if val in ("{}", "read-all", "write-all"):
        return val
    if val.startswith("{") and val.endswith("}"):
        inner = val[1:-1].strip()
        if not inner:
            return "{}"
        parsed: dict[str, str] = {}
        for part in inner.split(","):
            m = PERM_ENTRY_RE.match(part)
            if not m:
                return None
            parsed[m.group("scope")] = m.group("level")
        return parsed
    return None


def check_permissions(
    path: Path, lines: list[str], is_yaml: list[bool], errors: list[str]
) -> None:
    has_top_permissions = False
    current_job: str | None = None
    in_jobs = False
    idx = 0
    n = len(lines)

    while idx < n:
        if not is_yaml[idx]:
            idx += 1
            continue
        raw_line = lines[idx]
        code = strip_yaml_comment(raw_line)
        line_no = idx + 1

        if not code.strip():
            idx += 1
            continue

        if re.match(r"^jobs:\s*$", code):
            in_jobs = True
            current_job = None
            idx += 1
            continue

        if in_jobs:
            jm = JOB_HEADER_RE.match(code)
            if jm:
                current_job = jm.group("name")
                idx += 1
                continue
            if not raw_line.startswith(" "):
                in_jobs = False
                current_job = None

        top_m = TOP_PERMISSIONS_RE.match(code) if not in_jobs else None
        job_m = JOB_PERMISSIONS_RE.match(code) if in_jobs and current_job else None
        m = top_m or job_m
        if m:
            is_top = top_m is not None
            if is_top:
                has_top_permissions = True
            val = m.group("val").strip()
            perm_indent = len(raw_line) - len(raw_line.lstrip(" "))
            scopes: dict[str, str] = {}
            if val:
                parsed = parse_inline_permissions(val)
                if parsed == "write-all":
                    errors.append(
                        f"{path}:{line_no}: permissive `permissions: write-all` is forbidden"
                    )
                elif isinstance(parsed, dict):
                    scopes = parsed
                elif parsed is None:
                    errors.append(
                        f"{path}:{line_no}: unrecognized `permissions:` specification `{val}`"
                    )
            else:
                j = idx + 1
                while j < n:
                    if not is_yaml[j]:
                        j += 1
                        continue
                    sub_raw = lines[j]
                    sub_code = strip_yaml_comment(sub_raw)
                    if not sub_code.strip():
                        j += 1
                        continue
                    sub_indent = len(sub_raw) - len(sub_raw.lstrip(" "))
                    if sub_indent <= perm_indent:
                        break
                    pm = PERM_ENTRY_RE.match(sub_code)
                    if pm:
                        scopes[pm.group("scope")] = pm.group("level")
                    else:
                        errors.append(
                            f"{path}:{j + 1}: unrecognized permission entry `{sub_code.strip()}`"
                        )
                    j += 1
                idx = j - 1

            allowed_writes = (
                set()
                if is_top
                else ALLOWED_WRITE_SCOPES.get((path.name, current_job or ""), set())
            )
            for scope, level in scopes.items():
                if level not in {"read", "write", "none"}:
                    errors.append(
                        f"{path}:{line_no}: invalid permission level `{scope}: {level}`"
                    )
                elif level == "write" and scope not in allowed_writes:
                    where_scope = "top-level" if is_top else f"job `{current_job}`"
                    errors.append(
                        f"{path}:{line_no}: unallowlisted write permission `{scope}: write` in {where_scope}"
                    )
        idx += 1

    if not has_top_permissions:
        errors.append(
            f"{path}:1: no top-level `permissions:` block; declare the least the workflow needs"
        )


def validate_uses_ref(
    path: Path, line_no: int, ref: str, comment: str, errors: list[str], warnings: list[str]
) -> str | None:
    """Validate one action reference. Returns canonical `owner/repo` for commit-pinned actions."""
    where = f"{path}:{line_no}"
    if ref.startswith("./"):
        return None
    if ref.startswith("docker://"):
        if not DOCKER_PIN_RE.fullmatch(ref):
            errors.append(
                f"{where}: docker image `{ref}` is not pinned by a full @sha256:<64-hex> digest"
            )
        return None
    if "@" not in ref:
        errors.append(f"{where}: `{ref}` has no version; pin it to a full commit SHA")
        return None
    action, _, version = ref.rpartition("@")
    if SLSA_BUILDER_RE.match(action):
        if not RELEASE_TAG_RE.match(version):
            errors.append(
                f"{where}: SLSA builder `{action}` must be called by its release tag `vX.Y.Z`, not `{version}`: "
                "the generator derives the builder id from the calling ref"
            )
        return None
    if not SHA_RE.match(version):
        errors.append(f"{where}: `{action}` is pinned to `{version}`, not a 40-hex commit SHA")
    elif not TAG_COMMENT_RE.search(comment):
        warnings.append(
            f"{where}: `{action}` has no `# vX.Y.Z` comment naming the release the SHA came from"
        )
    return action


def _step_has_persist_credentials_false(step_lines: list[str], step_key_indent: int) -> bool:
    """Return True iff the step sets `persist-credentials: false` inside its own `with:` mapping."""
    with_indent: int | None = None
    for raw_line in step_lines:
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        dash_match = re.match(r"^(?P<indent>\s*)-\s+(?P<rest>.*)$", raw_line)
        if dash_match:
            col = len(dash_match.group("indent")) + (
                len(raw_line) - len(dash_match.group("indent")) - len(dash_match.group("rest"))
            )
            content = dash_match.group("rest")
        else:
            col = len(raw_line) - len(raw_line.lstrip(" "))
            content = raw_line.lstrip(" ")

        cleaned = strip_yaml_comment(content).strip()
        if not cleaned:
            continue

        if with_indent is not None:
            if col <= with_indent:
                with_indent = None
            else:
                if re.match(r"^persist-credentials\s*:\s*false$", cleaned):
                    return True
                continue

        if col == step_key_indent:
            with_match = re.match(r"^with\s*:\s*(?P<rest>.*)$", cleaned)
            if with_match:
                rest = with_match.group("rest").strip()
                if not rest:
                    with_indent = col
                elif rest.startswith("{") and rest.endswith("}"):
                    inner = rest[1:-1]
                    for entry in inner.split(","):
                        if re.match(r"^persist-credentials\s*:\s*false$", entry.strip()):
                            return True
    return False


def check_file(path: Path) -> tuple[list[str], list[str]]:
    errors: list[str] = []
    warnings: list[str] = []
    text = path.read_text(encoding="utf-8")
    lines = text.splitlines()
    is_yaml = yaml_code_mask(lines)

    check_permissions(path, lines, is_yaml, errors)

    in_on = False
    for number, line in enumerate(lines, start=1):
        if not is_yaml[number - 1]:
            continue
        code = strip_yaml_comment(line)
        stripped = code.strip()
        if not stripped:
            continue

        if re.match(r"^on\s*:", code):
            in_on = True
        elif not line.startswith(" ") and not line.startswith("-"):
            in_on = False

        if (in_on or re.match(r"^on\s*:", code)) and re.search(r"\bpull_request_target\b", code):
            errors.append(
                f"{path}:{number}: `pull_request_target` workflow trigger is forbidden"
            )

        comment = ""
        if len(code) < len(line):
            comment = line[len(code):].strip()

        bm = BLOCK_USES_RE.match(line)
        if bm:
            ref = bm.group("ref")
            action = validate_uses_ref(
                path, number, ref, bm.group("comment") or "", errors, warnings
            )
            if action and action.split("/")[:2] == ["actions", "checkout"]:
                if bm.group("dash"):
                    step_indent = len(bm.group("indent"))
                    step_key_indent = step_indent + len(bm.group("dash"))
                else:
                    uses_indent = len(bm.group("indent"))
                    step_key_indent = uses_indent
                    step_indent = max(0, uses_indent - 2)
                preceding: list[str] = []
                if not bm.group("dash"):
                    uses_indent = len(bm.group("indent"))
                    prev_rev: list[str] = []
                    for prev_idx in range(number - 2, -1, -1):
                        if not is_yaml[prev_idx]:
                            continue
                        prev_raw = lines[prev_idx]
                        prev_code = strip_yaml_comment(prev_raw)
                        if not prev_code.strip():
                            continue
                        prev_indent = len(prev_raw) - len(prev_raw.lstrip(" "))
                        if STEP_START_RE.match(prev_raw) and prev_indent < uses_indent:
                            step_indent = prev_indent
                            prev_rev.append(prev_code)
                            break
                        if prev_indent < uses_indent:
                            break
                        prev_rev.append(prev_code)
                    preceding = list(reversed(prev_rev))
                block = step_block(lines, is_yaml, number - 1, step_indent)
                if not _step_has_persist_credentials_false(preceding + [code] + block, step_key_indent):
                    errors.append(
                        f"{path}:{number}: actions/checkout without `persist-credentials: false`"
                    )
            continue

        # Catch flow-style `- { uses: ... }` or inline `uses:` mappings
        fm = FLOW_USES_RE.match(code)
        uses_matches = list(USES_ANY_RE.finditer(code))
        if uses_matches:
            for um in uses_matches:
                ref = um.group("ref")
                action = validate_uses_ref(path, number, ref, comment, errors, warnings)
                if action and action.split("/")[:2] == ["actions", "checkout"]:
                    step_indent = len(fm.group("indent")) if fm and fm.group("dash") else len(line) - len(line.lstrip(" "))
                    block = step_block(lines, is_yaml, number - 1, step_indent)
                    combined = [code] + block
                    if not any(
                        re.search(r"\bpersist-credentials:\s*false\b", l) for l in combined
                    ):
                        errors.append(
                            f"{path}:{number}: actions/checkout without `persist-credentials: false`"
                        )

    return errors, warnings


def main(argv: list[str]) -> int:
    root = Path(argv[1]) if len(argv) > 1 else Path.cwd()
    files = workflow_files(root)
    if not files:
        print(f"no workflows under {root / '.github' / 'workflows'}")
        return 0
    all_errors: list[str] = []
    all_warnings: list[str] = []
    for path in files:
        errors, warnings = check_file(path)
        all_errors.extend(errors)
        all_warnings.extend(warnings)
    for warning in all_warnings:
        print(f"warning: {warning}")
    for error in all_errors:
        print(f"error: {error}")
    print(
        f"checked {len(files)} workflow file(s): {len(all_errors)} error(s), {len(all_warnings)} warning(s)"
    )
    return 1 if all_errors else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
