"""Enforce supply-chain pin and least-privilege invariants on GitHub workflows.

Checks enforced across every ``.github/workflows/*.yml`` / ``.yaml`` file:
1. Every ``uses:`` action reference is pinned to a full 40-hex commit SHA
   (or ``docker://...@sha256:<64-hex>`` for container actions). Canonical
   self-repository references (``$/``) use the workflow's revision; legacy
   repository-local actions (``./``) are exempt.
   One reviewed exception: the SLSA reusable builders
   (``slsa-framework/slsa-github-generator/.github/workflows/*_slsa3.yml``)
   must be called by their release tag ``@vX.Y.Z``.
2. Every workflow declares a top-level ``permissions:`` block with strictly
   read-only or empty scopes (never ``write-all`` or top-level ``: write``).
   Job-level ``: write`` permissions are refused unless explicitly allowlisted
   in ``ALLOWED_WRITE_SCOPES``. ``pull_request_target`` and ``workflow_run``
   triggers are refused across block, flow, and quoted syntax.
3. Every ``actions/checkout`` step sets ``persist-credentials: false`` inside
   its own step (outside YAML comments), so the token is not written into
   ``.git/config`` where later steps can read it.
4. Evasion vectors closed fail-closed in this stdlib-only subset checker:
   - Double-quoted YAML mapping keys containing backslash escapes (e.g.
     ``"\\x75ses":``, ``"pull_request_\\x74arget":``) are refused outright, and
     double-quoted escape sequences in scalars are decoded before checks run.
   - YAML anchors and aliases (``&anchor``, ``*alias``) outside quoted strings,
     ``${{ ... }}`` expressions, comments, and ``run:`` lines are refused.
   - Single-line and multi-line YAML flow mappings/sequences (``{...}``,
     ``[...]``) for triggers, permissions, jobs, and steps are parsed
     recursively and checked per job/step; unclosed flow blocks are refused.

Note on scope: this script stays standard-library only so it executes cleanly
before any dependency installation in ``verified-ci.yml``. It therefore parses
block structure and full recursive flow collections rather than general
third-party PyYAML features such as complex multi-line plain scalars or aliases
(the latter are rejected fail-closed above).

A ``# vX.Y.Z`` comment after a pinned SHA is recommended so a reader can see
which release the SHA came from; its absence is reported as a warning only,
because the comment is documentation and the SHA is the control.
"""

from __future__ import annotations

import codecs
import re
import sys
from pathlib import Path
from typing import Any

SHA_RE = re.compile(r"^[0-9a-f]{40}$")
SELF_REPOSITORY_RE = re.compile(r"^\$/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*$")
LOCAL_ACTION_RE = re.compile(r"^\./[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*$")
DOCKER_PIN_RE = re.compile(r"^docker://[^@\s]+@sha256:[0-9a-f]{64}$")
SLSA_BUILDER_RE = re.compile(
    r"^slsa-framework/slsa-github-generator/\.github/workflows/[a-z0-9_]+_slsa3\.yml$"
)
RELEASE_TAG_RE = re.compile(r"^v[0-9]+\.[0-9]+\.[0-9]+$")
TAG_COMMENT_RE = re.compile(r"#\s*v?\d+(\.\d+)*")
BLOCK_USES_RE = re.compile(
    r"""^(?P<indent>\s*)(?P<dash>-\s+)?["']?uses["']?\s*:\s*(?P<quote>["']?)(?P<ref>[^\s"'#|>][^\s"'#]*)(?P=quote)\s*(?P<comment>#.*)?$""",
    re.IGNORECASE,
)
BARE_OR_MULTILINE_USES_RE = re.compile(
    r"""^(?P<indent>\s*)(?P<dash>-\s+)?["']?uses["']?\s*:\s*(?P<scalar>[|>][+-0-9]*)?\s*$""",
    re.IGNORECASE,
)
USES_ANY_RE = re.compile(
    r"""^\s*(?:-\s+)?(?:![^\s]+\s+)?["']?uses["']?\s*:""",
    re.IGNORECASE,
)
STEP_START_RE = re.compile(r"^(\s*)-(?:\s|$)")
SEQ_PREFIX_RE = re.compile(r"^(\s*-\s+)")
JOBS_KEY_RE = re.compile(r"""^["']?jobs["']?\s*:\s*(?P<rest>.*)$""", re.IGNORECASE)
MAPPING_KEY_RE = re.compile(
    r"""^(?P<indent>\s*)(?P<q>["']?)(?P<name>[A-Za-z0-9_-]+)(?P=q)\s*:\s*(?P<rest>.*)$"""
)
PERM_KEY_RE = re.compile(
    r"""^(?P<indent>\s*)["']?permissions["']?\s*:\s*(?P<val>.*?)\s*$""",
    re.IGNORECASE,
)
# Scope names stay case-sensitive on purpose: a non-canonical scope spelling
# is refused as an unrecognized entry instead of being interpreted.
PERM_ENTRY_RE = re.compile(
    r"""^\s*["']?(?P<scope>[a-z][a-z0-9-]*)["']?\s*:\s*["']?(?P<level>[^\s"',}]+)["']?\s*$"""
)
ON_KEY_RE = re.compile(r"""^["']?on["']?\s*:(?P<rest>.*)$""", re.IGNORECASE)
# Deliberately case-sensitive: only the canonical `run:` spelling earns the
# anchor/alias scan exemption; `Run:` is refused by the keyword-case check.
RUN_KEY_RE = re.compile(r"""^\s*(?:-\s+)?["']?run["']?\s*:""")
FORBIDDEN_TRIGGER_RE = re.compile(
    r"""["']?\b(?P<trig>pull_request_target|workflow_run)\b["']?""",
    re.IGNORECASE,
)
# Any block-style mapping key at the start of a YAML line, after optional
# sequence dashes and an optional tag. Used for keyword-case and manifest
# `runs:` extraction; deliberately over-inclusive (it also matches plain
# scalars containing `:`), which can only produce extra fail-closed errors.
YAML_KEY_RE = re.compile(
    r"""^(?P<indent>[ ]*)(?P<dashes>(?:-[ \t]+)*)(?:![^\s]*[ \t]+)?(?P<q>["']?)(?P<name>[^\s"'#:{}\[\],&*!|>%@`][^\s"':{}\[\],]*)(?P=q)[ \t]*:(?P<rest>.*)$"""
)
ANCHOR_OR_ALIAS_RE = re.compile(r"""(?:^|[\s:\[,{]|-\s+)(?P<tok>[&*][A-Za-z0-9_-]+)""")
YAML_TAG_RE = re.compile(r"""(?:^|[\s:\[,{]|-\s+)(?P<tok>!(?:![A-Za-z0-9_/-]+|<[^>]+>))""")
EXPLICIT_KEY_RE = re.compile(r"""^\s*(?:-\s+)?\?(?:\s|$)""")
WITH_KEY_RE = re.compile(
    r"""^(?P<indent>\s*)(?P<dash>-\s+)?["']?with["']?\s*:\s*(?P<rest>.*)$""",
    re.IGNORECASE,
)
BLOCK_SCALAR_START_RE = re.compile(r":\s*[|>][+-0-9]*\s*$")

# Explicit least-privilege allowlist for job-level write scopes.
# Top-level permissions may never contain write scopes.
ALLOWED_WRITE_SCOPES: dict[tuple[str, str], set[str]] = {
    ("slsa-provenance.yml", "provenance"): {"id-token", "contents"},
    # The generic builder declares an optional upload job (disabled here).
    ("slsa-provenance.yml", "service-provenance"): {"id-token", "contents"},
    ("slsa-provenance.yml", "service-signatures"): {"id-token"},
    ("container-signing.yml", "container-signatures"): {"id-token"},
    # The same builder and signer for the engineering build of main.
    ("pre-release-1a-signatures.yml", "provenance"): {"id-token", "contents"},
    ("pre-release-1a-signatures.yml", "signature"): {"id-token"},
    ("test-environment-prerelease-signatures.yml", "signature"): {"id-token"},
    ("scorecard.yml", "analysis"): {"id-token", "security-events"},
    ("pr-labeler.yml", "labeler"): {"pull-requests"},
}

FORBIDDEN_TRIGGERS = ("pull_request_target", "workflow_run")


def decode_double_quoted_inner(inner: str) -> str:
    """Decode standard YAML double-quoted escape sequences using Python stdlib."""
    out: list[str] = []
    i = 0
    n = len(inner)
    simple = {
        "0": "\x00",
        "a": "\a",
        "b": "\b",
        "t": "\t",
        "\t": "\t",
        "n": "\n",
        "v": "\v",
        "f": "\f",
        "r": "\r",
        "e": "\x1b",
        " ": " ",
        '"': '"',
        "/": "/",
        "\\": "\\",
        "N": "\x85",
        "_": "\xa0",
        "L": "\u2028",
        "P": "\u2029",
    }
    while i < n:
        ch = inner[i]
        if ch != "\\" or i + 1 >= n:
            out.append(ch)
            i += 1
            continue
        esc = inner[i + 1]
        if esc in simple:
            out.append(simple[esc])
            i += 2
        elif esc == "x" and i + 4 <= n:
            try:
                out.append(chr(int(inner[i + 2 : i + 4], 16)))
                i += 4
                continue
            except ValueError:
                pass
            out.append(ch)
            i += 1
        elif esc == "u" and i + 6 <= n:
            try:
                out.append(chr(int(inner[i + 2 : i + 6], 16)))
                i += 6
                continue
            except ValueError:
                pass
            out.append(ch)
            i += 1
        elif esc == "U" and i + 10 <= n:
            try:
                out.append(chr(int(inner[i + 2 : i + 10], 16)))
                i += 10
                continue
            except ValueError:
                pass
            out.append(ch)
            i += 1
        else:
            try:
                out.append(codecs.decode("\\" + esc, "unicode_escape"))
                i += 2
            except Exception:
                out.append(ch)
                i += 1
    return "".join(out)


def scan_double_quoted_keys_and_decode(
    path: Path, line_no: int, code: str, errors: list[str]
) -> str:
    """Reject escaped double-quoted mapping keys and decode double-quoted escapes outside `${{ ... }}`."""
    out: list[str] = []
    i = 0
    n = len(code)
    in_single = False
    while i < n:
        if not in_single and code[i : i + 3] == "${{":
            end = code.find("}}", i + 3)
            if end == -1:
                out.append(code[i:])
                break
            out.append(code[i : end + 2])
            i = end + 2
            continue
        ch = code[i]
        if ch == "'":
            in_single = not in_single
            out.append(ch)
            i += 1
            continue
        if not in_single and ch == '"':
            j = i + 1
            escaped = False
            while j < n:
                cj = code[j]
                if escaped:
                    escaped = False
                    j += 1
                    continue
                if cj == "\\":
                    escaped = True
                    j += 1
                    continue
                if cj == '"':
                    break
                j += 1
            if j >= n:
                if code.rstrip().endswith("\\"):
                    errors.append(
                        f"{path}:{line_no}: double-quoted YAML line continuation is forbidden"
                    )
                out.append(code[i:])
                break
            raw_inner = code[i + 1 : j]
            k = j + 1
            while k < n and code[k] in (" ", "\t"):
                k += 1
            is_key = k < n and code[k] == ":" and (k + 1 >= n or code[k + 1] in (" ", "\t", ",", "}", "]", "{", "["))
            if is_key and "\\" in raw_inner:
                errors.append(
                    f"{path}:{line_no}: escaped double-quoted YAML mapping key `{code[i:j+1]}` is forbidden"
                )
            decoded = decode_double_quoted_inner(raw_inner)
            escaped_clean = decoded.replace("\\", "\\\\").replace('"', '\\"')
            out.append(f'"{escaped_clean}"')
            i = j + 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def mask_quoted_and_expressions(code: str) -> str:
    """Mask quoted YAML scalars and `${{ ... }}` expressions with spaces."""
    chars = list(code)
    i = 0
    n = len(chars)
    while i < n:
        if code[i : i + 3] == "${{":
            end = code.find("}}", i + 3)
            stop = end + 2 if end != -1 else n
            for pos in range(i, stop):
                chars[pos] = " "
            i = stop
            continue
        if code[i] == "'":
            chars[i] = " "
            i += 1
            while i < n:
                if code[i] == "'" and i + 1 < n and code[i + 1] == "'":
                    chars[i] = " "
                    chars[i + 1] = " "
                    i += 2
                    continue
                if code[i] == "'":
                    chars[i] = " "
                    i += 1
                    break
                chars[i] = " "
                i += 1
            continue
        if code[i] == '"':
            chars[i] = " "
            i += 1
            escaped = False
            while i < n:
                c = code[i]
                chars[i] = " "
                i += 1
                if escaped:
                    escaped = False
                elif c == "\\":
                    escaped = True
                elif c == '"':
                    break
            continue
        i += 1
    return "".join(chars)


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


def action_files(root: Path) -> list[Path]:
    """Return composite action manifests under `.github/actions/**/action.{yml,yaml}`."""
    directory = root / ".github" / "actions"
    if not directory.is_dir():
        return []
    actions_root = directory.resolve()
    found: list[Path] = []
    for p in directory.rglob("*"):
        if p.name not in {"action.yml", "action.yaml"} or not p.is_file():
            continue
        try:
            resolved = p.resolve(strict=True)
        except OSError:
            continue
        if actions_root in resolved.parents:
            found.append(p)
    return sorted(found)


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
            seq_m = SEQ_PREFIX_RE.match(code)
            if seq_m:
                scalar_indent = len(seq_m.group(1))
            else:
                scalar_indent = len(line) - len(line.lstrip(" "))
    return mask


class FlowParseError(ValueError):
    """Raised when a YAML flow collection is malformed or unclosed."""

    def __init__(self, line_no: int, message: str) -> None:
        super().__init__(message)
        self.line_no = line_no
        self.message = message


class FlowParser:
    """Recursive-descent YAML flow mapping/sequence parser carrying line numbers."""

    def __init__(self, chars: list[tuple[str, int]]) -> None:
        self.chars = chars
        self.pos = 0
        self.n = len(chars)

    def _skip_ws(self) -> None:
        while self.pos < self.n and self.chars[self.pos][0] in (" ", "\t", "\n", "\r"):
            self.pos += 1

    def _cur_line(self) -> int:
        if self.pos < self.n:
            return self.chars[self.pos][1]
        return self.chars[-1][1] if self.chars else 1

    def parse(self) -> tuple[Any, int]:
        self._skip_ws()
        if self.pos >= self.n:
            raise FlowParseError(self._cur_line(), "empty YAML flow expression")
        start_line = self._cur_line()
        val = self.parse_value(depth=0)
        self._skip_ws()
        if self.pos != self.n:
            raise FlowParseError(self._cur_line(), "unexpected trailing content after YAML flow collection")
        return val, start_line

    def parse_value(self, depth: int) -> Any:
        if depth > 32:
            raise FlowParseError(self._cur_line(), "YAML flow nesting exceeds limit")
        self._skip_ws()
        if self.pos >= self.n:
            raise FlowParseError(self._cur_line(), "unexpected end of YAML flow value")
        ch, line_no = self.chars[self.pos]
        if ch == "{":
            return self.parse_mapping(depth + 1)
        if ch == "[":
            return self.parse_sequence(depth + 1)
        if ch == '"':
            return self._read_double_quoted()
        if ch == "'":
            return self._read_single_quoted()
        return self._read_plain_scalar()

    def parse_mapping(self, depth: int) -> tuple[str, list[tuple[str, Any, int]]]:
        open_line = self._cur_line()
        self.pos += 1  # consume '{'
        entries: list[tuple[str, Any, int]] = []
        self._skip_ws()
        if self.pos < self.n and self.chars[self.pos][0] == "}":
            self.pos += 1
            return ("map", entries)
        while self.pos < self.n:
            self._skip_ws()
            if self.pos >= self.n:
                break
            if self.chars[self.pos][0] == "}":
                self.pos += 1
                return ("map", entries)
            key_line = self._cur_line()
            ch = self.chars[self.pos][0]
            if ch == '"':
                key = self._read_double_quoted()
            elif ch == "'":
                key = self._read_single_quoted()
            else:
                key = self._read_plain_key()
            self._skip_ws()
            if self.pos >= self.n or self.chars[self.pos][0] != ":":
                raise FlowParseError(key_line, f"expected `:` after flow mapping key `{key}`")
            self.pos += 1  # consume ':'
            self._skip_ws()
            if self.pos < self.n and self.chars[self.pos][0] in (",", "}"):
                val: Any = ""
            else:
                val = self.parse_value(depth)
            entries.append((key, val, key_line))
            self._skip_ws()
            if self.pos >= self.n:
                break
            delim = self.chars[self.pos][0]
            if delim == ",":
                self.pos += 1
                continue
            if delim == "}":
                self.pos += 1
                return ("map", entries)
            raise FlowParseError(self._cur_line(), f"unexpected `{delim}` in YAML flow mapping")
        raise FlowParseError(open_line, "unterminated YAML flow mapping `{`")

    def parse_sequence(self, depth: int) -> tuple[str, list[tuple[Any, int]]]:
        open_line = self._cur_line()
        self.pos += 1  # consume '['
        items: list[tuple[Any, int]] = []
        self._skip_ws()
        if self.pos < self.n and self.chars[self.pos][0] == "]":
            self.pos += 1
            return ("seq", items)
        while self.pos < self.n:
            self._skip_ws()
            if self.pos >= self.n:
                break
            if self.chars[self.pos][0] == "]":
                self.pos += 1
                return ("seq", items)
            item_line = self._cur_line()
            val = self.parse_value(depth)
            items.append((val, item_line))
            self._skip_ws()
            if self.pos >= self.n:
                break
            delim = self.chars[self.pos][0]
            if delim == ",":
                self.pos += 1
                continue
            if delim == "]":
                self.pos += 1
                return ("seq", items)
            raise FlowParseError(self._cur_line(), f"unexpected `{delim}` in YAML flow sequence")
        raise FlowParseError(open_line, "unterminated YAML flow sequence `[`")

    def _read_double_quoted(self) -> str:
        start_line = self._cur_line()
        self.pos += 1
        buf: list[str] = []
        escaped = False
        while self.pos < self.n:
            ch, _ = self.chars[self.pos]
            self.pos += 1
            if escaped:
                buf.append("\\" + ch)
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                return decode_double_quoted_inner("".join(buf))
            else:
                buf.append(ch)
        raise FlowParseError(start_line, "unterminated double-quoted string in YAML flow collection")

    def _read_single_quoted(self) -> str:
        start_line = self._cur_line()
        self.pos += 1
        buf: list[str] = []
        while self.pos < self.n:
            ch, _ = self.chars[self.pos]
            self.pos += 1
            if ch == "'":
                if self.pos < self.n and self.chars[self.pos][0] == "'":
                    buf.append("'")
                    self.pos += 1
                    continue
                return "".join(buf)
            buf.append(ch)
        raise FlowParseError(start_line, "unterminated single-quoted string in YAML flow collection")

    def _read_plain_key(self) -> str:
        buf: list[str] = []
        while self.pos < self.n:
            ch, _ = self.chars[self.pos]
            if ch == ":" and (
                self.pos + 1 >= self.n
                or self.chars[self.pos + 1][0] in (" ", "\t", "\n", "\r", ",", "}", "]", "{", "[")
            ):
                break
            if ch in (",", "}", "]", "{", "["):
                break
            buf.append(ch)
            self.pos += 1
        return "".join(buf).strip()

    def _read_plain_scalar(self) -> str:
        buf: list[str] = []
        while self.pos < self.n:
            if (
                self.pos + 2 < self.n
                and self.chars[self.pos][0] == "$"
                and self.chars[self.pos + 1][0] == "{"
                and self.chars[self.pos + 2][0] == "{"
            ):
                # Consume `${{ ... }}` expression intact as part of scalar
                buf.extend(("${", "{"))
                self.pos += 3
                while self.pos + 1 < self.n:
                    c1 = self.chars[self.pos][0]
                    c2 = self.chars[self.pos + 1][0]
                    if c1 == "}" and c2 == "}":
                        buf.extend(("}", "}"))
                        self.pos += 2
                        break
                    buf.append(c1)
                    self.pos += 1
                continue
            ch, _ = self.chars[self.pos]
            if ch in (",", "}", "]"):
                break
            buf.append(ch)
            self.pos += 1
        return "".join(buf).strip()


def extract_flow_spans(
    decoded_lines: list[str],
    is_yaml: list[bool],
    start_idx: int,
    start_col: int,
) -> tuple[list[tuple[str, int]], int, int] | None:
    """Collect balanced `{...}` or `[...]` starting at `(start_idx, start_col)` across YAML lines."""
    chars: list[tuple[str, int]] = []
    depth = 0
    in_single = False
    in_double = False
    escaped = False
    idx = start_idx
    col = start_col
    n = len(decoded_lines)

    while idx < n:
        if not is_yaml[idx]:
            idx += 1
            col = 0
            continue
        line = decoded_lines[idx]
        line_no = idx + 1
        while col < len(line):
            ch = line[col]
            chars.append((ch, line_no))
            if in_single:
                if ch == "'":
                    if col + 1 < len(line) and line[col + 1] == "'":
                        chars.append(("'", line_no))
                        col += 2
                        continue
                    in_single = False
                col += 1
                continue
            if in_double:
                if escaped:
                    escaped = False
                elif ch == "\\":
                    escaped = True
                elif ch == '"':
                    in_double = False
                col += 1
                continue
            if line[col : col + 3] == "${{":
                end = line.find("}}", col + 3)
                if end != -1:
                    for p in range(col + 1, end + 2):
                        chars.append((line[p], line_no))
                    col = end + 2
                    continue
            if ch == "'":
                in_single = True
            elif ch == '"':
                in_double = True
            elif ch in ("{", "["):
                depth += 1
            elif ch in ("}", "]"):
                depth -= 1
                if depth == 0:
                    return chars, idx, col + 1
            col += 1
        chars.append(("\n", line_no))
        idx += 1
        col = 0
    return chars, n - 1, 0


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
    unquoted = val.strip("\"'")
    if val == "{}" or unquoted in ("read-all", "write-all"):
        return "{}" if val == "{}" else unquoted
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


def validate_flow_permissions(
    path: Path,
    line_no: int,
    perm_val: Any,
    is_top: bool,
    current_job: str | None,
    errors: list[str],
) -> None:
    if isinstance(perm_val, str):
        stripped = perm_val.strip("\"'")
        if stripped.lower() == "write-all":
            errors.append(f"{path}:{line_no}: permissive `permissions: write-all` is forbidden")
            return
        if stripped == "read-all":
            errors.append(
                f"{path}:{line_no}: permissive `permissions: read-all` is forbidden; declare explicit least-privilege scopes"
            )
            return
        if stripped == "":
            return
        errors.append(
            f"{path}:{line_no}: unrecognized `permissions:` specification `{perm_val}`"
        )
        return
    if not isinstance(perm_val, tuple) or perm_val[0] != "map":
        errors.append(
            f"{path}:{line_no}: unrecognized `permissions:` specification `{perm_val}`"
        )
        return
    allowed_writes = (
        set()
        if is_top
        else ALLOWED_WRITE_SCOPES.get((path.name, current_job or ""), set())
    )
    seen_scopes: set[str] = set()
    for scope, level_val, entry_line in perm_val[1]:
        scope_key = scope.lower()
        if scope_key in seen_scopes:
            errors.append(
                f"{path}:{entry_line}: duplicate permission scope `{scope}` is forbidden"
            )
        seen_scopes.add(scope_key)
        if not isinstance(level_val, str):
            errors.append(
                f"{path}:{entry_line}: invalid permission level `{scope}: {level_val}`"
            )
            continue
        if level_val not in {"read", "write", "none"}:
            errors.append(
                f"{path}:{entry_line}: invalid permission level `{scope}: {level_val}`"
            )
        elif level_val == "write" and scope_key not in allowed_writes:
            where_scope = "top-level" if is_top else f"job `{current_job}`"
            errors.append(
                f"{path}:{entry_line}: unallowlisted write permission `{scope}: write` in {where_scope}"
            )


def _step_has_persist_credentials_false(entries: list[tuple[str, Any, int]]) -> bool:
    """Return True only when the effective `with.persist-credentials` is strictly `false` (`R2-M8`)."""
    with_maps = [v for k, v, _ in entries if k.lower() == "with"]
    if len(with_maps) != 1:
        return False
    w = with_maps[0]
    if not (isinstance(w, tuple) and w[0] == "map"):
        return False
    persist_vals = [wv for wk, wv, _ in w[1] if wk.lower() == "persist-credentials"]
    return (
        len(persist_vals) == 1
        and isinstance(persist_vals[0], str)
        and persist_vals[0].lower() == "false"
    )


PERSIST_CRED_ANY_RE = re.compile(
    r"""^\s*["']?persist-credentials["']?\s*:\s*(?P<val>.*?)\s*$""",
    re.IGNORECASE,
)


def _block_step_has_persist_credentials_false(
    step_lines: list[str], step_key_indent: int
) -> bool:
    """Return True only when a single step-level `with:` directly sets `persist-credentials: false` (`R2-M8`, `CA-H1`)."""
    i = 0
    total = len(step_lines)
    with_blocks = 0
    persist_values: list[str] = []
    while i < total:
        line = step_lines[i]
        wm = WITH_KEY_RE.match(line)
        if not wm:
            i += 1
            continue
        with_indent = len(wm.group("indent")) + (len(wm.group("dash")) if wm.group("dash") else 0)
        if with_indent != step_key_indent:
            # Ignore nested `with:` keys inside sibling mappings such as `env:`.
            i += 1
            continue
        with_blocks += 1
        rest = wm.group("rest").strip()
        if rest.startswith("{"):
            try:
                chars = [(ch, 1) for ch in rest]
                parsed, _ = FlowParser(chars).parse()
            except FlowParseError:
                return False
            if not (isinstance(parsed, tuple) and parsed[0] == "map"):
                return False
            for wk, wv, _ in parsed[1]:
                if wk.lower() == "persist-credentials":
                    if not isinstance(wv, str):
                        return False
                    persist_values.append(wv.lower())
        j = i + 1
        direct_indent: int | None = None
        while j < total:
            sub = step_lines[j]
            if not sub.strip():
                j += 1
                continue
            sub_indent = len(sub) - len(sub.lstrip(" "))
            if sub_indent <= with_indent:
                break
            if direct_indent is None or sub_indent < direct_indent:
                direct_indent = sub_indent
            if sub_indent == direct_indent:
                pm = PERSIST_CRED_ANY_RE.match(sub)
                if pm:
                    val = pm.group("val").strip()
                    if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
                        val = val[1:-1]
                    persist_values.append(val.lower())
            j += 1
        i = j
    return with_blocks == 1 and persist_values == ["false"]


def validate_flow_triggers(
    path: Path, node: Any, fallback_line: int, errors: list[str]
) -> None:
    if isinstance(node, str):
        lowered = node.lower()
        for trig in FORBIDDEN_TRIGGERS:
            if lowered == trig:
                errors.append(f"{path}:{fallback_line}: `{trig}` workflow trigger is forbidden")
    elif isinstance(node, tuple) and node[0] == "seq":
        for item, ln in node[1]:
            validate_flow_triggers(path, item, ln, errors)
    elif isinstance(node, tuple) and node[0] == "map":
        for k, v, ln in node[1]:
            if k.lower() in FORBIDDEN_TRIGGERS:
                errors.append(f"{path}:{ln}: `{k}` workflow trigger is forbidden")
            validate_flow_triggers(path, v, ln, errors)


def _unquote_yaml_scalar(value: str) -> str:
    val = value.strip()
    if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
        return val[1:-1]
    return val


def _validate_job_container_image(
    path: Path, line_no: int, field: str, image: Any, errors: list[str]
) -> None:
    if not isinstance(image, str) or not image.strip():
        errors.append(
            f"{path}:{line_no}: {field} must be a single-line string pinned by @sha256:<64-hex>"
        )
        return
    if "${{" in image or not DOCKERFILE_IMAGE_PIN_RE.fullmatch(image):
        errors.append(
            f"{path}:{line_no}: {field} `{image}` is not pinned by a full @sha256:<64-hex> digest"
        )


def _validate_flow_container(
    path: Path, node: Any, line_no: int, field: str, errors: list[str]
) -> None:
    if isinstance(node, str):
        _validate_job_container_image(path, line_no, field, node, errors)
        return
    if not (isinstance(node, tuple) and node[0] == "map"):
        errors.append(f"{path}:{line_no}: {field} must specify a digest-pinned image")
        return
    imgs = [(v, ln) for k, v, ln in node[1] if k.lower() == "image"]
    if len(imgs) != 1:
        errors.append(f"{path}:{line_no}: {field} must declare exactly one `image:` key")
        return
    img_val, img_ln = imgs[0]
    _validate_job_container_image(path, img_ln, f"{field}.image", img_val, errors)


def _validate_flow_services(
    path: Path, node: Any, line_no: int, errors: list[str]
) -> None:
    if not (isinstance(node, tuple) and node[0] == "map"):
        errors.append(f"{path}:{line_no}: job `services:` must be a mapping")
        return
    for svc_name, svc_val, svc_ln in node[1]:
        _validate_flow_container(path, svc_val, svc_ln, f"job service `{svc_name}`", errors)


def validate_flow_ast(
    path: Path,
    node: Any,
    *,
    context: str,
    current_job: str | None,
    raw_lines: list[str],
    errors: list[str],
    warnings: list[str],
    root: Path | None = None,
) -> bool:
    """Validate parsed flow YAML AST recursively. Returns True if top-level `permissions` seen."""
    seen_top_permissions = False
    if context == "container":
        line_no = node[1][0][2] if (isinstance(node, tuple) and node[0] == "map" and node[1]) else 1
        _validate_flow_container(path, node, line_no, "job `container:`", errors)
        return False
    if context == "services":
        line_no = node[1][0][2] if (isinstance(node, tuple) and node[0] == "map" and node[1]) else 1
        _validate_flow_services(path, node, line_no, errors)
        return False
    if isinstance(node, tuple) and node[0] == "seq":
        for item, _ in node[1]:
            if context == "on":
                validate_flow_triggers(path, item, 1, errors)
            else:
                sub_ctx = "step" if context == "steps" else context
                if validate_flow_ast(
                    path,
                    item,
                    context=sub_ctx,
                    current_job=current_job,
                    raw_lines=raw_lines,
                    errors=errors,
                    warnings=warnings,
                    root=root,
                ):
                    seen_top_permissions = True
        return seen_top_permissions

    if not isinstance(node, tuple) or node[0] != "map":
        return False

    entries = node[1]
    if context == "jobs":
        for job_name, job_val, _ in entries:
            validate_flow_ast(
                path,
                job_val,
                context="job",
                current_job=job_name,
                raw_lines=raw_lines,
                errors=errors,
                warnings=warnings,
                root=root,
            )
        return False

    for k, v, ln in entries:
        kl = k.lower()
        if kl == "on" or context == "on":
            if kl in FORBIDDEN_TRIGGERS:
                errors.append(f"{path}:{ln}: `{k}` workflow trigger is forbidden")
            validate_flow_triggers(path, v, ln, errors)
            continue
        if kl == "permissions":
            is_top = context == "root"
            if is_top:
                seen_top_permissions = True
            validate_flow_permissions(path, ln, v, is_top, current_job, errors)
            continue
        if kl == "jobs":
            validate_flow_ast(
                path,
                v,
                context="jobs",
                current_job=None,
                raw_lines=raw_lines,
                errors=errors,
                warnings=warnings,
                root=root,
            )
            continue
        if context == "job" and kl == "container":
            _validate_flow_container(path, v, ln, "job `container:`", errors)
            continue
        if context == "job" and kl == "services":
            _validate_flow_services(path, v, ln, errors)
            continue
        if kl == "steps":
            validate_flow_ast(
                path,
                v,
                context="steps",
                current_job=current_job,
                raw_lines=raw_lines,
                errors=errors,
                warnings=warnings,
                root=root,
            )
            continue
        if kl == "uses":
            if not isinstance(v, str) or not v:
                errors.append(
                    f"{path}:{ln}: multiline or empty `uses:` is forbidden; place `uses: owner/repo@<40-hex-sha>` on one line"
                )
                continue
            raw_line = raw_lines[ln - 1] if 1 <= ln <= len(raw_lines) else ""
            raw_code = strip_yaml_comment(raw_line)
            comment = raw_line[len(raw_code) :].strip() if len(raw_code) < len(raw_line) else ""
            action = validate_uses_ref(path, ln, v, comment, errors, warnings, root=root)
            if action and [p.lower() for p in action.split("/")[:2]] == ["actions", "checkout"]:
                if not _step_has_persist_credentials_false(entries):
                    errors.append(
                        f"{path}:{ln}: actions/checkout without `persist-credentials: false`"
                    )
            continue
        if k == "run":
            continue
        validate_flow_ast(
            path,
            v,
            context="other" if context != "steps" else "step",
            current_job=current_job,
            raw_lines=raw_lines,
            errors=errors,
            warnings=warnings,
            root=root,
        )
    return seen_top_permissions


def check_permissions(
    path: Path, lines: list[str], decoded_lines: list[str], is_yaml: list[bool], errors: list[str]
) -> None:
    has_top_permissions = False
    current_job: str | None = None
    in_jobs = False
    job_indent: int | None = None
    idx = 0
    n = len(decoded_lines)

    while idx < n:
        if not is_yaml[idx]:
            idx += 1
            continue
        raw_line = lines[idx]
        code = decoded_lines[idx]
        line_no = idx + 1

        if not code.strip():
            idx += 1
            continue

        line_indent = len(raw_line) - len(raw_line.lstrip(" "))

        if line_indent == 0 and JOBS_KEY_RE.match(code):
            in_jobs = True
            job_indent = None
            current_job = None
            idx += 1
            continue

        if in_jobs and line_indent == 0:
            in_jobs = False
            job_indent = None
            current_job = None

        pm_key = PERM_KEY_RE.match(code)
        if in_jobs and not pm_key:
            km = MAPPING_KEY_RE.match(code)
            if km and line_indent > 0:
                if job_indent is None:
                    job_indent = line_indent
                if line_indent == job_indent:
                    current_job = km.group("name")
                    idx += 1
                    continue

        if pm_key:
            is_top = not in_jobs and line_indent == 0
            if is_top:
                has_top_permissions = True
            elif not in_jobs or current_job is None or (job_indent is not None and line_indent <= job_indent):
                errors.append(
                    f"{path}:{line_no}: misplaced `permissions:` block outside top-level or job scope"
                )
                idx += 1
                continue

            val = pm_key.group("val").strip()
            perm_indent = line_indent
            entries: list[tuple[str, str, int]] = []
            if val:
                if val.startswith("{"):
                    # Both single-line and multiline flow permissions mappings are validated
                    # by FlowParser + validate_flow_permissions in check_file (preserving
                    # duplicate-key detection and quoted-key handling without duplicate errors).
                    idx += 1
                    continue
                parsed = parse_inline_permissions(val)
                if parsed == "write-all":
                    errors.append(
                        f"{path}:{line_no}: permissive `permissions: write-all` is forbidden"
                    )
                elif parsed == "read-all":
                    errors.append(
                        f"{path}:{line_no}: permissive `permissions: read-all` is forbidden; declare explicit least-privilege scopes"
                    )
                elif isinstance(parsed, dict):
                    for scope, level in parsed.items():
                        entries.append((scope, level, line_no))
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
                    sub_code = decoded_lines[j]
                    if not sub_code.strip():
                        j += 1
                        continue
                    sub_indent = len(sub_raw) - len(sub_raw.lstrip(" "))
                    if sub_indent <= perm_indent:
                        break
                    pm = PERM_ENTRY_RE.match(sub_code)
                    if pm:
                        entries.append((pm.group("scope"), pm.group("level"), j + 1))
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
            seen_scopes: set[str] = set()
            for scope, level, entry_line in entries:
                if scope in seen_scopes:
                    errors.append(
                        f"{path}:{entry_line}: duplicate permission scope `{scope}` is forbidden"
                    )
                seen_scopes.add(scope)
                if level not in {"read", "write", "none"}:
                    errors.append(
                        f"{path}:{entry_line}: invalid permission level `{scope}: {level}`"
                    )
                elif level == "write" and scope not in allowed_writes:
                    where_scope = "top-level" if is_top else f"job `{current_job}`"
                    errors.append(
                        f"{path}:{entry_line}: unallowlisted write permission `{scope}: write` in {where_scope}"
                    )
        idx += 1

    if not has_top_permissions:
        errors.append(
            f"{path}:1: no top-level `permissions:` block; declare the least the workflow needs"
        )


def _validate_repo_local_target(
    where: str, ref: str, rel_path: str, root: Path, errors: list[str]
) -> None:
    root_resolved = root.resolve()
    workflows_root = root_resolved / ".github" / "workflows"
    actions_root = root_resolved / ".github" / "actions"
    target = root / rel_path
    try:
        resolved = target.resolve(strict=True)
    except OSError:
        errors.append(f"{where}: local reference `{ref}` target does not exist in repository")
        return
    if resolved != root_resolved and root_resolved not in resolved.parents:
        errors.append(f"{where}: local reference `{ref}` escapes repository root")
        return
    if resolved.is_file():
        if resolved.suffix not in {".yml", ".yaml"} or resolved.parent != workflows_root:
            errors.append(
                f"{where}: local workflow reference `{ref}` must target a YAML file under .github/workflows/"
            )
        return
    if resolved.is_dir():
        if actions_root not in resolved.parents:
            errors.append(
                f"{where}: local action directory `{ref}` must live under .github/actions/ so it is audited"
            )
            return
        manifest_path = next(
            (resolved / name for name in ("action.yml", "action.yaml") if (resolved / name).is_file()),
            None,
        )
        if manifest_path is None:
            errors.append(
                f"{where}: local action directory `{ref}` must contain action.yml or action.yaml"
            )
            return
        _check_action_manifest_docker_image(manifest_path, errors, root=root)
        return
    errors.append(f"{where}: local reference `{ref}` target is neither a file nor an action directory")


RUNS_USING_RE = re.compile(
    r"""^\s*["']?using["']?\s*:\s*(?P<quote>["']?)(?P<using>[^\s"'#]+)(?P=quote)\s*(?:#.*)?$""",
    re.IGNORECASE,
)
RUNS_IMAGE_RE = re.compile(
    r"""^\s*["']?image["']?\s*:\s*(?P<quote>["']?)(?P<image>[^\s"'#]+)(?P=quote)\s*(?:#.*)?$""",
    re.IGNORECASE,
)
BARE_OR_MULTILINE_IMAGE_RE = re.compile(
    r"""^\s*["']?image["']?\s*:\s*(?:[|>][+-0-9]*\s*)?$""",
    re.IGNORECASE,
)
IMAGE_ANY_RE = re.compile(
    r"""^\s*(?:![^\s]+\s+)?["']?image["']?\s*:""",
    re.IGNORECASE,
)
DOCKERFILE_IMAGE_PIN_RE = re.compile(r"^[^@\s]+@sha256:[0-9a-f]{64}$")


def _check_dockerfile_from_pins(
    manifest_path: Path,
    image: str,
    line_no: int,
    errors: list[str],
    *,
    root: Path | None = None,
) -> None:
    """Inspect a local Docker action's Dockerfile fail-closed: every FROM must be @sha256-pinned (`CA-H1`)."""
    where = f"{manifest_path}:{line_no}"
    rel = Path(image)
    if (
        not image
        or rel.is_absolute()
        or image.startswith("~")
        or "\x00" in image
        or any(part == ".." for part in rel.parts)
    ):
        errors.append(
            f"{where}: local Docker action Dockerfile path `{image}` must be a relative path inside the action directory"
        )
        return
    action_dir = manifest_path.parent.resolve()
    candidate = manifest_path.parent / rel
    try:
        resolved = candidate.resolve(strict=True)
    except OSError:
        errors.append(
            f"{where}: local Docker action Dockerfile `{image}` does not exist or cannot be resolved"
        )
        return
    if not resolved.is_relative_to(action_dir) or (
        root is not None and not resolved.is_relative_to(root.resolve())
    ):
        errors.append(
            f"{where}: local Docker action Dockerfile `{image}` escapes the action directory"
        )
        return
    if not resolved.is_file():
        errors.append(
            f"{where}: local Docker action Dockerfile `{image}` is not a regular file"
        )
        return
    try:
        raw_lines = _split_yaml_lines(resolved.read_text(encoding="utf-8"))
    except OSError:
        errors.append(f"{where}: unable to read local Docker action Dockerfile `{image}`")
        return

    # Join Dockerfile backslash line continuations while preserving starting line numbers.
    logical_lines: list[tuple[int, str]] = []
    acc = ""
    start_ln = 0
    for idx, raw in enumerate(raw_lines, start=1):
        stripped = raw.strip()
        if not acc:
            if not stripped or stripped.startswith("#"):
                continue
            start_ln = idx
        elif stripped.startswith("#"):
            # Dockerfile ignores comment lines inside a line continuation.
            continue
        if raw.rstrip().endswith("\\"):
            acc += raw.rstrip()[:-1] + " "
        else:
            acc += raw
            logical_lines.append((start_ln, acc.strip()))
            acc = ""
    if acc:
        logical_lines.append((start_ln, acc.strip()))

    stages: set[str] = set()
    from_count = 0
    for df_ln, stmt in logical_lines:
        tokens = stmt.split()
        if not tokens or tokens[0].upper() != "FROM":
            continue
        from_count += 1
        pos = 1
        while pos < len(tokens) and tokens[pos].startswith("--"):
            pos += 1
        if pos >= len(tokens):
            errors.append(f"{resolved}:{df_ln}: malformed Dockerfile `FROM` instruction")
            continue
        base_image = tokens[pos]
        stage_name: str | None = None
        if pos + 2 < len(tokens) and tokens[pos + 1].upper() == "AS":
            stage_name = tokens[pos + 2].lower()
        base_lower = base_image.lower()
        if base_lower != "scratch" and base_lower not in stages:
            if "$" in base_image:
                errors.append(
                    f"{resolved}:{df_ln}: Dockerfile `FROM {base_image}` uses build-arg interpolation; pin a literal @sha256:<64-hex> digest"
                )
            elif not DOCKERFILE_IMAGE_PIN_RE.fullmatch(base_image):
                errors.append(
                    f"{resolved}:{df_ln}: local Docker action Dockerfile image `{base_image}` is not pinned by a full @sha256:<64-hex> digest"
                )
        if stage_name is not None:
            stages.add(stage_name)

    if from_count == 0:
        errors.append(f"{resolved}: local Docker action Dockerfile contains no `FROM` instruction")


def _validate_manifest_image_value(
    manifest_path: Path,
    image: str,
    line_no: int,
    *,
    is_docker_action: bool,
    errors: list[str],
    root: Path | None = None,
) -> None:
    if image.lower().startswith("docker://"):
        if not DOCKER_PIN_RE.fullmatch(image):
            errors.append(
                f"{manifest_path}:{line_no}: local Docker action image `{image}` is not pinned by a full @sha256:<64-hex> digest"
            )
    elif is_docker_action:
        _check_dockerfile_from_pins(manifest_path, image, line_no, errors, root=root)


def _check_flow_docker_images(
    manifest_path: Path,
    node: Any,
    errors: list[str],
    *,
    is_docker_action: bool = False,
    root: Path | None = None,
) -> None:
    if not isinstance(node, tuple):
        return
    kind, items = node
    if kind == "seq":
        for elem in items:
            _check_flow_docker_images(
                manifest_path, elem, errors, is_docker_action=is_docker_action, root=root
            )
        return
    if kind != "map":
        return
    map_is_docker = is_docker_action or any(
        k.lower() == "using" and isinstance(v, str) and v.lower() == "docker"
        for k, v, _ in items
    )
    for k, v, ln in items:
        if k.lower() == "image":
            if not isinstance(v, str) or not v:
                errors.append(
                    f"{manifest_path}:{ln}: local Docker action `image:` must be a single-line string"
                )
            else:
                _validate_manifest_image_value(
                    manifest_path,
                    v,
                    ln,
                    is_docker_action=map_is_docker,
                    errors=errors,
                    root=root,
                )
        else:
            _check_flow_docker_images(
                manifest_path, v, errors, is_docker_action=map_is_docker, root=root
            )


def _check_action_manifest_docker_image(
    manifest_path: Path, errors: list[str], *, root: Path | None = None
) -> None:
    """Ensure local Docker action manifests pin both `docker://` images and local Dockerfile `FROM` images by sha256 digest (`R2-L8`, `CA-H1`)."""
    try:
        manifest_lines = _split_yaml_lines(manifest_path.read_text(encoding="utf-8"))
    except OSError:
        errors.append(f"{manifest_path}: unable to read local action manifest")
        return
    is_yaml = yaml_code_mask(manifest_lines)
    decode_errors: list[str] = []
    decoded_lines = [
        scan_double_quoted_keys_and_decode(
            manifest_path, idx + 1, strip_yaml_comment(raw), decode_errors
        )
        if is_yaml[idx]
        else strip_yaml_comment(raw)
        for idx, raw in enumerate(manifest_lines)
    ]
    errors.extend(decode_errors)

    is_docker_action = any(
        is_yaml[i]
        and (um := RUNS_USING_RE.match(decoded_lines[i])) is not None
        and um.group("using").lower() == "docker"
        for i in range(len(decoded_lines))
    )

    idx = 0
    total = len(decoded_lines)
    while idx < total:
        if not is_yaml[idx]:
            idx += 1
            continue
        code = decoded_lines[idx]
        line_no = idx + 1
        masked = mask_quoted_and_expressions(code)
        flow_start = _find_flow_start(masked, code)
        if flow_start != -1:
            extracted = extract_flow_spans(decoded_lines, is_yaml, idx, flow_start)
            if extracted is None:
                errors.append(
                    f"{manifest_path}:{line_no}: unterminated flow collection in action manifest"
                )
                idx += 1
                continue
            chars, end_idx, _ = extracted
            try:
                ast, _ = FlowParser(chars).parse()
            except FlowParseError as exc:
                errors.append(f"{manifest_path}:{line_no}: malformed flow syntax in action manifest: {exc}")
            else:
                _check_flow_docker_images(
                    manifest_path, ast, errors, is_docker_action=is_docker_action, root=root
                )
            idx = end_idx + 1
            continue
        if BARE_OR_MULTILINE_IMAGE_RE.match(code):
            errors.append(
                f"{manifest_path}:{line_no}: multiline or empty `image:` in local action manifest is forbidden"
            )
            idx += 1
            continue
        im = RUNS_IMAGE_RE.match(code)
        if im:
            _validate_manifest_image_value(
                manifest_path,
                im.group("image"),
                line_no,
                is_docker_action=is_docker_action,
                errors=errors,
                root=root,
            )
        elif IMAGE_ANY_RE.match(code):
            errors.append(
                f"{manifest_path}:{line_no}: unrecognized or multiline `image:` syntax in local action manifest"
            )
        idx += 1


def _find_flow_start(masked: str, code: str | None = None) -> int:
    """Return the index of a YAML flow collection (`{` or `[`) only when it starts a YAML value (`R2-H9`)."""
    raw = masked if code is None else code
    n = len(raw)
    pos = 0
    while pos < n and raw[pos] == " ":
        pos += 1
    while pos < n and raw[pos] == "-":
        if pos + 1 >= n or raw[pos + 1] not in (" ", "\t"):
            break
        pos += 1
        while pos < n and raw[pos] in (" ", "\t"):
            pos += 1
    if pos >= n:
        return -1
    if raw[pos] in ("{", "["):
        return pos
    # Locate the line's first mapping separator (`:`). A quoted/expression key
    # is masked to spaces in `masked` and may be immediately followed by `:`
    # without intervening whitespace; an unquoted key requires whitespace (or
    # end-of-line) after `:` in block context.
    if masked[pos] == " ":
        k = pos
        while k < n and masked[k] in (" ", "\t"):
            k += 1
        if k >= n or masked[k] != ":":
            return -1
        colon_pos = k
    else:
        m = re.search(r":(?=[ \t]|$)", masked[pos:])
        if m is None:
            return -1
        colon_pos = pos + m.start()
    val_pos = colon_pos + 1
    while val_pos < n and raw[val_pos] in (" ", "\t"):
        val_pos += 1
    if val_pos < n and raw[val_pos] in ("{", "["):
        return val_pos
    return -1


def _check_block_container_mapping(
    path: Path,
    lines: list[str],
    decoded_lines: list[str],
    is_yaml: list[bool],
    start_idx: int,
    parent_indent: int,
    field: str,
    errors: list[str],
) -> int:
    """Validate a block mapping under `container:` or `services.<name>:` for a single digest-pinned `image:`."""
    n = len(decoded_lines)
    j = start_idx + 1
    child_indent: int | None = None
    images: list[tuple[str, int]] = []
    while j < n:
        if not is_yaml[j]:
            j += 1
            continue
        sub_raw = lines[j]
        sub_code = decoded_lines[j]
        if not sub_code.strip():
            j += 1
            continue
        sub_indent = len(sub_raw) - len(sub_raw.lstrip(" "))
        if sub_indent <= parent_indent:
            break
        if child_indent is None or sub_indent < child_indent:
            child_indent = sub_indent
        if sub_indent == child_indent:
            if BARE_OR_MULTILINE_IMAGE_RE.match(sub_code):
                errors.append(
                    f"{path}:{j + 1}: multiline or empty `image:` in {field} is forbidden"
                )
                images.append(("", j + 1))
            else:
                im = RUNS_IMAGE_RE.match(sub_code)
                if im:
                    images.append((im.group("image"), j + 1))
                elif IMAGE_ANY_RE.match(sub_code):
                    errors.append(
                        f"{path}:{j + 1}: unrecognized or multiline `image:` in {field}"
                    )
                    images.append(("", j + 1))
        j += 1
    if not images:
        errors.append(f"{path}:{start_idx + 1}: {field} must declare a digest-pinned `image:`")
    elif len(images) > 1:
        errors.append(f"{path}:{start_idx + 1}: {field} must declare only one `image:` key")
    elif images[0][0]:
        _validate_job_container_image(path, images[0][1], f"{field}.image", images[0][0], errors)
    return j


def _check_job_containers_and_services(
    path: Path,
    lines: list[str],
    decoded_lines: list[str],
    is_yaml: list[bool],
    errors: list[str],
) -> None:
    """Enforce @sha256 digest pinning on block-style `jobs.<id>.container` and `jobs.<id>.services`."""
    in_jobs = False
    job_indent: int | None = None
    job_field_indent: int | None = None
    current_job: str | None = None
    idx = 0
    n = len(decoded_lines)
    while idx < n:
        if not is_yaml[idx]:
            idx += 1
            continue
        raw_line = lines[idx]
        code = decoded_lines[idx]
        if not code.strip():
            idx += 1
            continue
        line_indent = len(raw_line) - len(raw_line.lstrip(" "))
        if line_indent == 0 and JOBS_KEY_RE.match(code):
            in_jobs = True
            job_indent = None
            job_field_indent = None
            current_job = None
            idx += 1
            continue
        if in_jobs and line_indent == 0:
            in_jobs = False
            job_indent = None
            job_field_indent = None
            current_job = None
            idx += 1
            continue
        if not in_jobs or line_indent == 0:
            idx += 1
            continue
        km = MAPPING_KEY_RE.match(code)
        if km:
            key_name = km.group("name")
            rest = km.group("rest").strip()
            if job_indent is None or line_indent <= job_indent:
                job_indent = line_indent
                current_job = key_name
                job_field_indent = None
                idx += 1
                continue
            if current_job is not None and (job_field_indent is None or line_indent <= job_field_indent):
                job_field_indent = line_indent
                key_lower = key_name.lower()
                if key_lower == "container":
                    if rest.startswith(("{", "[")):
                        idx += 1
                        continue
                    if not rest:
                        idx = _check_block_container_mapping(
                            path, lines, decoded_lines, is_yaml, idx, line_indent, "job `container:`", errors
                        )
                        continue
                    if rest[0] in ("|", ">"):
                        errors.append(
                            f"{path}:{idx + 1}: multiline `container:` in job `{current_job}` is forbidden"
                        )
                        idx += 1
                        continue
                    _validate_job_container_image(
                        path, idx + 1, "job `container:`", _unquote_yaml_scalar(rest), errors
                    )
                    idx += 1
                    continue
                if key_lower == "services":
                    if rest.startswith(("{", "[")):
                        idx += 1
                        continue
                    if rest:
                        errors.append(
                            f"{path}:{idx + 1}: job `services:` must be a mapping of service definitions"
                        )
                        idx += 1
                        continue
                    j = idx + 1
                    svc_indent: int | None = None
                    while j < n:
                        if not is_yaml[j]:
                            j += 1
                            continue
                        sub_raw = lines[j]
                        sub_code = decoded_lines[j]
                        if not sub_code.strip():
                            j += 1
                            continue
                        sub_indent = len(sub_raw) - len(sub_raw.lstrip(" "))
                        if sub_indent <= line_indent:
                            break
                        if svc_indent is None or sub_indent < svc_indent:
                            svc_indent = sub_indent
                        if sub_indent == svc_indent:
                            sm = MAPPING_KEY_RE.match(sub_code)
                            if sm:
                                svc_name = sm.group("name")
                                svc_rest = sm.group("rest").strip()
                                if svc_rest.startswith(("{", "[")):
                                    j += 1
                                    continue
                                if svc_rest:
                                    errors.append(
                                        f"{path}:{j + 1}: job service `{svc_name}` must be a mapping with a digest-pinned `image:`"
                                    )
                                    j += 1
                                    continue
                                j = _check_block_container_mapping(
                                    path,
                                    lines,
                                    decoded_lines,
                                    is_yaml,
                                    j,
                                    sub_indent,
                                    f"job service `{svc_name}`",
                                    errors,
                                )
                                continue
                        j += 1
                    idx = j
                    continue
        idx += 1


def validate_uses_ref(
    path: Path,
    line_no: int,
    ref: str,
    comment: str,
    errors: list[str],
    warnings: list[str],
    *,
    root: Path | None = None,
) -> str | None:
    """Validate one action reference. Returns canonical `owner/repo` for commit-pinned actions."""
    where = f"{path}:{line_no}"
    if ref.startswith("$/"):
        # GitHub binds this form to the workflow's repository revision, not
        # files supplied by an earlier checkout step. It carries no @ref.
        # Keep the accepted path canonical instead of exempting arbitrary
        # strings that happen to start with the self-repository prefix.
        if not SELF_REPOSITORY_RE.fullmatch(ref) or any(part in (".", "..") for part in ref[2:].split("/")):
            errors.append(f"{where}: `{ref}` must name a canonical self-repository path without an @ref")
        elif root is not None:
            _validate_repo_local_target(where, ref, ref[2:], root, errors)
        return None
    if ref.startswith("./"):
        if not LOCAL_ACTION_RE.fullmatch(ref) or any(part in (".", "..") for part in ref[2:].split("/")):
            errors.append(f"{where}: `{ref}` must name a canonical local path without an @ref")
        elif root is not None:
            _validate_repo_local_target(where, ref, ref[2:], root, errors)
        return None
    if ref.lower().startswith("docker://"):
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


def _split_yaml_lines(text: str) -> list[str]:
    """Split strictly on YAML 1.2 line breaks (CRLF, CR, LF), never U+2028/U+2029/U+0085/U+001C."""
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    if normalized.endswith("\n"):
        normalized = normalized[:-1]
    return normalized.split("\n") if normalized else []


def check_file(
    path: Path, *, is_action: bool = False, root: Path | None = None
) -> tuple[list[str], list[str]]:
    errors: list[str] = []
    warnings: list[str] = []
    text = path.read_text(encoding="utf-8")
    lines = _split_yaml_lines(text)
    is_yaml = yaml_code_mask(lines)
    decoded_lines = [
        scan_double_quoted_keys_and_decode(path, idx + 1, strip_yaml_comment(line), errors)
        if is_yaml[idx]
        else strip_yaml_comment(line)
        for idx, line in enumerate(lines)
    ]

    if not is_action:
        check_permissions(path, lines, decoded_lines, is_yaml, errors)
        _check_job_containers_and_services(path, lines, decoded_lines, is_yaml, errors)
    else:
        _check_action_manifest_docker_image(path, errors, root=root)

    # Reject YAML anchors/aliases, explicit tags (`!!str`, `!<...>`), and explicit `?`
    # complex mapping keys across every non-`run:` YAML line BEFORE the flow-skipping loop.
    for scan_idx, scan_code in enumerate(decoded_lines):
        if not is_yaml[scan_idx] or not scan_code.strip():
            continue
        if RUN_KEY_RE.match(scan_code) is not None:
            continue
        masked_scan = mask_quoted_and_expressions(scan_code)
        for am in ANCHOR_OR_ALIAS_RE.finditer(masked_scan):
            errors.append(
                f"{path}:{scan_idx + 1}: YAML anchor or alias `{am.group('tok')}` is forbidden"
            )
        for tm in YAML_TAG_RE.finditer(masked_scan):
            errors.append(
                f"{path}:{scan_idx + 1}: YAML tag `{tm.group('tok')}` is forbidden"
            )
        if EXPLICIT_KEY_RE.match(masked_scan):
            errors.append(
                f"{path}:{scan_idx + 1}: explicit YAML complex mapping key `?` is forbidden"
            )

    in_on = False
    in_jobs = False
    job_indent: int | None = None
    job_field_indent: int | None = None
    current_job: str | None = None
    current_job_field: str | None = None
    service_entry_indent: int | None = None
    idx = 0
    n = len(lines)

    while idx < n:
        number = idx + 1
        if not is_yaml[idx]:
            idx += 1
            continue
        line = lines[idx]
        code = decoded_lines[idx]
        stripped = code.strip()
        if not stripped:
            idx += 1
            continue

        line_indent = len(line) - len(line.lstrip(" "))
        is_run_line = RUN_KEY_RE.match(code) is not None

        if not is_action:
            if line_indent == 0 and JOBS_KEY_RE.match(code):
                in_jobs = True
                job_indent = None
                job_field_indent = None
                service_entry_indent = None
                current_job = None
                current_job_field = None
                in_on = False
            elif in_jobs and line_indent == 0:
                in_jobs = False
                job_indent = None
                job_field_indent = None
                service_entry_indent = None
                current_job = None
                current_job_field = None

            is_on_header = line_indent == 0 and ON_KEY_RE.match(code) is not None
            if is_on_header:
                in_on = True
            elif not line.startswith(" ") and not line.startswith("-"):
                in_on = False

            if in_jobs and not PERM_KEY_RE.match(code):
                km = MAPPING_KEY_RE.match(code)
                if km and line_indent > 0:
                    if job_indent is None or line_indent <= job_indent:
                        job_indent = line_indent
                        current_job = km.group("name")
                        job_field_indent = None
                        service_entry_indent = None
                        current_job_field = None
                    elif job_field_indent is None or line_indent <= job_field_indent:
                        job_field_indent = line_indent
                        current_job_field = km.group("name").lower()
                        service_entry_indent = None
                    elif current_job_field == "services" and (service_entry_indent is None or line_indent <= service_entry_indent):
                        service_entry_indent = line_indent

            if in_on or is_on_header:
                for tm in FORBIDDEN_TRIGGER_RE.finditer(code):
                    trig = tm.group("trig")
                    msg = f"{path}:{number}: `{trig}` workflow trigger is forbidden"
                    if msg not in errors:
                        errors.append(msg)
        else:
            is_on_header = False

        # Parse and recursively check any flow collection (`{...}` or `[...]`) outside `run:`.
        if not is_run_line:
            masked = mask_quoted_and_expressions(code)
            flow_pos = _find_flow_start(masked, code)
            if flow_pos != -1:
                extracted = extract_flow_spans(decoded_lines, is_yaml, idx, flow_pos)
                if extracted is not None:
                    flow_chars, end_idx, _ = extracted
                    try:
                        parsed_flow, start_line = FlowParser(flow_chars).parse()
                        flow_ctx = "other"
                        flow_job = current_job
                        flow_is_top = False
                        km_flow = MAPPING_KEY_RE.match(code)
                        if not is_action and (is_on_header or in_on):
                            flow_ctx = "on"
                        elif not is_action and line_indent == 0 and JOBS_KEY_RE.match(code):
                            flow_ctx = "jobs"
                        elif not is_action and in_jobs and job_indent == line_indent and km_flow:
                            flow_ctx = "job"
                            flow_job = current_job
                        elif not is_action and PERM_KEY_RE.match(code):
                            flow_ctx = "permissions"
                            flow_is_top = not in_jobs and line_indent == 0
                            if flow_is_top:
                                flow_job = None
                        elif (
                            not is_action
                            and in_jobs
                            and job_field_indent is not None
                            and line_indent == job_field_indent
                            and km_flow
                            and km_flow.group("name").lower() in ("container", "services")
                        ):
                            flow_ctx = km_flow.group("name").lower()
                        elif (
                            not is_action
                            and in_jobs
                            and current_job_field == "services"
                            and service_entry_indent is not None
                            and line_indent == service_entry_indent
                            and km_flow
                        ):
                            flow_ctx = "container"
                        elif isinstance(parsed_flow, tuple) and parsed_flow[0] == "map":
                            flow_ctx = "step"
                        if flow_ctx == "permissions":
                            validate_flow_permissions(
                                path, start_line, parsed_flow, flow_is_top, flow_job, errors
                            )
                        else:
                            validate_flow_ast(
                                path,
                                parsed_flow,
                                context=flow_ctx,
                                current_job=flow_job,
                                raw_lines=lines,
                                errors=errors,
                                warnings=warnings,
                                root=root,
                            )
                    except FlowParseError as exc:
                        errors.append(f"{path}:{exc.line_no}: {exc.message}")
                    idx = max(idx + 1, end_idx + 1)
                    continue
                else:
                    errors.append(f"{path}:{number}: unterminated flow collection")
                    idx += 1
                    continue

        raw_code = strip_yaml_comment(line)
        comment = line[len(raw_code) :].strip() if len(raw_code) < len(line) else ""

        if BARE_OR_MULTILINE_USES_RE.match(code):
            errors.append(
                f"{path}:{number}: multiline or empty `uses:` is forbidden; place `uses: owner/repo@<40-hex-sha>` on one line"
            )
            idx += 1
            continue

        bm = BLOCK_USES_RE.match(code)
        if bm:
            ref = bm.group("ref")
            action = validate_uses_ref(
                path, number, ref, bm.group("comment") or comment, errors, warnings, root=root
            )
            if action and [p.lower() for p in action.split("/")[:2]] == ["actions", "checkout"]:
                uses_indent = len(bm.group("indent"))
                preceding: list[str] = []
                if bm.group("dash"):
                    step_indent = uses_indent
                else:
                    step_indent = max(0, uses_indent - 1)
                    for prev_idx in range(idx - 1, -1, -1):
                        if not is_yaml[prev_idx]:
                            continue
                        prev_raw = lines[prev_idx]
                        prev_code = decoded_lines[prev_idx]
                        if not prev_code.strip():
                            continue
                        prev_indent = len(prev_raw) - len(prev_raw.lstrip(" "))
                        if STEP_START_RE.match(prev_raw) and prev_indent < uses_indent:
                            step_indent = prev_indent
                            if prev_code.strip() != "-":
                                preceding.append(prev_code)
                            break
                        if prev_indent < uses_indent:
                            step_indent = prev_indent
                            break
                        preceding.append(prev_code)
                block = step_block(decoded_lines, is_yaml, idx, step_indent)
                step_key_indent = uses_indent + (len(bm.group("dash")) if bm.group("dash") else 0)
                if not _block_step_has_persist_credentials_false(
                    list(reversed(preceding)) + block, step_key_indent
                ):
                    errors.append(
                        f"{path}:{number}: actions/checkout without `persist-credentials: false`"
                    )
        elif not is_run_line and USES_ANY_RE.match(code):
            errors.append(
                f"{path}:{number}: malformed or tagged `uses:` entry `{code.strip()}` is forbidden"
            )
        idx += 1

    return errors, warnings


def main(argv: list[str]) -> int:
    root = Path(argv[1]) if len(argv) > 1 else Path.cwd()
    workflows = workflow_files(root)
    actions = action_files(root)
    if not workflows and not actions:
        print(f"no workflows under {root / '.github' / 'workflows'}")
        return 0
    all_errors: list[str] = []
    all_warnings: list[str] = []
    for path in workflows:
        errors, warnings = check_file(path, is_action=False, root=root)
        all_errors.extend(errors)
        all_warnings.extend(warnings)
    for path in actions:
        errors, warnings = check_file(path, is_action=True, root=root)
        all_errors.extend(errors)
        all_warnings.extend(warnings)
    for warning in all_warnings:
        print(f"warning: {warning}")
    for error in all_errors:
        print(f"error: {error}")
    print(
        f"checked {len(workflows)} workflow file(s) and {len(actions)} composite action(s): "
        f"{len(all_errors)} error(s), {len(all_warnings)} warning(s)"
    )
    return 1 if all_errors else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
