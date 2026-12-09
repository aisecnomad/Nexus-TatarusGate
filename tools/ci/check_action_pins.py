"""Enforce supply-chain pin and least-privilege invariants on GitHub workflows.

Checks enforced across every ``.github/workflows/*.yml`` / ``.yaml`` file:
1. Every ``uses:`` action reference is pinned to a full 40-hex commit SHA
   (or ``docker://...@sha256:<64-hex>`` for container actions); repository-local
   actions (``./``) are exempt. A reference holds only ``[A-Za-z0-9_.:/@-]``
   and, unless it is local or a container image, a single ``@``.
   One reviewed exception: the SLSA reusable builders
   (``slsa-framework/slsa-github-generator/.github/workflows/*_slsa3.yml``)
   must be called by their release tag ``@vX.Y.Z``.
2. Every workflow declares a top-level ``permissions:`` block with strictly
   read-only or empty scopes (never ``write-all`` or top-level ``: write``).
   Job-level ``: write`` permissions are refused unless explicitly allowlisted
   in ``ALLOWED_WRITE_SCOPES``. An empty ``permissions:`` is refused.
   ``pull_request_target`` and ``workflow_run`` triggers are refused across
   block, flow, and quoted syntax.
3. Every ``actions/checkout`` step sets ``persist-credentials: false`` inside
   its own step (outside YAML comments), so the token is not written into
   ``.git/config`` where later steps can read it. ``Actions/Checkout`` and
   ``actions//checkout`` name the same action and are held to the same rule.
4. A workflow is accepted only if it is written in a strict subset of YAML
   that this file parses exactly (``parse_strict``). Everything else is an
   ``unsupported YAML construct`` error, never a pass: a quoted or plain scalar
   that spans lines, a block scalar with an indentation indicator, an anchor,
   an alias, a merge key, a tag, an explicit ``?`` key, a second document or a
   document marker, a directive, a tab outside block scalar text, a line break
   other than LF, a BOM, bytes that are not UTF-8, a duplicate key, an escaped
   or otherwise irregular quoted key. Rules 1 to 3 are then evaluated on the
   parsed tree (``check_tree``), with keys matched ignoring case.
5. A ``uses: ./path`` must name a directory of the repository that holds
   ``action.yml`` or ``action.yaml``; that file, every action file it names
   in turn and every action file under ``.github/`` is parsed the same way
   and held to rules 1 and 3 (``resolve_local_ref``, ``check_repository``).
6. A file larger than ``MAX_FILE_BYTES`` is refused unread, and a tree with
   no workflow file at all fails unless ``--allow-no-workflows`` is given.

How the file is read, and why. Two readers run on every workflow the strict
subset parser accepts, and the errors of both are reported:

- The line scanner (``scan_lines`` and everything above it) is the original
  checker. It is kept whole so that nothing it enforced is lost. It has no
  model of a scalar that spans lines, which is how a crafted workflow once
  showed it one document and a YAML parser another. It is not run on a file
  the strict parser refuses: that file has failed already, and the scanner,
  quadratic on some of those files, could only add errors to it.
- The strict subset parser (``parse_strict``, ``check_tree``) is what a pass
  now rests on. The comment above ``class UnsupportedYaml`` gives the subset,
  the argument that it is sound, and what is assumed about GitHub's parser.

Note on scope: this script stays standard-library only so it executes cleanly
before any dependency installation in ``verified-ci.yml``. Where PyYAML
happens to be importable it is used as a second opinion on every accepted
file (``cross_check``); it can add an error and can never remove one.

A ``# vX.Y.Z`` comment after a pinned SHA is recommended so a reader can see
which release the SHA came from; its absence is reported as a warning only,
because the comment is documentation and the SHA is the control.
"""

# No `from __future__ import annotations`: that statement is an import of the
# module `__future__`, it runs before anything below, and run as a script the
# first place it is looked for is the script's own directory. The annotations
# are therefore evaluated, and need Python 3.10 or later.
import os  # frozen into the interpreter (3.11 and later): never looked up on `sys.path`
import sys  # built in

if __name__ == "__main__":
    # Run as a script, Python puts the script's directory first on `sys.path`,
    # so a file committed beside this one (`re.py`, `yaml.py`) would be imported
    # in place of the module it is named after; `PYTHONPATH` can put the
    # repository there too. This file needs the standard library only, so every
    # entry inside the script's directory or the repository that holds it is
    # taken off the path before anything else is imported.
    _HERE = os.path.dirname(os.path.realpath(__file__))
    _OWN_TREES = [_HERE]
    if os.path.basename(_HERE) == "ci" and os.path.basename(os.path.dirname(_HERE)) == "tools":
        _OWN_TREES.append(os.path.dirname(os.path.dirname(_HERE)))
    sys.path[:] = [
        entry
        for entry in sys.path
        if not any(
            os.path.realpath(entry or os.getcwd()) == tree
            or os.path.realpath(entry or os.getcwd()).startswith(tree.rstrip(os.sep) + os.sep)
            for tree in _OWN_TREES
        )
    ]

import codecs  # noqa: E402
import importlib.machinery  # noqa: E402
import importlib.util  # noqa: E402
import re  # noqa: E402
import unicodedata  # noqa: E402
import warnings  # noqa: E402
from pathlib import Path  # noqa: E402
from typing import Any  # noqa: E402

SHA_RE = re.compile(r"^[0-9a-f]{40}$")
DOCKER_PIN_RE = re.compile(r"^docker://[^@\s]+@sha256:[0-9a-f]{64}$")
SLSA_BUILDER_RE = re.compile(
    r"^slsa-framework/slsa-github-generator/\.github/workflows/[a-z0-9_]+_slsa3\.yml$"
)
RELEASE_TAG_RE = re.compile(r"^v[0-9]+\.[0-9]+\.[0-9]+$")
TAG_COMMENT_RE = re.compile(r"#\s*v?\d+(\.\d+)*")
BLOCK_USES_RE = re.compile(
    r"""^(?P<indent>\s*)(?P<dash>-\s+)?["']?uses["']?\s*:\s*(?P<quote>["']?)(?P<ref>[^\s"'#|>][^\s"'#]*)(?P=quote)\s*(?P<comment>#.*)?$"""
)
BARE_OR_MULTILINE_USES_RE = re.compile(
    r"""^(?P<indent>\s*)(?P<dash>-\s+)?["']?uses["']?\s*:\s*(?P<scalar>[|>][+-0-9]*)?\s*$"""
)
USES_ANY_RE = re.compile(
    r"""^\s*(?:-\s+)?(?:![^\s]+\s+)?["']?uses["']?\s*:"""
)
STEP_START_RE = re.compile(r"^(\s*)-\s")
SEQ_PREFIX_RE = re.compile(r"^(\s*-\s+)")
JOBS_KEY_RE = re.compile(r"""^["']?jobs["']?\s*:\s*(?P<rest>.*)$""")
MAPPING_KEY_RE = re.compile(
    r"""^(?P<indent>\s*)(?P<q>["']?)(?P<name>[A-Za-z0-9_-]+)(?P=q)\s*:\s*(?P<rest>.*)$"""
)
PERM_KEY_RE = re.compile(
    r"""^(?P<indent>\s*)["']?permissions["']?\s*:\s*(?P<val>.*?)\s*$"""
)
PERM_ENTRY_RE = re.compile(
    r"""^\s*["']?(?P<scope>[a-z][a-z0-9-]*)["']?\s*:\s*["']?(?P<level>[^\s"',}]+)["']?\s*$"""
)
ON_KEY_RE = re.compile(r"""^["']?on["']?\s*:(?P<rest>.*)$""")
RUN_KEY_RE = re.compile(r"""^\s*(?:-\s+)?["']?run["']?\s*:""")
FORBIDDEN_TRIGGER_RE = re.compile(
    r"""["']?\b(?P<trig>pull_request_target|workflow_run)\b["']?"""
)
ANCHOR_OR_ALIAS_RE = re.compile(r"""(?:^|[\s:\[,{]|-\s+)(?P<tok>[&*][A-Za-z0-9_-]+)""")
YAML_TAG_RE = re.compile(r"""(?:^|[\s:\[,{]|-\s+)(?P<tok>!(?:![A-Za-z0-9_/-]+|<[^>]+>))""")
EXPLICIT_KEY_RE = re.compile(r"""^\s*(?:-\s+)?\?(?:\s|$)""")
WITH_KEY_RE = re.compile(r"""^(?P<indent>\s*)(?P<dash>-\s+)?["']?with["']?\s*:\s*(?P<rest>.*)$""")
PERSIST_CRED_FALSE_RE = re.compile(
    r"""^\s*["']?persist-credentials["']?\s*:\s*["']?false["']?\s*$""",
    re.IGNORECASE,
)
BLOCK_SCALAR_START_RE = re.compile(r":\s*[|>][+-0-9]*\s*$")

# Explicit least-privilege allowlist for job-level write scopes.
# Top-level permissions may never contain write scopes.
ALLOWED_WRITE_SCOPES: dict[tuple[str, str], set[str]] = {
    ("slsa-provenance.yml", "provenance"): {"id-token", "contents"},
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
                with warnings.catch_warnings():
                    # Python warns that its decoder will one day refuse an unknown
                    # escape. The result is unchanged; the warning is not ours to print.
                    warnings.simplefilter("ignore", DeprecationWarning)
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
        if stripped == "write-all":
            errors.append(f"{path}:{line_no}: permissive `permissions: write-all` is forbidden")
            return
        if stripped in ("read-all", ""):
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
        if scope in seen_scopes:
            errors.append(
                f"{path}:{entry_line}: duplicate permission scope `{scope}` is forbidden"
            )
        seen_scopes.add(scope)
        if not isinstance(level_val, str):
            errors.append(
                f"{path}:{entry_line}: invalid permission level `{scope}: {level_val}`"
            )
            continue
        if level_val not in {"read", "write", "none"}:
            errors.append(
                f"{path}:{entry_line}: invalid permission level `{scope}: {level_val}`"
            )
        elif level_val == "write" and scope not in allowed_writes:
            where_scope = "top-level" if is_top else f"job `{current_job}`"
            errors.append(
                f"{path}:{entry_line}: unallowlisted write permission `{scope}: write` in {where_scope}"
            )


def _step_has_persist_credentials_false(entries: list[tuple[str, Any, int]]) -> bool:
    for k, v, _ in entries:
        if k == "with" and isinstance(v, tuple) and v[0] == "map":
            for wk, wv, _ in v[1]:
                if wk == "persist-credentials" and isinstance(wv, str) and wv.lower() == "false":
                    return True
    return False


def _block_step_has_persist_credentials_false(step_lines: list[str]) -> bool:
    """Return True only when `persist-credentials: false` is set under a step's `with:` mapping."""
    i = 0
    total = len(step_lines)
    while i < total:
        line = step_lines[i]
        wm = WITH_KEY_RE.match(line)
        if not wm:
            i += 1
            continue
        with_indent = len(wm.group("indent")) + (len(wm.group("dash")) if wm.group("dash") else 0)
        rest = wm.group("rest").strip()
        if rest.startswith("{"):
            try:
                chars = [(ch, 1) for ch in rest]
                parsed, _ = FlowParser(chars).parse()
            except FlowParseError:
                parsed = None
            if isinstance(parsed, tuple) and parsed[0] == "map":
                for wk, wv, _ in parsed[1]:
                    if wk == "persist-credentials" and isinstance(wv, str) and wv.lower() == "false":
                        return True
        j = i + 1
        while j < total:
            sub = step_lines[j]
            if not sub.strip():
                j += 1
                continue
            sub_indent = len(sub) - len(sub.lstrip(" "))
            if sub_indent <= with_indent:
                break
            if PERSIST_CRED_FALSE_RE.match(sub):
                return True
            j += 1
        i = j
    return False


def validate_flow_triggers(
    path: Path, node: Any, fallback_line: int, errors: list[str]
) -> None:
    if isinstance(node, str):
        for trig in FORBIDDEN_TRIGGERS:
            if node == trig:
                errors.append(f"{path}:{fallback_line}: `{trig}` workflow trigger is forbidden")
    elif isinstance(node, tuple) and node[0] == "seq":
        for item, ln in node[1]:
            validate_flow_triggers(path, item, ln, errors)
    elif isinstance(node, tuple) and node[0] == "map":
        for k, v, ln in node[1]:
            if k in FORBIDDEN_TRIGGERS:
                errors.append(f"{path}:{ln}: `{k}` workflow trigger is forbidden")
            validate_flow_triggers(path, v, ln, errors)


def validate_flow_ast(
    path: Path,
    node: Any,
    *,
    context: str,
    current_job: str | None,
    raw_lines: list[str],
    errors: list[str],
    warnings: list[str],
) -> bool:
    """Validate parsed flow YAML AST recursively. Returns True if top-level `permissions` seen."""
    seen_top_permissions = False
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
            )
        return False

    for k, v, ln in entries:
        if k == "on" or context == "on":
            if k in FORBIDDEN_TRIGGERS:
                errors.append(f"{path}:{ln}: `{k}` workflow trigger is forbidden")
            validate_flow_triggers(path, v, ln, errors)
            continue
        if k == "permissions":
            is_top = context == "root"
            if is_top:
                seen_top_permissions = True
            validate_flow_permissions(path, ln, v, is_top, current_job, errors)
            continue
        if k == "jobs":
            validate_flow_ast(
                path,
                v,
                context="jobs",
                current_job=None,
                raw_lines=raw_lines,
                errors=errors,
                warnings=warnings,
            )
            continue
        if k == "steps":
            validate_flow_ast(
                path,
                v,
                context="steps",
                current_job=current_job,
                raw_lines=raw_lines,
                errors=errors,
                warnings=warnings,
            )
            continue
        if k == "uses":
            if not isinstance(v, str) or not v:
                errors.append(
                    f"{path}:{ln}: multiline or empty `uses:` is forbidden; place `uses: owner/repo@<40-hex-sha>` on one line"
                )
                continue
            raw_line = raw_lines[ln - 1] if 1 <= ln <= len(raw_lines) else ""
            raw_code = strip_yaml_comment(raw_line)
            comment = raw_line[len(raw_code) :].strip() if len(raw_code) < len(raw_line) else ""
            action = validate_uses_ref(path, ln, v, comment, errors, warnings)
            if action and action.split("/")[:2] == ["actions", "checkout"]:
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


def scan_lines(path: Path, text: str, errors: list[str], warnings: list[str]) -> None:
    """The line scanner: every check this file made before the strict subset parser existed.

    It is kept whole, and on every file the strict subset parser accepts (the
    only files that can pass) whatever it reports is still reported, so
    nothing it enforced is lost. It is NOT what makes a pass trustworthy: see
    the comment above `parse_strict`.
    """
    lines = text.splitlines()
    is_yaml = yaml_code_mask(lines)
    decoded_lines = [
        scan_double_quoted_keys_and_decode(path, idx + 1, strip_yaml_comment(line), errors)
        if is_yaml[idx]
        else strip_yaml_comment(line)
        for idx, line in enumerate(lines)
    ]

    check_permissions(path, lines, decoded_lines, is_yaml, errors)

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
    current_job: str | None = None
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

        if line_indent == 0 and JOBS_KEY_RE.match(code):
            in_jobs = True
            job_indent = None
            current_job = None
            in_on = False
        elif in_jobs and line_indent == 0:
            in_jobs = False
            job_indent = None
            current_job = None

        is_on_header = line_indent == 0 and ON_KEY_RE.match(code) is not None
        if is_on_header:
            in_on = True
        elif not line.startswith(" ") and not line.startswith("-"):
            in_on = False

        if in_jobs and not PERM_KEY_RE.match(code):
            km = MAPPING_KEY_RE.match(code)
            if km and line_indent > 0:
                if job_indent is None:
                    job_indent = line_indent
                if line_indent == job_indent:
                    current_job = km.group("name")

        if in_on or is_on_header:
            for tm in FORBIDDEN_TRIGGER_RE.finditer(code):
                trig = tm.group("trig")
                msg = f"{path}:{number}: `{trig}` workflow trigger is forbidden"
                if msg not in errors:
                    errors.append(msg)

        # Parse and recursively check any flow collection (`{...}` or `[...]`) outside `run:`.
        if not is_run_line:
            masked = mask_quoted_and_expressions(code)
            flow_pos = -1
            for ch_idx, ch in enumerate(masked):
                if ch in ("{", "["):
                    flow_pos = ch_idx
                    break
            if flow_pos != -1:
                extracted = extract_flow_spans(decoded_lines, is_yaml, idx, flow_pos)
                if extracted is not None:
                    flow_chars, end_idx, _ = extracted
                    try:
                        parsed_flow, start_line = FlowParser(flow_chars).parse()
                        flow_ctx = "other"
                        flow_job = current_job
                        flow_is_top = False
                        if is_on_header or in_on:
                            flow_ctx = "on"
                        elif line_indent == 0 and JOBS_KEY_RE.match(code):
                            flow_ctx = "jobs"
                        elif in_jobs and job_indent == line_indent and MAPPING_KEY_RE.match(code):
                            flow_ctx = "job"
                            flow_job = current_job
                        elif PERM_KEY_RE.match(code):
                            flow_ctx = "permissions"
                            flow_is_top = not in_jobs and line_indent == 0
                            if flow_is_top:
                                flow_job = None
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
                            )
                    except FlowParseError as exc:
                        errors.append(f"{path}:{exc.line_no}: {exc.message}")
                    idx = max(idx + 1, end_idx + 1)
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
                path, number, ref, bm.group("comment") or comment, errors, warnings
            )
            if action and action.split("/")[:2] == ["actions", "checkout"]:
                if bm.group("dash"):
                    step_indent = len(bm.group("indent"))
                else:
                    step_indent = len(bm.group("indent")) - 2
                block = step_block(decoded_lines, is_yaml, idx, step_indent)
                preceding: list[str] = []
                if not bm.group("dash"):
                    for prev_idx in range(idx - 1, -1, -1):
                        if not is_yaml[prev_idx]:
                            continue
                        prev_raw = lines[prev_idx]
                        prev_code = decoded_lines[prev_idx]
                        if not prev_code.strip():
                            continue
                        if STEP_START_RE.match(prev_raw) and (
                            len(prev_raw) - len(prev_raw.lstrip(" "))
                        ) <= step_indent:
                            if prev_raw.strip().startswith("-"):
                                preceding.append(prev_code)
                            break
                        preceding.append(prev_code)
                if not _block_step_has_persist_credentials_false(list(reversed(preceding)) + block):
                    errors.append(
                        f"{path}:{number}: actions/checkout without `persist-credentials: false`"
                    )
        elif not is_run_line and USES_ANY_RE.match(code):
            errors.append(
                f"{path}:{number}: malformed or tagged `uses:` entry `{code.strip()}` is forbidden"
            )
        idx += 1


# ---------------------------------------------------------------------------
# The strict subset parser: why zero errors means what it says
# ---------------------------------------------------------------------------
#
# The defect this closes. Everything above this line is a line scanner: it
# reads a workflow one line at a time with regular expressions and has no
# model of a scalar that spans lines. A YAML parser has one. So a file could
# show the scanner one document and GitHub another. A double-quoted scalar
# left open on one line swallowed the next line, `x: |`; the scanner took that
# line for a block scalar header and skipped the rest of the file as its
# text, including a job-level `contents: write`, two unpinned `uses:` and a
# checkout that kept its credentials. Four violations, zero errors.
#
# The fix is not to teach the scanner more YAML. YAML 1.2 is large, parsers
# disagree at its edges, and every construct a scanner half-understands is one
# more differential. `parse_strict` instead accepts only a small subset in
# which every line has one reading, builds the document tree itself, and
# refuses everything else with an error. `check_tree` then evaluates the rules
# on that tree. The line scanner still runs on every file `parse_strict`
# accepts and every error it finds is still reported, so nothing it enforced
# is lost; but it can only add errors, and the pass/fail guarantee no longer
# rests on it. (A file `parse_strict` refuses has failed already; the scanner
# is not run on it.)
#
# Why not a YAML library. The gate runs in the `workflows` job of
# verified-ci.yml as `python3 tools/ci/check_action_pins.py`, with the
# runner's own interpreter, before any dependency is installed; the only
# hash-locked requirement of that job is zizmor. A YAML library there would
# be whatever the runner image ships, unpinned, deciding a required check.
# PyYAML is used as a second opinion when it happens to be importable (see
# `cross_check`), and never as the thing that says "pass".
#
# The subset (anything else is `unsupported YAML construct`, an error):
#   bytes      strict UTF-8. Refused anywhere: a BOM, CR, NEL (U+0085), LS
#              (U+2028), PS (U+2029), every other control, format, separator,
#              private-use and unassigned character. Lines end in LF only.
#              A tab is accepted only inside block scalar text, after the
#              first non-space character of its line.
#   document   one implicit document whose root is a block mapping at column
#              0. No `---`, `...` or `%` directive.
#   mapping    `key:` or `key: value`, every key of one mapping at one column.
#              A key is `[A-Za-z0-9_][A-Za-z0-9_.-]*`, bare or in quotes with
#              no escape, then `:`, then a space or the end of the line. Two
#              keys of one mapping that are equal ignoring case are refused.
#   sequence   `- ` followed on the same line by a scalar, a flow collection
#              or the first `key:` of a mapping; entries at one column, which
#              may be the column of the parent key.
#   scalars    plain, single-quoted and double-quoted, each on ONE line. A
#              quote opened on a line must close on it. A plain scalar may
#              not hold `: `, end in `:`, or begin with an indicator
#              (`&` anchor, `*` alias, `!` tag, `?`, `|`, `>`, `%`, `@`,
#              a backtick, ...). After `key: value` the next line may not be
#              indented deeper than the key, so a plain scalar cannot
#              continue. Double-quoted escapes are decoded by the YAML 1.2
#              table; an unknown escape, or one that yields a refused
#              character, is an error.
#   block      `|` and `>` with an optional `+` or `-`, as the value of a
#   scalars    mapping key only. No indentation indicator. The text is the
#              lines indented at least as far as its first line; a line
#              between the key's column and that indentation is refused, as
#              is a leading blank line longer than the first text line.
#   flow       `[...]` and `{...}`, nested, on one or several lines. Scalars
#              inside are single-line; plain ones are limited to
#              `[A-Za-z0-9_./@$~+=^* -]`. A line break is accepted only after
#              `[`, `{` or `,`, or before the closing bracket. No trailing
#              comma, no empty entry, no `key:` without a value. A continued
#              line is indented deeper than the key or `-` that owns the
#              collection; a line that starts with the closing bracket may
#              sit at that column. (YAML 1.2 asks for deeper there too. A
#              parser that insists rejects the file; it cannot read it
#              differently.)
#   comments   `#` at the start of a line or after a space.
#
# Why that is sound. In this subset no token spans a line except a block
# scalar and a flow collection, and both are consumed by rules that either
# agree with the YAML 1.2 productions or refuse. A line is therefore read as
# structure exactly when a conforming parser reads it as structure, and the
# tree built here is the tree such a parser builds (every scalar kept as a
# string). Every way of hiding a key that YAML offers needs a construct that
# is outside the subset: a scalar spanning lines, an anchor and its alias, a
# merge key, a tag, an explicit key, a second document, a duplicate key, an
# escaped key, a line break the scanner does not count. The rules are then
# simple walks of the tree: every key named `uses` anywhere, `permissions`
# at the root and in each job, every key and scalar under `on`. Keys are
# matched ignoring case, so `Uses:` is held to the rule for `uses:`.
#
# This is an argument by construction, not a machine-checked proof. What
# backs it is tools/ci/tests/test_check_action_pins.py: one adversarial case
# per construct, and a differential test in which every file the strict
# parser accepts must give PyYAML and LibYAML the identical tree.
#
# Residual assumption about GitHub. GitHub's own workflow parser was not
# tested. The claim is conditional: IF GitHub reads a file of this subset the
# way YAML 1.2 does, then a file with zero errors has no unpinned action, no
# unlisted write permission and no forbidden trigger as GitHub sees it. The
# subset is chosen so that YAML 1.1 and 1.2 agree on it and so that no
# optional or historically divergent feature is in play, which makes the
# assumption as small as this file can make it. It is not zero: a parser
# that is lenient outside the specification on the subset itself, or that
# reads keys from somewhere other than the document tree, is not covered.
# Two cheap hedges against a parser that types plain scalars the YAML 1.1
# way: only the lower-case spelling `false`, bare or quoted, satisfies
# `persist-credentials` (`False`, `FALSE`, `no` and `off` do not), and a root
# key that YAML 1.1 reads as boolean true (`yes:`, `true:`, `y:`) is searched
# for forbidden triggers exactly as `on:` is.
#
# Local references. `uses: ./path` is exempt from the SHA pin and from nothing
# else: the action file it names is read by `parse_strict` and its `uses:`
# held to rules 1 and 3 (see `resolve_local_ref` and `check_repository`).
# What stays out of reach is stated there.


class UnsupportedYaml(ValueError):
    """The file uses a construct outside the strict subset.

    Every refusal says what was found and what to write instead; the message
    is `<what>; <instead>`, and `instead` is required.
    """

    def __init__(self, line_no: int, what: str, instead: str) -> None:
        message = f"{what}; {instead}"
        super().__init__(message)
        self.line_no = line_no
        self.message = message


class YScalar:
    """A scalar, always a string. `style` is plain, single, double, literal, folded or null."""

    __slots__ = ("value", "line", "style")

    def __init__(self, value: str, line: int, style: str) -> None:
        self.value = value
        self.line = line
        self.style = style


class YMap:
    """A mapping: `entries` is a list of `(key, key_line, value_node)` in document order."""

    __slots__ = ("entries", "line", "flow")

    def __init__(self, line: int, flow: bool) -> None:
        self.entries: list[tuple[str, int, Any]] = []
        self.line = line
        self.flow = flow


class YSeq:
    __slots__ = ("items", "line", "flow")

    def __init__(self, line: int, flow: bool) -> None:
        self.items: list[Any] = []
        self.line = line
        self.flow = flow


_STRICT_KEY_BODY = r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}"
_STRICT_KEY_ALT = (
    rf"""(?:(?P<plain>{_STRICT_KEY_BODY})|"(?P<dq>{_STRICT_KEY_BODY})"|'(?P<sq>{_STRICT_KEY_BODY})')"""
)
STRICT_KEY_RE = re.compile(_STRICT_KEY_ALT + r":(?= |$)")
STRICT_FLOW_KEY_RE = re.compile(_STRICT_KEY_ALT + r": +")
STRICT_BLOCK_HEADER_RE = re.compile(r"(?P<kind>[|>])(?P<chomp>[+-]?)(?P<comment> +#.*)?$")
STRICT_FLOW_PLAIN_RE = re.compile(
    r"(?:[A-Za-z0-9_./$~+=^]|-(?=[A-Za-z0-9_./$~+=^*@-]))[A-Za-z0-9_./@$~+=^* -]*"
)
STRICT_ASCII_RE = re.compile(r"[\n\t\x20-\x7e]*")
STRICT_HEX_RE = re.compile(r"[0-9A-Fa-f]+")
STRICT_MAX_DEPTH = 40
STRICT_INLINE_STYLES = ("plain", "single", "double")
STRICT_REFUSED_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp", "Zs"})
# Each refused character: what it is, and what to write instead.
STRICT_NAMED_CHARACTERS = {
    "\r": (
        "a carriage return (U+000D), where only LF line endings are accepted",
        "convert the file to LF line endings",
    ),
    "\x85": (
        "NEL (U+0085), which YAML 1.1 parsers read as a line break",
        "delete it, or end the line with a line feed",
    ),
    "\u2028": (
        "LINE SEPARATOR (U+2028), which YAML 1.1 parsers read as a line break",
        "delete it, or end the line with a line feed",
    ),
    "\u2029": (
        "PARAGRAPH SEPARATOR (U+2029), which YAML 1.1 parsers read as a line break",
        "delete it, or end the line with a line feed",
    ),
    "\ufeff": ("a byte order mark (U+FEFF)", "save the file without one"),
    "\x00": ("a NUL character (U+0000), so the file may not be UTF-8", "save the file as UTF-8"),
}
# Escapes of a YAML 1.2 double-quoted scalar. Those that yield a character
# this checker refuses in the file itself are refused as escapes too.
STRICT_ESCAPES = {
    "0": "\x00", "a": "\x07", "b": "\x08", "t": "\t", "n": "\n", "v": "\x0b",
    "f": "\x0c", "r": "\r", "e": "\x1b", " ": " ", '"': '"', "/": "/",
    "\\": "\\", "N": "\x85", "_": "\xa0", "L": " ", "P": " ",
}
STRICT_HEX_ESCAPES = {"x": 2, "u": 4, "U": 8}
STRICT_FLATTEN = "flatten the structure, or write the deepest part as a quoted string"
# What an unsupported token at the start of a key or a plain scalar is called,
# and what to write instead.
STRICT_INDICATOR_NAMES = {
    "&": ("an anchor (`&name`)", "write the value out where it is used"),
    "*": ("an alias (`*name`)", "write the value out where it is used"),
    "!": ("a tag (`!tag`, `!!type`)", "remove the tag, and quote the value if it must be a string"),
    "?": ("an explicit mapping key (`? key`)", "write `key: value`"),
    "%": ("a directive or a scalar that starts with `%`", "delete the directive, or quote the scalar"),
    "@": ("a scalar that starts with the reserved indicator `@`", "quote it"),
    "`": ("a scalar that starts with the reserved indicator `` ` ``", "quote it"),
    "|": (
        "a block scalar here (a block scalar is accepted only as the value of a `key:`)",
        "write it as the value of a key, `key: |`, or quote it",
    ),
    ">": (
        "a block scalar here (a block scalar is accepted only as the value of a `key:`)",
        "write it as the value of a key, `key: >`, or quote it",
    ),
    ",": ("a scalar that starts with `,`", "quote it"),
    "]": ("an unbalanced `]`", "delete it, or quote the value that holds it"),
    "}": ("an unbalanced `}`", "delete it, or quote the value that holds it"),
    ":": ("a scalar or key that starts with `:`", "quote it"),
    "<": ("a merge key (`<<`) or a key that starts with `<`", "write the merged keys out"),
}


def _refused_character(ch: str) -> tuple[str, str] | None:
    """`(what ch is, what to write instead)` if `ch` may not appear in a workflow, or None.

    LF, tab and printable ASCII are the caller's.
    """
    named = STRICT_NAMED_CHARACTERS.get(ch)
    if named is not None:
        return named
    code = ord(ch)
    if code < 0x20 or code == 0x7F:
        return f"the control character U+{code:04X}", "delete it"
    category = unicodedata.category(ch)
    if category in STRICT_REFUSED_CATEGORIES:
        return (
            f"the character U+{code:04X} (Unicode category {category}: a control, format, "
            "separator, private-use or unassigned character)",
            "delete it, or replace it with a printable character",
        )
    return None


def _check_characters(text: str) -> None:
    if STRICT_ASCII_RE.fullmatch(text):
        return
    line_no = 1
    for ch in text:
        if ch == "\n":
            line_no += 1
        elif ch != "\t" and not " " <= ch <= "~":
            reason = _refused_character(ch)
            if reason is not None:
                raise UnsupportedYaml(line_no, *reason)


class _StrictParser:
    """Recursive-descent parser for the strict subset described above."""

    def __init__(self, lines: list[str]) -> None:
        self.lines = lines
        self.n = len(lines)
        # Trailing comment of each line (1-based), for the `# vX.Y.Z` warning.
        self.comments: dict[int, str] = {}

    # -- helpers -----------------------------------------------------------

    def _fail(self, idx: int, what: str, instead: str) -> "UnsupportedYaml":
        return UnsupportedYaml(min(idx, self.n - 1) + 1, what, instead)

    def _no_tab(self, idx: int) -> None:
        if "\t" in self.lines[idx]:
            raise self._fail(
                idx,
                "a tab character outside block scalar text (tabs in indentation or between "
                "tokens are read differently by different parsers)",
                "indent with spaces, and separate tokens with spaces",
            )

    def _indent(self, idx: int) -> int:
        line = self.lines[idx]
        return len(line) - len(line.lstrip(" "))

    def _skip(self, idx: int) -> int:
        """Index of the next line that is neither blank nor a comment."""
        while idx < self.n:
            body = self.lines[idx].lstrip(" ")
            if body == "":
                idx += 1
            elif body[0] == "#":
                self._no_tab(idx)
                idx += 1
            else:
                break
        return idx

    def _unsupported_token(self, idx: int, col: int, expected: str) -> "UnsupportedYaml":
        """Name the construct that starts at `(idx, col)` where `expected` was required."""
        text = self.lines[idx][col:]
        if col == 0 and (text[:3] in ("---", "...")) and text[3:4] in ("", " "):
            return self._fail(
                idx,
                f"a document marker `{text[:3]}` (one implicit document per file is accepted)",
                "delete the marker line",
            )
        first = text[:1]
        if first in ('"', "'"):
            return self._fail(
                idx,
                "a quoted mapping key with an escape, a space or another character outside "
                "`[A-Za-z0-9_.-]`, or a quoted scalar where a key is expected",
                "write the key as plain `[A-Za-z0-9_.-]` characters, quoted or not, then `: `",
            )
        if first in ("{", "["):
            return self._fail(
                idx,
                "a flow collection where a mapping key is expected",
                "write a plain key, then `: ` and the collection as its value",
            )
        named = STRICT_INDICATOR_NAMES.get(first)
        if named is not None:
            return self._fail(idx, *named)
        return self._fail(
            idx,
            f"expected {expected}, found `{text.strip()[:60]}` (a plain scalar continued on a "
            "second line, a key with a space or another character outside `[A-Za-z0-9_.-]`, or "
            "a key not followed by `: `)",
            "write `key: value` with a key of `[A-Za-z0-9_.-]`, and each value on one line or "
            "as a block scalar",
        )

    # -- document ----------------------------------------------------------

    def parse(self) -> YMap:
        start = self._skip(0)
        if start >= self.n:
            raise UnsupportedYaml(
                1, "an empty document (a workflow is a mapping)", "write the workflow's keys"
            )
        root, _ = self._block_mapping(start, 0, 0, first_inline=False)
        return root

    # -- block mapping -----------------------------------------------------

    def _block_mapping(self, idx: int, col: int, depth: int, first_inline: bool) -> tuple[YMap, int]:
        """Mapping whose keys start at column `col`. With `first_inline` the first key follows `- `."""
        if depth > STRICT_MAX_DEPTH:
            raise self._fail(idx, f"nesting deeper than {STRICT_MAX_DEPTH} levels", STRICT_FLATTEN)
        node = YMap(idx + 1, False)
        seen: set[str] = set()
        first = True
        while True:
            if not (first and first_inline):
                idx = self._skip(idx)
                if idx >= self.n:
                    break
                indent = self._indent(idx)
                if indent < col:
                    break
                if indent > col:
                    raise self._fail(
                        idx,
                        f"a line indented to column {indent} where column {col} is the deepest "
                        "open block (a plain scalar continued on a second line, or irregular "
                        "indentation)",
                        "write the value on one line, or as a `>-` block scalar, and indent the "
                        "keys of one mapping alike",
                    )
            first = False
            self._no_tab(idx)
            line = self.lines[idx].rstrip(" ")
            if line[col:col + 2] == "- " or line[col:] == "-":
                raise self._fail(
                    idx,
                    "a sequence entry where a mapping key is expected",
                    "indent the list deeper than the key that holds it, or start it under a key",
                )
            match = STRICT_KEY_RE.match(line, col)
            if match is None:
                raise self._unsupported_token(idx, col, "`key:`")
            key = match.group("plain") or match.group("dq") or match.group("sq")
            folded = key.lower()
            if folded in seen:
                raise self._fail(
                    idx,
                    f"a duplicate mapping key `{key}` (keys are compared ignoring case)",
                    "delete one of the two, or merge them into one",
                )
            seen.add(folded)
            key_line = idx + 1
            value, idx = self._mapping_value(idx, col, match.end(), depth)
            node.entries.append((key, key_line, value))
        return node, idx

    def _mapping_value(self, idx: int, col: int, after: int, depth: int) -> tuple[Any, int]:
        """Value of the key at `(idx, col)`; `after` is the column just past its colon."""
        line = self.lines[idx].rstrip(" ")
        pos = after
        while pos < len(line) and line[pos] == " ":
            pos += 1
        if pos < len(line) and line[pos] == "#":
            self.comments[idx + 1] = line[pos:]
            pos = len(line)
        if pos >= len(line):
            nxt = self._skip(idx + 1)
            if nxt < self.n:
                indent = self._indent(nxt)
                body = self.lines[nxt][indent:].rstrip(" ")
                is_entry = body == "-" or body.startswith("- ")
                if indent > col:
                    if is_entry:
                        return self._block_sequence(nxt, indent, depth + 1)
                    return self._block_mapping(nxt, indent, depth + 1, first_inline=False)
                if indent == col and is_entry:
                    # A sequence may sit at the column of the key that owns it.
                    return self._block_sequence(nxt, col, depth + 1)
            return YScalar("", idx + 1, "null"), idx + 1
        first = line[pos]
        if first in "|>":
            return self._block_scalar(idx, col, pos)
        if first in "[{":
            node, end_idx, end_col = self._flow(idx, pos, col, depth + 1)
            self._end_of_line(end_idx, end_col)
            return node, end_idx + 1
        if first in "\"'":
            value, end_col, style = self._quoted(idx, pos)
            self._end_of_line(idx, end_col)
            return YScalar(value, idx + 1, style), idx + 1
        return YScalar(self._plain(idx, pos), idx + 1, "plain"), idx + 1

    # -- block sequence ----------------------------------------------------

    def _block_sequence(self, idx: int, col: int, depth: int) -> tuple[YSeq, int]:
        """Sequence whose `-` entries are at column `col`."""
        if depth > STRICT_MAX_DEPTH:
            raise self._fail(idx, f"nesting deeper than {STRICT_MAX_DEPTH} levels", STRICT_FLATTEN)
        node = YSeq(idx + 1, False)
        while True:
            idx = self._skip(idx)
            if idx >= self.n:
                break
            indent = self._indent(idx)
            if indent < col:
                break
            if indent > col:
                raise self._fail(
                    idx,
                    f"a line indented to column {indent} after a sequence entry at column {col} "
                    "(a plain scalar continued on a second line, or irregular indentation)",
                    "write the value on one line, or as a `>-` block scalar, and indent the "
                    "keys of one entry alike",
                )
            self._no_tab(idx)
            line = self.lines[idx].rstrip(" ")
            body = line[col:]
            if body == "-":
                raise self._fail(
                    idx,
                    "a `-` with nothing after it (an empty entry, or one that starts on the next line)",
                    "write the entry's first key or value on the line of its `-`",
                )
            if not body.startswith("- "):
                # The next key of the mapping that owns this sequence, or an error the caller reports.
                break
            item = col + 2
            first = line[item]
            if first == " ":
                raise self._fail(idx, "more than one space after `-`", "write one space after `-`")
            if first == "#":
                raise self._fail(
                    idx,
                    "a `-` with only a comment after it (an empty sequence entry)",
                    "write the entry's first key or value on the line of its `-`, before the comment",
                )
            if first in "|>":
                raise self._fail(
                    idx,
                    "a block scalar as a sequence entry",
                    "write it as the value of a key in the entry (`- run: |`)",
                )
            if first == "-" and line[item + 1:item + 2] in ("", " "):
                raise self._fail(
                    idx,
                    "a sequence nested on the line of its parent entry (`- - x`)",
                    "write the inner list as a flow sequence (`- [a, b]`), or under a key",
                )
            if first in "[{":
                value, end_idx, end_col = self._flow(idx, item, col, depth + 1)
                self._end_of_line(end_idx, end_col)
                node.items.append(value)
                idx = end_idx + 1
            elif STRICT_KEY_RE.match(line, item) is not None:
                value, idx = self._block_mapping(idx, item, depth + 1, first_inline=True)
                node.items.append(value)
            elif first in "\"'":
                text, end_col, style = self._quoted(idx, item)
                self._end_of_line(idx, end_col)
                node.items.append(YScalar(text, idx + 1, style))
                idx += 1
            else:
                node.items.append(YScalar(self._plain(idx, item), idx + 1, "plain"))
                idx += 1
        return node, idx

    # -- scalars -----------------------------------------------------------

    def _end_of_line(self, idx: int, col: int) -> None:
        """After a quoted scalar or a flow collection only spaces and a comment may follow."""
        rest = self.lines[idx][col:]
        stripped = rest.lstrip(" ")
        if stripped == "":
            return
        if stripped[0] == "#" and rest[0] == " ":
            self.comments[idx + 1] = stripped
            return
        if stripped[0] == ":":
            raise self._fail(
                idx,
                "a quoted mapping key with an escape, a space or another character outside "
                "`[A-Za-z0-9_.-]`, or a `:` after a complete value",
                "write the key as plain `[A-Za-z0-9_.-]` characters, or quote the whole value",
            )
        raise self._fail(
            idx,
            f"`{stripped[:40]}` after a complete value on the same line (a second scalar, or a "
            "`#` that is not preceded by a space)",
            "put a space before a comment's `#`, or quote the whole value",
        )

    def _plain(self, idx: int, col: int) -> str:
        """Single-line plain scalar in block context starting at `(idx, col)`."""
        text = self.lines[idx].rstrip(" ")[col:]
        hash_at = text.find(" #")
        if hash_at != -1:
            self.comments[idx + 1] = text[hash_at + 1:]
            text = text[:hash_at].rstrip(" ")
        first = text[0]
        if first in "&*!?%@`|>,]}:":
            raise self._fail(idx, *STRICT_INDICATOR_NAMES[first])
        if first == "-" and (len(text) == 1 or text[1] == " "):
            raise self._fail(
                idx,
                "a sequence entry (`- `) on the line of a mapping key or of another entry",
                "start the list on the next line, indented under its key",
            )
        if ": " in text or text.endswith(":"):
            raise self._fail(
                idx,
                "`: ` inside a plain scalar, or a key with a space or another character outside "
                "`[A-Za-z0-9_.-]`",
                "quote the value if it is one, and write a key as `[A-Za-z0-9_.-]` characters",
            )
        return text

    def _quoted(self, idx: int, col: int) -> tuple[str, int, str]:
        """Single-line quoted scalar opening at `(idx, col)`. Returns value, end column, style."""
        line = self.lines[idx]
        length = len(line)
        quote = line[col]
        out: list[str] = []
        pos = col + 1
        if quote == "'":
            while True:
                if pos >= length:
                    raise self._fail(
                        idx,
                        "a single-quoted scalar that is not closed on its own line (quoted "
                        "scalars that span lines are not supported)",
                        "close the quote on the line that opens it, or use a `|` block scalar "
                        "for text of several lines",
                    )
                ch = line[pos]
                if ch == "'":
                    if line[pos + 1:pos + 2] == "'":
                        out.append("'")
                        pos += 2
                        continue
                    return "".join(out), pos + 1, "single"
                out.append(ch)
                pos += 1
        while True:
            if pos >= length:
                raise self._fail(
                    idx,
                    "a double-quoted scalar that is not closed on its own line (quoted scalars "
                    "that span lines are not supported)",
                    "close the quote on the line that opens it, or use a `|` block scalar for "
                    "text of several lines",
                )
            ch = line[pos]
            if ch == '"':
                return "".join(out), pos + 1, "double"
            if ch != "\\":
                out.append(ch)
                pos += 1
                continue
            esc = line[pos + 1:pos + 2]
            if esc == "":
                raise self._fail(
                    idx,
                    "a `\\` at the end of a line inside a double-quoted scalar (a scalar that "
                    "spans lines)",
                    "close the quote on the line that opens it",
                )
            if esc in STRICT_ESCAPES:
                decoded = STRICT_ESCAPES[esc]
                pos += 2
            elif esc in STRICT_HEX_ESCAPES:
                width = STRICT_HEX_ESCAPES[esc]
                digits = line[pos + 2:pos + 2 + width]
                if len(digits) != width or STRICT_HEX_RE.fullmatch(digits) is None:
                    raise self._fail(
                        idx,
                        f"a malformed `\\{esc}` escape in a double-quoted scalar",
                        f"write `\\{esc}` followed by exactly {width} hex digits",
                    )
                code = int(digits, 16)
                if code > 0x10FFFF or 0xD800 <= code <= 0xDFFF:
                    raise self._fail(
                        idx,
                        f"a `\\{esc}{digits}` escape that is not a Unicode scalar value",
                        "write the character itself, or the escape of one Unicode scalar value",
                    )
                decoded = chr(code)
                pos += 2 + width
            else:
                raise self._fail(
                    idx,
                    f"an unknown escape `\\{esc}` in a double-quoted scalar",
                    "write `\\\\` for a backslash, or use a single-quoted scalar",
                )
            if decoded not in "\t\n" and not " " <= decoded <= "~":
                reason = _refused_character(decoded)
                if reason is not None:
                    raise self._fail(
                        idx,
                        f"an escape in a double-quoted scalar that yields {reason[0]}",
                        "remove the escape",
                    )
            out.append(decoded)

    def _block_scalar(self, idx: int, col: int, pos: int) -> tuple[YScalar, int]:
        """Block scalar whose header is at `(idx, pos)`, value of the key at column `col`."""
        line = self.lines[idx].rstrip(" ")
        header = STRICT_BLOCK_HEADER_RE.fullmatch(line, pos)
        if header is None:
            if any(ch.isdigit() for ch in line[pos + 1:pos + 3]):
                raise self._fail(
                    idx,
                    "a block scalar with an explicit indentation indicator (`|2`, `>1-`)",
                    "remove the digit and let the first text line set the indentation",
                )
            raise self._fail(
                idx,
                f"an unsupported block scalar header `{line[pos:][:20]}`",
                "write `|`, `|-`, `|+`, `>`, `>-` or `>+`, then nothing but a comment after a space",
            )
        if header.group("comment"):
            self.comments[idx + 1] = header.group("comment").lstrip(" ")
        text_indent: int | None = None
        longest_leading_blank = 0
        text: list[str] = []
        nxt = idx + 1
        while nxt < self.n:
            cur = self.lines[nxt]
            body = cur.lstrip(" ")
            if body == "":
                if text_indent is None:
                    longest_leading_blank = max(longest_leading_blank, len(cur))
                text.append("")
                nxt += 1
                continue
            indent = len(cur) - len(body)
            if text_indent is None:
                if indent <= col:
                    break
                if body[0] == "\t":
                    # The first text line fixes the indentation of the scalar, and a tab
                    # there is where readers part. Later lines are plain text.
                    raise self._fail(
                        nxt,
                        "a tab that starts the first text line of a block scalar (that line "
                        "sets the scalar's indentation)",
                        "begin that line with another character, or indent it with spaces",
                    )
                text_indent = indent
                if longest_leading_blank > text_indent:
                    raise self._fail(
                        nxt,
                        "a block scalar whose leading blank line holds more spaces than its "
                        "first text line (parsers disagree on its indentation)",
                        "delete the spaces on the blank line",
                    )
            elif indent < text_indent:
                if indent > col:
                    raise self._fail(
                        nxt,
                        "a line inside a block scalar indented less than the scalar's first "
                        "line and more than its key",
                        "indent every line of the text at least as far as its first line",
                    )
                break
            text.append(cur[text_indent:])
            nxt += 1
        style = "literal" if header.group("kind") == "|" else "folded"
        return YScalar("\n".join(text), idx + 1, style), nxt

    # -- flow collections --------------------------------------------------

    def _flow_space(self, idx: int, col: int, parent: int, opened: int) -> tuple[int, int, bool]:
        """Skip spaces, comments and line breaks inside a flow collection.

        Returns the position of the next token and whether a line break was crossed.
        """
        crossed = False
        while True:
            line = self.lines[idx]
            while col < len(line) and line[col] == " ":
                col += 1
            if col < len(line) and line[col] != "#":
                return idx, col, crossed
            if col < len(line):
                if col > 0 and line[col - 1] != " ":
                    raise self._fail(
                        idx,
                        "a `#` inside a flow collection that is not preceded by a space",
                        "put a space before the `#`, or quote the value that holds it",
                    )
                self.comments[idx + 1] = line[col:]
            idx += 1
            col = 0
            crossed = True
            if idx >= self.n:
                raise self._fail(
                    opened,
                    "a flow collection (`[` or `{`) that is never closed",
                    "close it with `]` or `}`",
                )
            self._no_tab(idx)
            body = self.lines[idx].lstrip(" ")
            if body == "" or body[0] == "#":
                continue
            indent = len(self.lines[idx]) - len(body)
            if indent < parent or (indent == parent and body[0] not in "]}"):
                raise self._fail(
                    idx,
                    "a line of a flow collection that is not indented deeper than the key or "
                    "`-` that owns it",
                    "indent it deeper than that key or `-`",
                )

    def _flow(self, idx: int, col: int, parent: int, depth: int) -> tuple[Any, int, int]:
        """Flow collection opening at `(idx, col)`. Returns node, end line index, end column."""
        if depth > STRICT_MAX_DEPTH:
            raise self._fail(idx, f"nesting deeper than {STRICT_MAX_DEPTH} levels", STRICT_FLATTEN)
        opened = idx
        is_map = self.lines[idx][col] == "{"
        closer = "}" if is_map else "]"
        node: Any = YMap(idx + 1, True) if is_map else YSeq(idx + 1, True)
        seen: set[str] = set()
        idx, col, _ = self._flow_space(idx, col + 1, parent, opened)
        if self.lines[idx][col] == closer:
            return node, idx, col + 1
        while True:
            line = self.lines[idx]
            if is_map:
                match = STRICT_FLOW_KEY_RE.match(line, col)
                if match is None:
                    raise self._fail(
                        idx,
                        f"`{line[col:].strip()[:40]}` where a flow mapping needs `key: value` "
                        "(a key outside `[A-Za-z0-9_.-]`, an escaped key, a key with no value, "
                        "an anchor, an alias, a tag, `?`, or an empty entry)",
                        "write each entry as `key: value` with a key of `[A-Za-z0-9_.-]`",
                    )
                key = match.group("plain") or match.group("dq") or match.group("sq")
                folded = key.lower()
                if folded in seen:
                    raise self._fail(
                        idx,
                        f"a duplicate mapping key `{key}` (keys are compared ignoring case)",
                        "delete one of the two, or merge them into one",
                    )
                seen.add(folded)
                key_line = idx + 1
                col = match.end()
                if col >= len(line) or line[col] in "#,}]":
                    raise self._fail(
                        idx,
                        f"flow mapping key `{key}` with no value on its line",
                        "write its value after `: ` on the same line, or `''` for an empty one",
                    )
                value, idx, col = self._flow_value(idx, col, parent, depth)
                node.entries.append((key, key_line, value))
            else:
                value, idx, col = self._flow_value(idx, col, parent, depth)
                node.items.append(value)
            idx, col, crossed = self._flow_space(idx, col, parent, opened)
            token = self.lines[idx][col]
            if token == closer:
                return node, idx, col + 1
            if token == "," and not crossed:
                idx, col, _ = self._flow_space(idx, col + 1, parent, opened)
                if self.lines[idx][col] in "]},":
                    raise self._fail(
                        idx,
                        "a trailing comma or an empty entry in a flow collection",
                        "delete the extra comma",
                    )
                continue
            raise self._fail(
                idx,
                f"`{self.lines[idx][col:].strip()[:40]}` where a flow collection needs `,` or "
                f"`{closer}` (a scalar continued on a second line, a `:` after a value, a line "
                "break before a comma, or a missing comma)",
                f"write `,` right after each entry and `{closer}` after the last, and quote a "
                "value that holds `:` or spans lines",
            )

    def _flow_value(self, idx: int, col: int, parent: int, depth: int) -> tuple[Any, int, int]:
        line = self.lines[idx]
        first = line[col]
        if first in "[{":
            return self._flow(idx, col, parent, depth + 1)
        if first in "\"'":
            text, end_col, style = self._quoted(idx, col)
            return YScalar(text, idx + 1, style), idx, end_col
        match = STRICT_FLOW_PLAIN_RE.match(line, col)
        if match is None:
            named = STRICT_INDICATOR_NAMES.get(first)
            if named is not None:
                raise self._fail(idx, *named)
            raise self._fail(
                idx,
                f"`{line[col:].strip()[:40]}` where a flow collection needs a value (an empty "
                "entry, or a plain scalar that starts with a character outside "
                "`[A-Za-z0-9_./$~+=^-]`)",
                "quote the value, or delete the empty entry",
            )
        text = match.group(0).rstrip(" ")
        return YScalar(text, idx + 1, "plain"), idx, col + len(text)


def parse_strict(text: str) -> tuple[YMap, dict[int, str]]:
    """Parse `text` as the strict subset. Raises `UnsupportedYaml` for anything outside it."""
    _check_characters(text)
    parser = _StrictParser(text.split("\n"))
    root = parser.parse()
    return root, parser.comments


# -- the rules, evaluated on the tree ---------------------------------------

PERM_SCOPE_RE = re.compile(r"[a-z][a-z0-9-]*")
TREE_TRIGGER_RE = re.compile(r"\b(?P<trig>pull_request_target|workflow_run)\b", re.IGNORECASE)
# `on`, and the other plain scalars a YAML 1.1 parser resolves to the same boolean.
YAML11_TRUE_KEYS = frozenset({"on", "y", "yes", "true"})
# What an action reference is made of. GitHub also splits the path at `\`, and
# drops empty path segments, so neither may be used to spell `actions/checkout`
# in a way the comparison below does not see.
TREE_USES_VALUE_RE = re.compile(r"[A-Za-z0-9_.:/@-]+")


def _entry(node: YMap, name: str) -> tuple[str, int, Any] | None:
    """The entry of `node` whose key is `name` ignoring case (at most one: see the parser)."""
    for entry in node.entries:
        if entry[0].lower() == name:
            return entry
    return None


def _tree_permissions(
    path: Path, line: int, node: Any, is_top: bool, job: str | None, errors: list[str]
) -> None:
    if isinstance(node, YScalar):
        if node.style == "null":
            errors.append(
                f"{path}:{line}: empty `permissions:` is forbidden; write `permissions: {{}}` "
                "or list the read-only scopes"
            )
        elif node.style in STRICT_INLINE_STYLES and node.value == "read-all":
            pass
        elif node.style in STRICT_INLINE_STYLES and node.value == "write-all":
            errors.append(f"{path}:{line}: permissive `permissions: write-all` is forbidden")
        else:
            errors.append(f"{path}:{line}: unrecognized `permissions:` specification `{node.value}`")
        return
    if not isinstance(node, YMap):
        errors.append(f"{path}:{line}: unrecognized `permissions:` specification (a sequence)")
        return
    allowed = set() if is_top else ALLOWED_WRITE_SCOPES.get((path.name, job or ""), set())
    for scope, entry_line, level in node.entries:
        if PERM_SCOPE_RE.fullmatch(scope) is None:
            errors.append(f"{path}:{entry_line}: unrecognized permission entry `{scope}`")
        elif not isinstance(level, YScalar) or level.style not in STRICT_INLINE_STYLES:
            errors.append(f"{path}:{entry_line}: invalid permission level for `{scope}` (not a one-line scalar)")
        elif level.value not in {"read", "write", "none"}:
            errors.append(f"{path}:{entry_line}: invalid permission level `{scope}: {level.value}`")
        elif level.value == "write" and scope not in allowed:
            where_scope = "top-level" if is_top else f"job `{job}`"
            errors.append(
                f"{path}:{entry_line}: unallowlisted write permission `{scope}: write` in {where_scope}"
            )


def _tree_triggers(path: Path, node: Any, errors: list[str]) -> None:
    """Every key and every scalar under `on:` is searched for a forbidden trigger."""

    def search(text: str, line: int) -> None:
        for match in TREE_TRIGGER_RE.finditer(text):
            errors.append(f"{path}:{line}: `{match.group('trig').lower()}` workflow trigger is forbidden")

    if isinstance(node, YScalar):
        if node.style in ("literal", "folded"):
            errors.append(f"{path}:{node.line}: a block scalar under `on:` is not a trigger this checker can read")
        search(node.value, node.line)
    elif isinstance(node, YMap):
        for key, line, value in node.entries:
            search(key, line)
            _tree_triggers(path, value, errors)
    else:
        for item in node.items:
            _tree_triggers(path, item, errors)


def _tree_persist_credentials_false(step: YMap) -> bool:
    with_entry = _entry(step, "with")
    if with_entry is None or not isinstance(with_entry[2], YMap):
        return False
    setting = _entry(with_entry[2], "persist-credentials")
    if setting is None:
        return False
    value = setting[2]
    return (
        isinstance(value, YScalar)
        and value.style in STRICT_INLINE_STYLES
        and value.value == "false"
    )


def _tree_uses(
    path: Path,
    node: Any,
    comments: dict[int, str],
    errors: list[str],
    warnings: list[str],
    local: list[tuple[int, str]],
) -> None:
    """Every key named `uses`, wherever it is in the document, is held to rule 1 and rule 3.

    A `./` reference is appended to `local` as `(line, reference)` for `resolve_local_ref`.
    """
    if isinstance(node, YMap):
        for key, line, value in node.entries:
            if key.lower() == "uses":
                if (
                    not isinstance(value, YScalar)
                    or value.style not in STRICT_INLINE_STYLES
                    or not value.value
                ):
                    errors.append(
                        f"{path}:{line}: multiline or empty `uses:` is forbidden; place `uses: owner/repo@<40-hex-sha>` on one line"
                    )
                elif TREE_USES_VALUE_RE.fullmatch(value.value) is None:
                    errors.append(
                        f"{path}:{line}: malformed `uses:` value: only `[A-Za-z0-9_.:/@-]` may "
                        "appear in an action reference"
                    )
                elif value.value.startswith("./"):
                    local.append((line, value.value))
                elif value.value.lower().startswith("docker://") and not value.value.startswith("docker://"):
                    # The scheme is recognised ignoring case, so `Docker://` is never taken
                    # for an `owner/repo` reference; only the lower-case spelling is accepted.
                    errors.append(
                        f"{path}:{line}: docker image `{value.value}` must spell its scheme "
                        "`docker://` in lower case and be pinned by a full @sha256:<64-hex> digest"
                    )
                elif value.value.count("@") > 1 and not value.value.startswith("docker://"):
                    errors.append(
                        f"{path}:{line}: `{value.value}` holds more than one `@`, so which part "
                        "is the pinned ref depends on who splits it"
                    )
                else:
                    # GitHub resolves `Actions/Checkout` and `actions//checkout` to the same
                    # repository, and a git host serves `checkout.git` as `checkout`.
                    segments = [
                        part for part in value.value.partition("@")[0].lower().split("/") if part
                    ]
                    if len(segments) > 1 and segments[1].endswith(".git"):
                        errors.append(
                            f"{path}:{line}: the repository in `{value.value}` ends in `.git`; "
                            "name it as `owner/repo`, without the suffix"
                        )
                    else:
                        validate_uses_ref(
                            path, line, value.value, comments.get(line, ""), errors, warnings
                        )
                        if segments[:2] == ["actions", "checkout"] and not _tree_persist_credentials_false(node):
                            errors.append(
                                f"{path}:{line}: actions/checkout without `persist-credentials: false`"
                            )
            _tree_uses(path, value, comments, errors, warnings, local)
    elif isinstance(node, YSeq):
        for item in node.items:
            _tree_uses(path, item, comments, errors, warnings, local)


# -- local references: `uses: ./path` ----------------------------------------
#
# A `./` reference is not pinned, because it names this repository at the
# commit being run. That makes what it names part of the workflow, so it is
# read: `./dir` must be a directory of the repository holding `action.yml` or
# `action.yaml`, and each such file is parsed by `parse_strict` and its
# `uses:` held to rules 1 and 3, as are the action files those name in turn.
# `./.github/workflows/x.yml` must be a workflow file, which is checked as one.
# Every action file under `.github/` is read whether or not anything names it.
#
# Refused, because the target cannot be established from the tree: a `..`
# segment, an `@ref`, a path through a symbolic link, a directory with no
# action file (which includes an action that is only a `Dockerfile`), an
# action file spelled other than `action.yml` or `action.yaml` (the runner on
# Linux does not open `Action.yml`, and runs a `Dockerfile` instead), and a
# reference in a file that is not under `<root>/.github/workflows` and is not
# an action file being read from a known root.
#
# Not covered. The path is resolved against the checked tree, as the runner
# resolves it against its workspace. A job that checks out another repository
# or ref over the workspace and then runs `./` executes that other tree, which
# no static check of this one can see. What an action file runs other than
# `uses:` (a `runs.image`, a script, a `run:` step) is not judged here, as a
# `run:` step of a workflow is not.

ACTION_FILE_NAMES = ("action.yml", "action.yaml")


def is_workflow_name(name: str) -> bool:
    """`x.yml`, `x.YAML` and a file named just `.yml`: the ending decides, whatever its case."""
    return name.lower().endswith((".yml", ".yaml"))


def action_files_in(directory: Path) -> list[Path]:
    """The action files directly in `directory`, whatever the case of their names."""
    try:
        names = sorted(os.listdir(directory))
    except OSError:
        return []
    return [directory / name for name in names if name.lower() in ACTION_FILE_NAMES]


def repository_of(path: Path) -> Path | None:
    """The root of the tree a workflow file belongs to, or None if it is not laid out as one."""
    if path.parent.name == "workflows" and path.parent.parent.name == ".github":
        return path.parent.parent.parent
    return None


def resolve_local_ref(
    path: Path, line: int, ref: str, root: Path | None, errors: list[str]
) -> list[Path]:
    """Check one `./` reference. Returns the action files it names, which the caller reads."""
    where = f"{path}:{line}"
    if root is None:
        errors.append(
            f"{where}: local reference `{ref}` cannot be resolved: this file is not under "
            "`.github/workflows` of a repository; move it there and check that repository's root"
        )
        return []
    if "@" in ref:
        errors.append(f"{where}: local reference `{ref}` takes no `@ref`; remove it")
        return []
    segments = ref.split("/")[1:]
    if ".." in segments:
        errors.append(
            f"{where}: local reference `{ref}` holds a `..` segment; name the directory by "
            "its path from the repository root"
        )
        return []
    parts = [segment for segment in segments if segment not in ("", ".")]
    target = root
    for part in parts:
        target = target / part
        if target.is_symlink():
            errors.append(
                f"{where}: local reference `{ref}` passes through a symbolic link "
                f"(`{target.relative_to(root)}`); name the real directory"
            )
            return []
    if target.is_file():
        if len(parts) == 3 and parts[:2] == [".github", "workflows"] and is_workflow_name(parts[2]):
            return []  # A reusable workflow of this repository: it is checked as a workflow.
        errors.append(
            f"{where}: local reference `{ref}` names a file that is not a workflow under "
            "`.github/workflows`; name a local action by its directory"
        )
        return []
    if not target.is_dir():
        errors.append(
            f"{where}: local reference `{ref}` names no directory of this repository; name the "
            "directory that holds the action's `action.yml`, by its path from the repository root"
        )
        return []
    found = action_files_in(target)
    if not found:
        errors.append(
            f"{where}: local reference `{ref}` names a directory that holds no `action.yml` "
            "or `action.yaml`, so what it runs cannot be read; add the action file (a "
            "`Dockerfile` alone is not read)"
        )
    for action in found:
        if action.is_symlink():
            errors.append(
                f"{where}: `{action.relative_to(root)}`, named by local reference `{ref}`, is a "
                "symbolic link; commit the file itself"
            )
        elif action.name not in ACTION_FILE_NAMES:
            # The runner opens these two names exactly. On a case-sensitive file
            # system `Action.yml` is never read, and a `Dockerfile` beside it runs instead.
            errors.append(
                f"{where}: `{action.relative_to(root)}`, named by local reference `{ref}`, is "
                "not a name the runner reads; rename it to `action.yml` or `action.yaml`"
            )
    return [action for action in found if not action.is_symlink()]


def check_tree(
    path: Path,
    root: YMap,
    comments: dict[int, str],
    errors: list[str],
    warnings: list[str],
    local: list[tuple[int, str]] | None = None,
) -> None:
    """Evaluate every rule on the tree `parse_strict` built. `local` collects `./` references."""
    top = _entry(root, "permissions")
    if top is None:
        errors.append(
            f"{path}:1: no top-level `permissions:` block; declare the least the workflow needs"
        )
    else:
        _tree_permissions(path, top[1], top[2], True, None, errors)

    jobs = _entry(root, "jobs")
    if jobs is not None:
        if not isinstance(jobs[2], YMap):
            errors.append(f"{path}:{jobs[1]}: `jobs:` is not a mapping of job ids")
        else:
            for job_id, job_line, job in jobs[2].entries:
                if not isinstance(job, YMap):
                    errors.append(f"{path}:{job_line}: job `{job_id}` is not a mapping")
                    continue
                job_permissions = _entry(job, "permissions")
                if job_permissions is not None:
                    _tree_permissions(
                        path, job_permissions[1], job_permissions[2], False, job_id, errors
                    )

    for key, _, value in root.entries:
        if key.lower() in YAML11_TRUE_KEYS:
            _tree_triggers(path, value, errors)

    _tree_uses(path, root, comments, errors, warnings, [] if local is None else local)


# -- second opinion: PyYAML, when the interpreter happens to have it --------
#
# This is a tripwire for a bug in `parse_strict`, not part of the argument
# above. If PyYAML is importable, every file the strict parser accepts is
# also parsed by PyYAML (its Python scanner and, when built in, LibYAML) and
# the two trees must be identical: same mappings, same key order, same
# scalars. A difference, or a file PyYAML cannot parse, is an error. It can
# only add an error. Where PyYAML is absent the check does not run and `main`
# says so; CHECK_ACTION_PINS_REQUIRE_PYYAML=1 turns its absence into a
# failure, for a job that installs a hash-locked PyYAML first.
#
# Where the module may come from. A plain `import yaml` takes the first
# `yaml` on `sys.path`, and the first entry is the script's own directory, so
# a `tools/ci/yaml.py` in a pull request would run as the reference parser
# inside the gate. `locate_reference` therefore never imports by name. It
# searches only the `sys.path` entries that lie outside the untrusted trees:
# the script's directory, the repository the script is in, and the tree being
# checked. And it fails closed: a `yaml` found on an entry inside one of them
# is an error, not a fallback, and so is a `yaml` on a trusted entry whose
# files resolve (through a symbolic link, say) into one of them. While PyYAML
# loads, `sys.path` holds the trusted entries only, so what it imports comes
# from there too. The one exception is the interpreter's own site-packages
# when a virtual environment was created inside the tree (a developer's
# `.venv`): PyYAML there is not used and not an error. Run as a script, the
# entries inside the script's directory and its repository are also taken off
# `sys.path` before the first import (see the top of this file).

REQUIRE_PYYAML_ENV = "CHECK_ACTION_PINS_REQUIRE_PYYAML"
_REFERENCE_CACHE: dict[tuple[Any, ...], tuple[Any, str | None]] = {}


def _resolved(entry: str | Path) -> Path | None:
    try:
        return Path(entry or os.getcwd()).resolve()
    except (OSError, RuntimeError, ValueError):
        return None


def _untrusted_trees(roots: tuple[Path, ...]) -> list[Path]:
    here = Path(__file__).resolve().parent
    trees = [here]
    if here.name == "ci" and here.parent.name == "tools":
        trees.append(here.parent.parent)
    for root in roots:
        resolved = _resolved(root)
        if resolved is not None:
            trees.append(resolved)
    return trees


def _site_directories() -> set[Path]:
    found: set[Path] = set()
    try:
        import site

        candidates = list(site.getsitepackages()) + [site.getusersitepackages()]
    except Exception:  # noqa: BLE001 - an interpreter without `site` has no such directories
        candidates = []
    for candidate in candidates:
        resolved = _resolved(candidate)
        if resolved is not None:
            found.add(resolved)
    return found


def locate_reference(*roots: Path) -> tuple[Any, str | None]:
    """`(the PyYAML module or None, the reason the gate must fail or None)`.

    The module is loaded only from a `sys.path` entry outside the untrusted
    trees (see above). `roots` are the trees being checked.
    """
    trees = _untrusted_trees(roots)
    key = (tuple(sys.path), tuple(trees), id(sys.modules.get("yaml")), _resolved(""))
    if key not in _REFERENCE_CACHE:
        _REFERENCE_CACHE[key] = _locate_reference(trees)
    return _REFERENCE_CACHE[key]


def _locate_reference(trees: list[Path]) -> tuple[Any, str | None]:
    def untrusted(location: Path | None) -> bool:
        return location is None or any(location == tree or tree in location.parents for tree in trees)

    site_directories = _site_directories()
    trusted: list[str] = []
    # The script's own directory is looked at even when it is not on `sys.path`.
    for entry in [str(trees[0])] + list(sys.path):
        location = _resolved(entry)
        if not untrusted(location):
            trusted.append(str(location))
        elif location is not None and location not in site_directories:
            try:
                planted = importlib.machinery.PathFinder.find_spec("yaml", [str(location)])
            except Exception:  # noqa: BLE001 - a finder that fails on this entry found something odd
                planted = None
                return None, (
                    f"looking for a module named `yaml` in {location} failed; refusing to "
                    "choose a reference parser"
                )
            if planted is not None:
                origin = planted.origin or str(location / "yaml")
                return None, (
                    f"a module named `yaml` at {origin} is inside the repository or beside this "
                    "script; refusing to use it as the reference parser (remove it: PyYAML "
                    "belongs in the interpreter's site-packages, outside the checked tree)"
                )

    loaded = sys.modules.get("yaml")
    if loaded is not None:
        origin = getattr(loaded, "__file__", None)
        location = _resolved(os.path.dirname(origin)) if origin else None
        if untrusted(location):
            if location is not None and location.parent in site_directories:
                return None, None
            return None, (
                f"a module named `yaml` from {origin or 'an unknown place'} is already loaded "
                "and is inside the repository or beside this script; refusing to use it as the "
                "reference parser"
            )
        return loaded, None

    try:
        spec = importlib.machinery.PathFinder.find_spec("yaml", trusted)
    except Exception:  # noqa: BLE001
        spec = None
    if spec is None or spec.loader is None or not spec.origin:
        return None, None
    # A trusted entry can still hold a symbolic link into an untrusted tree, or be
    # a parent of one (a checkout in a directory named `yaml`). Where the code
    # actually lives decides.
    for place in [spec.origin] + list(spec.submodule_search_locations or []):
        if untrusted(_resolved(place)):
            return None, (
                f"the module named `yaml` found at {spec.origin} resolves to {_resolved(place)}, "
                "inside the repository or beside this script; refusing to use it as the "
                "reference parser (install PyYAML as a regular package outside the checked tree)"
            )
    module = importlib.util.module_from_spec(spec)
    sys.modules["yaml"] = module
    # What PyYAML imports as it loads (`datetime`, `base64`, ...) is looked up on
    # the trusted entries only, so a module in the tree cannot stand in for one.
    saved_path = list(sys.path)
    sys.path[:] = trusted
    try:
        spec.loader.exec_module(module)
    except Exception as exc:  # noqa: BLE001 - a broken install is an absent reference
        sys.modules.pop("yaml", None)
        for name in [name for name in sys.modules if name.startswith("yaml.")]:
            sys.modules.pop(name, None)
        if isinstance(exc, ImportError):
            return None, None
        return None, f"PyYAML at {spec.origin} failed to load ({type(exc).__name__})"
    finally:
        sys.path[:] = saved_path
    return module, None


def reference_problem(*roots: Path) -> str | None:
    """Why no reference parser may be chosen at all (a planted module), or None."""
    return locate_reference(*roots)[1]


def reference_parsers(*roots: Path) -> list[tuple[str, Any, Any]]:
    """`(name, yaml module, loader)` for each reference parser available, or `[]`."""
    yaml = locate_reference(*roots)[0]
    if yaml is None:
        return []
    version = getattr(yaml, "__version__", "?")
    found = [(f"PyYAML {version}", yaml, yaml.SafeLoader)]
    c_loader = getattr(yaml, "CSafeLoader", None)
    if c_loader is not None:
        found.append((f"LibYAML (PyYAML {version})", yaml, c_loader))
    return found


def canonical_strict(node: Any) -> Any:
    if isinstance(node, YMap):
        return ("map", tuple((key, canonical_strict(value)) for key, _, value in node.entries))
    if isinstance(node, YSeq):
        return ("seq", tuple(canonical_strict(item) for item in node.items))
    if node.style in ("literal", "folded"):
        # Folding and chomping change white space only; which lines are text is what matters.
        return ("block", "".join(node.value.split()))
    return ("scalar", node.value)


def canonical_reference(yaml: Any, node: Any, depth: int = 0) -> Any:
    if depth > 2 * STRICT_MAX_DEPTH:
        raise ValueError("nesting too deep")
    if isinstance(node, yaml.MappingNode):
        pairs = []
        for key, value in node.value:
            if not isinstance(key, yaml.ScalarNode):
                raise ValueError("a mapping key that is not a scalar")
            pairs.append((key.value, canonical_reference(yaml, value, depth + 1)))
        return ("map", tuple(pairs))
    if isinstance(node, yaml.SequenceNode):
        return ("seq", tuple(canonical_reference(yaml, item, depth + 1) for item in node.value))
    if node.style in ("|", ">"):
        return ("block", "".join(node.value.split()))
    return ("scalar", node.value)


def cross_check(
    path: Path, text: str, root: YMap, errors: list[str], *trees: Path
) -> None:
    """Compare the strict tree with each available reference parser's tree."""
    problem = reference_problem(*trees)
    if problem is not None:
        errors.append(f"{path}:1: {problem}")
        return
    expected = canonical_strict(root)
    for name, yaml, loader in reference_parsers(*trees):
        try:
            documents = list(yaml.compose_all(text, Loader=loader))
            if len(documents) != 1:
                raise ValueError(f"{len(documents)} documents")
            actual = canonical_reference(yaml, documents[0])
        except Exception as exc:  # noqa: BLE001 - any failure of the reference is a refusal
            errors.append(
                f"{path}:1: {name} cannot read a file the strict subset parser accepted "
                f"({type(exc).__name__}); refusing it"
            )
            continue
        if actual != expected:
            errors.append(
                f"{path}:1: {name} and the strict subset parser read this file differently; refusing it"
            )


def _merge(target: list[str], extra: list[str]) -> None:
    present = set(target)
    for message in extra:
        if message not in present:
            target.append(message)
            present.add(message)


# A workflow is a few tens of kilobytes (the largest here, verified-ci.yml, is
# 32). The line scanner kept above is quadratic in the worst case: on a file
# the strict parser accepts, many checkout `uses:` keys nested in one step
# took 1.8 seconds at this size and 6.8 at 250 KiB (on a file it refuses,
# where the scanner is no longer run, 45 seconds). A file a reviewer cannot
# read is not one to wave through either, so a larger file is an error and is
# not read at all.
MAX_FILE_BYTES = 128 * 1024


def examine(path: Path, root: Path | None, is_action: bool) -> tuple[list[str], list[str], list[Path]]:
    """Errors, warnings, and the local action files named by one workflow or action file.

    Anything that cannot be modelled is an error. `root` is the tree `./`
    references are resolved in. An action file is held to the `uses:` rules
    only: it has no `permissions:` and no `on:`, so the workflow rules and the
    line scanner, which looks for them, do not apply to it.
    """
    if path.is_symlink() and is_action:
        return [f"{path}:1: this action file is a symbolic link, refused; commit the file itself"], [], []
    try:
        with path.open("rb") as handle:
            data = handle.read(MAX_FILE_BYTES + 1)
    except OSError as exc:
        return [
            f"{path}:1: cannot be read ({type(exc).__name__}), refused; commit it as a regular, "
            "readable file"
        ], [], []
    if len(data) > MAX_FILE_BYTES:
        return [
            f"{path}:1: the file is larger than {MAX_FILE_BYTES} bytes, refused without reading "
            "it; split it into smaller workflows or actions"
        ], [], []
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        line_no = data.count(b"\n", 0, exc.start) + 1
        return [
            f"{path}:{line_no}: unsupported YAML construct: byte 0x{data[exc.start]:02x} is not "
            "valid UTF-8 (the checker does not guess an encoding); save the file as UTF-8"
        ], [], []

    errors: list[str] = []
    warnings: list[str] = []
    actions: list[Path] = []

    # 1. The strict subset parser and the rules on its tree. A file it refuses has no
    #    tree, so the refusal is the error; a failure of this code itself is one too.
    tree_errors: list[str] = []
    tree_warnings: list[str] = []
    try:
        tree, comments = parse_strict(text)
        local: list[tuple[int, str]] = []
        if is_action:
            _tree_uses(path, tree, comments, tree_errors, tree_warnings, local)
        else:
            check_tree(path, tree, comments, tree_errors, tree_warnings, local)
        for line, ref in local:
            actions.extend(resolve_local_ref(path, line, ref, root, tree_errors))
        cross_check(path, text, tree, tree_errors, *([] if root is None else [root]))
    except UnsupportedYaml as exc:
        errors.append(f"{path}:{exc.line_no}: unsupported YAML construct: {exc.message}")
    except Exception as exc:  # noqa: BLE001 - a crash must be a refusal, not a traceback or a pass
        errors.append(
            f"{path}:1: the strict subset parser failed on this file ({type(exc).__name__}); refusing it"
        )

    # 2. The line scanner, as before, and everything it reports. Universal newlines are
    #    applied by hand because the file is now read as bytes; the scanner sees what
    #    `read_text` used to give it. Not on a file step 1 refused or failed on: that
    #    file has failed already, the scanner can only add errors, and it is quadratic
    #    on exactly the shapes the strict parser refuses (many `uses:` keys in one step:
    #    45 seconds at 250 KiB, against a few milliseconds for the strict parser).
    if not is_action and not errors:
        try:
            scan_lines(path, text.replace("\r\n", "\n").replace("\r", "\n"), errors, warnings)
        except Exception as exc:  # noqa: BLE001
            errors.append(
                f"{path}:1: the line scanner failed on this file ({type(exc).__name__}); refusing it"
            )

    # 3. What the tree shows that the scanner has not already said in the same words.
    _merge(errors, tree_errors)
    _merge(warnings, tree_warnings)
    return errors, warnings, actions


def check_file(path: Path, root: Path | None = None) -> tuple[list[str], list[str]]:
    """Errors and warnings for one workflow file. Anything that cannot be modelled is an error.

    `./` references are resolved in `root`, by default the tree that holds
    `path` as `.github/workflows/<name>`. The action files they name are read
    by `check_repository`, not here.
    """
    errors, warnings, _ = examine(path, repository_of(path) if root is None else root, False)
    return errors, warnings


def workflow_files(root: Path) -> list[Path]:
    """Every file in `.github/workflows` whose name ends in `.yml` or `.yaml`, whatever its case."""
    directory = root / ".github" / "workflows"
    if not directory.is_dir():
        return []
    return sorted(p for p in directory.iterdir() if is_workflow_name(p.name) and p.is_file())


def action_files_under(directory: Path) -> list[Path]:
    """Every action file below `directory`. Symbolic links to directories are not followed."""
    found: list[Path] = []
    for current, directories, names in os.walk(directory, followlinks=False):
        directories.sort()
        found.extend(Path(current) / name for name in sorted(names) if name.lower() in ACTION_FILE_NAMES)
    return found


def check_repository(root: Path) -> tuple[int, int, list[str], list[str]]:
    """Check every workflow of `root` and every local action file a workflow can reach.

    Returns `(workflow files, action files, errors, warnings)`.
    """
    all_errors: list[str] = []
    all_warnings: list[str] = []
    workflows = workflow_files(root)
    pending = action_files_under(root / ".github")
    for path in workflows:
        errors, warnings, named = examine(path, root, False)
        all_errors.extend(errors)
        all_warnings.extend(warnings)
        pending.extend(named)
    seen: set[Path] = set()
    while pending:
        path = pending.pop(0)
        if path in seen:
            continue
        seen.add(path)
        errors, warnings, named = examine(path, root, True)
        all_errors.extend(errors)
        all_warnings.extend(warnings)
        pending.extend(named)
    return len(workflows), len(seen), all_errors, all_warnings


ALLOW_NO_WORKFLOWS_FLAG = "--allow-no-workflows"
USAGE = f"usage: check_action_pins.py [{ALLOW_NO_WORKFLOWS_FLAG}] [repository root]"


def main(argv: list[str]) -> int:
    arguments = [argument for argument in argv[1:] if argument != ALLOW_NO_WORKFLOWS_FLAG]
    allow_no_workflows = len(arguments) != len(argv[1:])
    if len(arguments) > 1 or any(argument.startswith("-") for argument in arguments):
        print(USAGE)
        return 2
    root = Path(arguments[0]) if arguments else Path.cwd()

    workflows, actions, all_errors, all_warnings = check_repository(root)
    if not workflows and not allow_no_workflows:
        # A gate that found nothing to check has not passed: a wrong working
        # directory or a renamed folder would otherwise look like success.
        all_errors.append(
            f"no workflow files under {root / '.github' / 'workflows'}: nothing was checked "
            f"(pass {ALLOW_NO_WORKFLOWS_FLAG} if this tree is meant to have none)"
        )
    problem = reference_problem(root)
    references = [] if problem is not None else [name for name, _, _ in reference_parsers(root)]
    if problem is not None:
        all_errors.append(problem)
    elif not references and os.environ.get(REQUIRE_PYYAML_ENV, "") not in ("", "0"):
        all_errors.append(
            f"{REQUIRE_PYYAML_ENV} is set and PyYAML cannot be imported: the cross-check cannot run"
        )
    for warning in all_warnings:
        print(f"warning: {warning}")
    for error in all_errors:
        print(f"error: {error}")
    if references:
        print(f"cross-check: each file the strict parser accepts is also read by {', '.join(references)}")
    else:
        print("cross-check: PyYAML is not importable here; strict subset parser only")
    checked = f"checked {workflows} workflow file(s)"
    if actions:
        checked += f" and {actions} local action file(s)"
    print(f"{checked}: {len(all_errors)} error(s), {len(all_warnings)} warning(s)")
    return 1 if all_errors else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
