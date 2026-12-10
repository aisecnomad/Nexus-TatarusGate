#!/usr/bin/env python3
"""Check the runbooks in ``docs/runbooks`` against the specification's table.

``OPS-045``: every runbook is a versioned file in the repository with its
trigger, its owner, its steps written as commands, and its exit check.
``OPS-082``: every runbook states what stops while it runs, and that section
matches the row of the specification's runbook table. An on-call engineer
acts on these files under pressure, so a runbook that drifts from the table,
or names a command the tool does not have, fails here rather than during an
incident.

The check fails when:

* a row of the table under ``### Runbooks`` in ``docs/spec/architecture.md``
  has no runbook file, or a runbook file has no row, or a file is not named
  after its title;
* a runbook lacks one of its sections, has one twice or out of order, or
  leaves one empty;
* the first paragraph of its Trigger, Owner, Target or "What stops while it
  runs" section is not the text of the table's cell, whitespace aside;
* a step (a list item numbered ``1.`` or ``1)``) is not a command block and
  no paragraph of it opens with ``Manual:`` (a decision or a message, which
  no command makes) or ``Not yet available:`` (an action no command performs
  yet, with the reason), followed by what it means;
* a ``tatarusctl`` command in a shell block of a runbook or of the index
  (after ``&&``, ``;`` or ``|``, after ``do``, or behind ``timeout``,
  ``sudo`` or ``env``) names a subcommand, a flag or a selector kind that
  ``crates/tatarusctl/src`` does not define; leaves out a flag the
  subcommand requires, or both flags of a pair it needs one of; gives a flag
  twice, or two flags that conflict; gives a value that clap would read as a
  flag; gives a kill or a watch a tenant, value, owner or reason code, or any
  subcommand a cluster or node name, that the revocation authority refuses;
  or gives a kill or a watch such a value in a shell variable without
  joining it to its flag with ``=``;
* ``tatarusctl`` stands where this check cannot read the command: inside
  ``$(...)`` or backticks, in a subshell, a function or a here-document,
  handed to another program such as ``ssh``, ``xargs`` or ``bash -c``, or in
  a fenced block that is not a shell block; or a command is named only by a
  variable, which could hide it;
* a line ends in a backslash followed by spaces, which ends the command in
  bash instead of continuing it, or a here-document is never closed;
* the command-line source uses a clap setting this check does not read, or
  a form it cannot read, so that a constraint added to the tool fails here
  instead of passing unseen;
* a number a runbook or the index quotes from the code, such as the journal
  capacity that a capacity check computes with or the heartbeat skew bound,
  differs from the constant in the code, or that constant cannot be read;
* its drill record does not open with ``Unconfirmed:`` or ``Confirmed:``
  (``OPS-046``: a target no drill has measured is reported as unconfirmed);
  has no table whose columns include the date, who ran the drill and the
  record (``RMP-073``: each rehearsal record names its date and who ran it);
  or opens with ``Confirmed:`` with no such row filled in, or with a last
  drill that missed the target;
* the index, ``docs/runbooks/README.md``, does not link every runbook.

Markdown is read as a renderer shows it: fences of three or more backticks
or tildes, the first word of the info string as the language, and HTML
comments hidden. A drill table or a ``Manual:`` inside a comment does not
count, and only a shell block (``bash``, ``sh``, ``shell``, ``console``) is
read for commands.

Usage: ``check_runbooks.py [ROOT]``, where ROOT is the repository (default:
this file's repository). Standard library only.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
import re
import shlex
import sys

ROOT = Path(__file__).resolve().parents[2]
SPEC = Path("docs") / "spec" / "architecture.md"
RUNBOOKS = Path("docs") / "runbooks"
INDEX = "README.md"
CLI_SOURCE = Path("crates") / "tatarusctl" / "src"

TABLE_HEADING = "### Runbooks"
COLUMNS = ["Runbook", "Trigger", "Owner", "Target", "What stops while it runs"]
# The sections every runbook has, in this order. The first four open with
# the text of the matching cell of the table.
SECTIONS = [
    "Trigger", "Owner", "Target", "What stops while it runs", "Steps", "Exit check", "Drill record",
]
FROM_TABLE = SECTIONS[:4]
DRILL_STATES = ("Unconfirmed:", "Confirmed:")
# RMP-073 closes only when every runbook has a dated rehearsal record naming
# who ran it, so the table that holds those records must have room for both.
DRILL_COLUMNS = ("Date", "Run by", "Record")
MARKERS = ("Manual:", "Not yet available:")
# The revocation authority refuses a kill whose tenant, value, owner or reason
# code is not 1 to 256 of these characters (`validate_id` in
# crates/tatarus-revocation-state/src/signed.rs; a test keeps the two equal).
# Checked here so that a runbook cannot hold a value the authority refuses in
# the middle of an incident.
IDENTIFIER = re.compile(r"[A-Za-z0-9._:/-]{1,256}")
IDENTIFIER_FLAGS = ("tenant", "value", "owner", "reason-code")
SELECTOR_COMMANDS = (["kill"], ["watch"])
# The authority checks a cluster's and a receipt node's name the same way
# (`Replica::with_checkpoint` in revocation.rs, `verify` in receipt.rs),
# whichever subcommand names them. Unlike a selector's values these are set
# by the operator, so a name held in a variable need not be joined with =.
NAME_FLAGS = ("cluster", "node")
# Rules the tool enforces after clap has parsed the line, which no clap
# setting shows: a subcommand and the flags of which exactly one is given.
# `policy rollback` checks this pair with `ensure!` in
# crates/tatarusctl/src/policy.rs (CCA-040); a test keeps the two together.
EXACTLY_ONE = {("policy", "rollback"): ("current", "no-current")}
SHELLS = {"bash", "sh", "shell", "console"}
# A `tatarusctl` command is checked wherever it stands in a line: after `&&`,
# `;` or `|`, after a keyword such as `do`, or behind a command that runs the
# one after it, as in `timeout 15 tatarusctl watch ...`. A command the check
# could not see would reach the on-call engineer unchecked, so a `tatarusctl`
# anywhere else fails the check (`unchecked_mentions`).
SEPARATOR_CHARS = ";&|"
KEYWORDS = {"if", "then", "else", "elif", "while", "until", "do", "!", "{", "time"}
# Commands that run the command after them: the options of each that take a
# value of their own, and how many words (timeout's duration) come before
# that command. Reading their options keeps `timeout 5 grep tatarusctl f`
# from being taken for a tatarusctl command.
WRAPPERS: dict[str, tuple[frozenset[str], int]] = {
    "timeout": (frozenset({"-k", "--kill-after", "-s", "--signal"}), 1),
    "sudo": (frozenset({"-u", "--user", "-g", "--group", "-h", "--host", "-p", "--prompt", "-C",
                        "--close-from", "-D", "--chdir", "-r", "--role", "-t", "--type", "-T",
                        "--command-timeout", "-U", "--other-user"}), 0),
    "env": (frozenset({"-u", "--unset", "-C", "--chdir", "-S", "--split-string"}), 0),
    "exec": (frozenset({"-a"}), 0),
    "command": (frozenset(), 0),
    "nice": (frozenset({"-n", "--adjustment"}), 0),
    "nohup": (frozenset(), 0),
    "stdbuf": (frozenset({"-i", "--input", "-o", "--output", "-e", "--error"}), 0),
}
# Commands that may name the tool as a plain argument, since they only read
# or print it. `command -v` is one too.
READERS = {"grep", "pgrep", "which", "ls", "echo", "command"}
ASSIGNMENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*=.*")
# A redirection is not an argument: >, >>, 2>, &>, <, <<EOF and the like. An
# operator that stands alone takes the next word as its target. `&` is
# spelled `@` here, so that `2>&1` is not split at the `&` (`shell_words`).
REDIRECTION = re.compile(r"(?:\d*|@)(?:>>|>|<<<|<<-|<<|<>|<)@?")
HEREDOC = re.compile(r"(?<!<)<<-?\s*(['\"]?)([A-Za-z_][A-Za-z0-9_]*)\1")
# A command word that is a variable and nothing else names no program the
# check can see: "$TATARUSCTL" kill would pass unchecked.
VARIABLE_ONLY = re.compile(r"\$(?:\{\w+\}|\w+)")
# The clap settings the check reads from `#[arg(...)]`, and those that change
# nothing on the command line. Any other setting fails the check, so that a
# constraint added to the tool (`requires`, `num_args`, `action`, `short`)
# cannot pass unseen.
ARG_MODELLED = {"long", "default_value", "default_value_t", "required_unless_present", "conflicts_with"}
ARG_HARMLESS = {"help", "long_help", "value_name", "hide", "value_hint", "display_order",
                "verbatim_doc_comment", "next_line_help"}
# The settings of the struct clap parses first that change nothing a command
# line may hold. `version` adds --version and -V there.
TOP_LEVEL_HARMLESS = {"about", "long_about", "version", "author"}
# The only clap attributes a field may carry besides `#[arg(...)]`.
SUBCOMMAND = [("command", ["subcommand"])]
FLATTEN = [("command", ["flatten"])]
# Rust literals, which the source reader passes over: a raw string (r"..",
# r#".."#, br".."), and a character literal such as '{' or '"' but not a
# lifetime such as 'a.
RAW_STRING = re.compile(r'(?<!\w)b?r(#*)"')
CHAR_LITERAL = re.compile(r"'(?:[^\\'\n]|\\(?:[nrt0\\'\"]|x[0-9a-fA-F]{2}|u\{[0-9a-fA-F]{1,6}\}))'")
# Words that hold a command the shell runs before this one: $(...), `...`,
# <(...), >(...), and a subshell's opening parenthesis.
SUBSTITUTIONS = ("$(", "`", "<(", ">(")
FENCE = re.compile(r"^(\s*)(`{3,}|~{3,})(.*)$")
STEP = re.compile(r"^ {0,3}(\d+)[.)]\s+(.*)$")
REVOCATION_STATE = Path("crates") / "tatarus-revocation-state" / "src"
# Numbers the runbooks quote from the code: the pattern that finds a quote,
# the file that defines the number and the constant's name. The capacity
# checks in regional-failover.md and suspected-compromise-of-an-enforcement-
# point.md compute with these, so a limit that changes in the code without
# the runbooks would let a kill list overrun the journal, or refuse one that
# fits. The skew bound is how clock-fault.md and revocation-partition.md tell
# a wrong clock from a cut path, so a bound that changed in the code alone
# would send the on-call engineer to the wrong runbook. Patterns match the
# runbook with its whitespace made single spaces, so a quote may wrap over
# lines; TheRepository's tests check that each still finds one.
NUMBER = r"([0-9]{1,3}(?:,[0-9]{3})+|[0-9]+)"  # 10,000 or 10000, never a trailing comma
QUOTED_NUMBERS = (
    (r"holds at most " + NUMBER + r" entries", REVOCATION_STATE / "revocation.rs", "MAX_ENTRIES"),
    (r"so " + NUMBER + r" less the lines", REVOCATION_STATE / "revocation.rs", "MAX_ENTRIES"),
    (r"\$\(\( ?" + NUMBER + r" - \$\(jq '\.sequence'", REVOCATION_STATE / "revocation.rs", "MAX_ENTRIES"),
    (r"at least " + NUMBER + r" entries free, the size of the operator reserve",
     REVOCATION_STATE / "revocation.rs", "DEFAULT_OPERATOR_RESERVE"),
    (r"must print at least " + NUMBER, REVOCATION_STATE / "revocation.rs", "DEFAULT_OPERATOR_RESERVE"),
    (r"If it is below " + NUMBER, REVOCATION_STATE / "revocation.rs", "DEFAULT_OPERATOR_RESERVE"),
    (r"name up to " + NUMBER + r" receipts", REVOCATION_STATE / "receipt.rs", "MAX_RECEIPTS"),
    # Not the Trigger's "skew above 500 ms": that is the specification's text,
    # pinned to its table, and a deviation from it is recorded, not linted.
    (r"more than " + NUMBER + r" ms (?:from|late)", REVOCATION_STATE / "revocation.rs", "MAX_CLOCK_SKEW_MS"),
    (r"Past " + NUMBER + r" ms it marks itself stale", REVOCATION_STATE / "revocation.rs", "MAX_CLOCK_SKEW_MS"),
    (r"clock is within " + NUMBER + r" ms", REVOCATION_STATE / "revocation.rs", "MAX_CLOCK_SKEW_MS"),
)


class SpecError(Exception):
    """The specification's runbook table cannot be read."""


@dataclass
class Flag:
    """One option of a subcommand, as clap derives it from a field."""

    name: str
    takes_value: bool
    required: bool
    choices: list[str] | None = None
    # `required_unless_present`: the flag whose presence makes this one optional.
    unless: str | None = None
    # `conflicts_with`: the flag that may not be given with this one.
    conflicts: str | None = None
    # A `Vec<..>` field, which the command line may give more than once.
    multiple: bool = False


@dataclass
class Subcommand:
    """The options and nested subcommands of ``tatarusctl`` or one of its subcommands."""

    flags: dict[str, Flag] = field(default_factory=dict)
    subcommands: dict[str, "Subcommand"] = field(default_factory=dict)
    # Whether it takes --version and -V: `#[command(version)]` on the parser.
    version: bool = False


def normalise(text: str) -> str:
    """Text with every run of whitespace made one space, and trimmed."""
    return " ".join(text.split())


def slug(title: str) -> str:
    """The file name stem a runbook with this title must have."""
    return re.sub(r"[^a-z0-9]+", "-", title.lower()).strip("-")


def kebab(name: str) -> str:
    """A Rust identifier as clap spells it on the command line."""
    if "_" in name or name.islower():
        return name.replace("_", "-")
    return re.sub(r"(?<!^)(?=[A-Z])", "-", name).lower()


# ----------------------------------------------------------------- the table


def spec_rows(text: str) -> dict[str, dict[str, str]]:
    """The rows of the runbook table, by runbook name."""
    lines = text.splitlines()
    try:
        start = lines.index(TABLE_HEADING)
    except ValueError as missing:
        raise SpecError(f"no {TABLE_HEADING!r} heading") from missing
    rows: dict[str, dict[str, str]] = {}
    header: list[str] | None = None
    for line in lines[start + 1:]:
        if line.startswith("#"):
            break
        if not line.startswith("|"):
            if header is not None:
                break
            continue
        cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
        if header is None:
            header = cells
            if header != COLUMNS:
                raise SpecError(f"the table's columns are {header}, not {COLUMNS}")
            continue
        if all(re.fullmatch(r":?-{3,}:?", cell) for cell in cells):
            continue
        if len(cells) != len(COLUMNS):
            raise SpecError(f"a row has {len(cells)} cells, not {len(COLUMNS)}: {line}")
        row = dict(zip(COLUMNS, cells))
        if row["Runbook"] in rows:
            raise SpecError(f"the table lists {row['Runbook']!r} twice")
        rows[row["Runbook"]] = row
    if not rows:
        raise SpecError("the runbook table has no rows")
    return rows


# --------------------------------------------------------- the command line


def _mask(text: str, strings: bool = True) -> str:
    """Rust source with its comments blanked, and the inside of its literals too unless ``strings`` is False.

    Positions and line breaks are kept, so an index into the result is an
    index into ``text``. Definitions and brackets are found in the result:
    a brace in a doc comment or a help string must not end a definition
    early, and a commented-out attribute is not an attribute.
    """
    out = list(text)

    def blank(start: int, end: int) -> None:
        for position in range(start, min(end, len(out))):
            if out[position] != "\n":
                out[position] = " "

    index = 0
    while index < len(text):
        char = text[index]
        raw = RAW_STRING.match(text, index) if char in "br" else None
        quoted = CHAR_LITERAL.match(text, index) if char == "'" else None
        if text.startswith("//", index):
            end = text.find("\n", index)
            end = len(text) if end == -1 else end
            blank(index, end)
            index = end
        elif text.startswith("/*", index):
            depth, cursor = 1, index + 2
            while depth and cursor < len(text):
                if text.startswith("/*", cursor):
                    depth, cursor = depth + 1, cursor + 2
                elif text.startswith("*/", cursor):
                    depth, cursor = depth - 1, cursor + 2
                else:
                    cursor += 1
            blank(index, cursor)
            index = cursor
        elif raw is not None:
            close = text.find('"' + raw.group(1), raw.end())
            end = len(text) if close == -1 else close
            if strings:
                blank(raw.end(), end)
            index = end + 1 + len(raw.group(1))
        elif char == '"':
            cursor = index + 1
            while cursor < len(text) and text[cursor] != '"':
                cursor += 2 if text[cursor] == "\\" else 1
            if strings:
                blank(index + 1, cursor)
            index = cursor + 1
        elif quoted is not None:
            # A character literal such as '{' or '"'; a lifetime ('a) is not one.
            if strings:
                blank(index + 1, quoted.end() - 1)
            index = quoted.end()
        else:
            index += 1
    return "".join(out)


def _closing(masked: str, start: int) -> int:
    """The index just past the brace that closes the one just before ``start``."""
    depth = 1
    for index in range(start, len(masked)):
        depth += {"{": 1, "}": -1}.get(masked[index], 0)
        if not depth:
            return index + 1
    raise SpecError("a brace in the command-line source is never closed")


def _blocks(code: str, opener: str) -> dict[str, list[tuple[int, str]]]:
    """Every ``opener Name {`` definition, by name: where its keyword is and its body.

    ``code`` is the source with its comments blanked; a keyword or a brace
    inside a string literal is passed over as well.
    """
    masked = _mask(code)
    found: dict[str, list[tuple[int, str]]] = {}
    for match in re.finditer(rf"\b{opener}\s+(\w+)\s*(?:<[^>{{]*>)?\s*\{{", masked):
        end = _closing(masked, match.end())
        found.setdefault(match.group(1), []).append((match.start(), code[match.end():end - 1]))
    return found


def _attributes_above(code: str, position: int) -> list[str]:
    """The attributes on the lines above the item whose keyword is at ``position``.

    ``code`` has its comments blanked, so a doc comment is a blank line. An
    attribute rustfmt wrapped over several lines is joined into one.
    """
    attributes: list[str] = []
    pending: list[str] = []
    for line in reversed(code[:code.rfind("\n", 0, position) + 1].splitlines()):
        stripped = line.strip()
        if pending:
            pending.insert(0, stripped)
            if stripped.startswith("#["):
                joined = " ".join(pending)
                if _depth(stripped) <= 0 or _depth(joined):
                    raise SpecError(f"cannot read the attribute {joined!r}")
                attributes.insert(0, joined)
                pending = []
        elif not stripped:
            continue
        elif stripped.startswith("#[") and stripped.endswith("]") and not _depth(stripped):
            attributes.insert(0, stripped)
        elif stripped.endswith("]"):
            pending = [stripped]
        else:
            break
    if pending:
        raise SpecError(f"cannot read the attribute that ends with {pending[-1]!r}")
    return attributes


def _items(body: str) -> list[tuple[list[str], str, str]]:
    """The top-level items of an enum or struct body: (attributes, name, rest).

    ``body`` has its comments blanked. For an enum, ``rest`` is a variant's
    field block (empty for a unit variant); for a struct it is the field's
    type. An attribute rustfmt wrapped over several lines is joined into
    one. A line this cannot read, such as a field written over several
    lines, raises SpecError: an item read wrongly could hide a flag the tool
    requires.
    """
    masked = _mask(body)
    items: list[tuple[list[str], str, str]] = []
    attributes: list[str] = []
    index = 0
    while index < len(body):
        line_end = body.find("\n", index)
        line_end = len(body) if line_end == -1 else line_end
        line = body[index:line_end].strip()
        if line.startswith("#["):
            while _depth(line) and line_end < len(body):
                following = body.find("\n", line_end + 1)
                following = len(body) if following == -1 else following
                line = f"{line} {body[line_end + 1:following].strip()}"
                line_end = following
            if _depth(line) or not line.endswith("]"):
                raise SpecError(f"cannot read the attribute {line!r}")
            attributes.append(line)
        elif line:
            variant = re.match(r"^(\w+)\s*\{", line)
            member = re.match(r"^(?:pub(?:\([^)]*\))?\s+)?(\w+)\s*:\s*(.+?),?$", line)
            unit = re.match(r"^(\w+)\s*,?$", line)
            if variant:
                start = masked.index("{", index) + 1
                cursor = _closing(masked, start)
                items.append((attributes, variant.group(1), body[start:cursor - 1]))
                attributes = []
                line_end = body.find("\n", cursor)
                line_end = len(body) if line_end == -1 else line_end
                after = body[cursor:line_end].strip()
                if after not in ("", ","):
                    raise SpecError(f"cannot read {after!r} after the variant {variant.group(1)}")
            elif member:
                items.append((attributes, member.group(1), member.group(2)))
                attributes = []
            elif unit:
                items.append((attributes, unit.group(1), ""))
                attributes = []
            else:
                raise SpecError(f"cannot read the line {line!r} of the command-line source")
        index = line_end + 1
    if attributes:
        raise SpecError(f"attributes with no item after them: {' '.join(attributes)}")
    return items


def _depth(text: str) -> int:
    """How many brackets ``text`` leaves open, brackets inside strings aside."""
    depth, quoted, escaped = 0, False, False
    for char in text:
        if quoted:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                quoted = False
        elif char == '"':
            quoted = True
        elif char in "([{":
            depth += 1
        elif char in ")]}":
            depth -= 1
    return depth + quoted


def _clap_settings(attribute: str) -> tuple[str, list[str]] | None:
    """A clap attribute's kind (``arg``, ``command``, ...) and its settings; None for any other attribute."""
    match = re.fullmatch(r"#\[\s*(arg|command|clap|value|group)\s*\((.*)\)\s*\]", attribute, re.DOTALL)
    if match is None:
        if re.match(r"#\[\s*(?:arg|command|clap|value|group)\b", attribute):
            raise SpecError(f"cannot read the clap attribute {attribute!r}")
        return None
    return match.group(1), _split_arguments(match.group(2))


def _split_arguments(text: str) -> list[str]:
    """The comma-separated parts of an attribute's arguments, commas in strings and brackets aside."""
    parts: list[str] = []
    current: list[str] = []
    depth, quoted, escaped = 0, False, False
    for char in text:
        if quoted:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                quoted = False
        elif char == '"':
            quoted = True
        elif char in "([{":
            depth += 1
        elif char in ")]}":
            depth -= 1
        elif char == "," and depth == 0:
            parts.append("".join(current).strip())
            current = []
            continue
        current.append(char)
    parts.append("".join(current).strip())
    return [part for part in parts if part]


def _string(value: str | None, where: str) -> str:
    """The text of a plain Rust string literal; anything else raises SpecError."""
    match = re.fullmatch(r'"([^"\\]*)"', (value or "").strip())
    if match is None:
        raise SpecError(f"{where}: {value!r} is not a plain string, which this check cannot read")
    return match.group(1)


def _clap(attributes: list[str]) -> list[tuple[str, str, list[str]]]:
    """The clap attributes among ``attributes``: each with its kind and its settings."""
    found = []
    for attribute in attributes:
        settings = _clap_settings(attribute)
        if settings is not None:
            found.append((attribute, *settings))
    return found


def _derives(attributes: list[str], trait: str) -> bool:
    """Whether ``attributes`` derive ``trait``, by its name or by a path to it."""
    return any(
        re.match(r"#\[\s*derive\s*\(", attribute) and re.search(rf"\b{trait}\b", attribute)
        for attribute in attributes
    )


def _field_type(type_text: str) -> tuple[str, str, str]:
    """A field's type: as written, without ``Option<..>`` or ``Vec<..>``, and its last path segment."""
    written = type_text.strip().rstrip(",").strip()
    inner = written
    for wrapper in ("Option<", "Vec<"):
        if inner.startswith(wrapper) and inner.endswith(">"):
            inner = inner[len(wrapper):-1].strip()
    return written, inner, inner.split("::")[-1]


def _marks(attributes: list[str]) -> list[tuple[str, list[str]]]:
    """The kind and settings of each clap attribute among ``attributes``."""
    return [(kind, settings) for _, kind, settings in _clap(attributes)]



def cli_commands(source: str) -> Subcommand:
    """The ``tatarusctl`` command line, read from the clap derive source.

    ``source`` is every ``.rs`` file of the tool, joined. Clap reads first
    the one struct that derives ``Parser``; it may hold only its
    ``#[command(subcommand)]`` field, whose enum gives the subcommands, and
    the settings in ``TOP_LEVEL_HARMLESS``. A ``#[command(subcommand)]``
    field opens a nested enum, a ``#[command(flatten)]`` field brings in a
    struct's fields, and a field whose type is a ``ValueEnum`` of unit
    variants takes one of their names. The ``#[arg(...)]`` settings in
    ``ARG_MODELLED`` are enforced; any clap setting the check does not read
    raises SpecError, so that a constraint added to the tool cannot pass
    unseen.
    """
    code = _mask(source, strings=False)
    enums = _blocks(code, "enum")
    structs = _blocks(code, "struct")

    def definition(kind: str, name: str) -> tuple[list[str], str] | None:
        found = (enums if kind == "enum" else structs).get(name, [])
        if len(found) > 1:
            raise SpecError(f"`{kind} {name}` is defined {len(found)} times in the command-line source")
        if not found:
            return None
        position, body = found[0]
        return _attributes_above(code, position), body

    def plain(kind: str, name: str) -> str | None:
        """A container's body, refusing clap settings on the container itself."""
        found = definition(kind, name)
        if found is None:
            return None
        attributes, body = found
        clap = _clap(attributes)
        if clap:
            raise SpecError(f"`{kind} {name}` has {clap[0][0]}, a clap setting this check does not read")
        return body

    def choices(type_name: str) -> list[str] | None:
        found = definition("enum", type_name)
        if found is None or not _derives(found[0], "ValueEnum"):
            return None
        body = plain("enum", type_name) or ""
        variants = _items(body)
        if not variants or any(rest for _, _, rest in variants):
            raise SpecError(f"`enum {type_name}` derives ValueEnum but is not a list of unit variants")
        for attributes, name, _ in variants:
            clap = _clap(attributes)
            if clap:
                raise SpecError(f"`{type_name}::{name}` has {clap[0][0]}, which this check does not read")
        return [kebab(name) for _, name, _ in variants]

    def fields(body: str, into: Subcommand, where: str, ids: dict[str, str]) -> None:
        for attributes, name, type_text in _items(body):
            type_text, inner, bare = _field_type(type_text)
            marks = _marks(attributes)
            if marks in (SUBCOMMAND, FLATTEN):
                if inner != type_text:
                    raise SpecError(
                        f"`{where}`: the field {name} is an optional or repeated {marks[0][1][0]}, "
                        "which this check does not model"
                    )
                if marks == SUBCOMMAND:
                    nested = plain("enum", bare)
                    if nested is None:
                        raise SpecError(f"`{where}`: no `enum {bare}` for its subcommands")
                    into.subcommands.update(subcommands(nested, where))
                else:
                    flattened = plain("struct", bare)
                    if flattened is None:
                        raise SpecError(f"`{where}`: no `struct {bare}` to flatten")
                    fields(flattened, into, where, ids)
                continue
            settings: dict[str, str | None] = {}
            for attribute, kind, parts in _clap(attributes):
                if kind != "arg":
                    raise SpecError(f"`{where}`: the field {name} has {attribute}, which this check does not read")
                for part in parts:
                    named = re.match(r"\s*(\w+)\s*(=?)(.*)", part, re.DOTALL)
                    key = named.group(1) if named else part
                    if named is None or key not in ARG_MODELLED | ARG_HARMLESS:
                        raise SpecError(
                            f"`{where}`: the field {name} uses the clap setting {key!r}, which this check does not read"
                        )
                    settings[key] = named.group(3).strip() if named.group(2) else None
            if "long" not in settings:
                raise SpecError(
                    f"`{where}`: the field {name} has no `long`, so clap reads it as a positional "
                    "argument, which this check does not model"
                )
            flag = settings["long"]
            flag_name = _string(flag, where) if flag is not None else kebab(name)
            if flag_name in into.flags:
                raise SpecError(f"`{where}` defines --{flag_name} twice")
            multiple = type_text.startswith(("Vec<", "Option<Vec<"))
            unless = settings.get("required_unless_present")
            conflicts = settings.get("conflicts_with")
            optional = (
                type_text.startswith("Option<") or type_text == "bool" or multiple
                or "default_value" in settings or "default_value_t" in settings
            )
            into.flags[flag_name] = Flag(
                name=flag_name,
                takes_value=type_text != "bool",
                required=unless is not None or not optional,
                choices=choices(bare),
                # Field names for now; `subcommands` turns them into flag names.
                unless=_string(unless, where) if unless is not None else None,
                conflicts=_string(conflicts, where) if conflicts is not None else None,
                multiple=multiple,
            )
            ids[name] = flag_name

    def subcommands(body: str, parent: str) -> dict[str, Subcommand]:
        found: dict[str, Subcommand] = {}
        for attributes, name, rest in _items(body):
            where = f"{parent} {kebab(name)}"
            clap = _clap(attributes)
            if clap:
                raise SpecError(f"`{where}` has {clap[0][0]}, which this check does not read")
            if kebab(name) in found:
                raise SpecError(f"`{parent}` defines the subcommand {kebab(name)} twice")
            command = Subcommand()
            ids: dict[str, str] = {}
            fields(rest, command, where, ids)
            for flag in command.flags.values():
                for setting in ("unless", "conflicts"):
                    target = getattr(flag, setting)
                    if target is not None:
                        if target not in ids:
                            raise SpecError(f"`{where}`: --{flag.name} names {target!r}, which it does not define")
                        setattr(flag, setting, ids[target])
            found[kebab(name)] = command
        return found

    # The struct clap parses first may hold options of its own, which every
    # command line could then need, and settings that change how the rest is
    # read: only its subcommand field and harmless settings are modelled.
    parsers = [
        (kind, name, position, body)
        for kind, table in (("struct", structs), ("enum", enums))
        for name, definitions in table.items()
        for position, body in definitions
        if _derives(_attributes_above(code, position), "Parser")
    ]
    if len(parsers) != 1:
        raise SpecError(
            f"{len(parsers)} definitions in the command-line source derive clap's Parser, so this "
            "check cannot tell what clap reads first"
        )
    kind, name, position, body = parsers[0]
    if kind != "struct":
        raise SpecError(
            f"`{kind} {name}` derives Parser, which this check does not model: it reads a struct "
            "that derives Parser and holds the subcommands in one `#[command(subcommand)]` field"
        )
    version = False
    for attribute, attribute_kind, parts in _clap(_attributes_above(code, position)):
        keys = {part.partition("=")[0].strip() for part in parts}
        if attribute_kind != "command" or not keys <= TOP_LEVEL_HARMLESS:
            raise SpecError(f"`struct {name}` has {attribute}, which this check does not read")
        version = version or "version" in keys
    items = _items(body)
    others = [item for attributes, item, _ in items if _marks(attributes) != SUBCOMMAND]
    if others:
        raise SpecError(f"`struct {name}` has top-level options {others}, which this check does not model")
    if len(items) != 1:
        raise SpecError(f"`struct {name}` must hold exactly one `#[command(subcommand)]` field")
    type_text, inner, bare = _field_type(items[0][2])
    if inner != type_text:
        raise SpecError(f"`struct {name}` has an optional or repeated subcommand, which this check does not model")
    top = plain("enum", bare)
    if top is None:
        raise SpecError(f"no `enum {bare}` in the command-line source for the subcommands of `struct {name}`")
    return Subcommand(subcommands=subcommands(top, "tatarusctl"), version=version)


def _outside_quotes(line: str) -> list[bool]:
    """For each character of ``line``, whether the shell reads it outside quotes and escapes."""
    outside: list[bool] = []
    quote: str | None = None
    escaped = False
    for char in line:
        if escaped:
            outside.append(False)
            escaped = False
        elif quote is None:
            outside.append(char not in "'\"\\")
            if char == "\\":
                escaped = True
            elif char in "'\"":
                quote = char
        else:
            outside.append(False)
            if char == "\\" and quote == '"':
                escaped = True
            elif char == quote:
                quote = None
    return outside


def scan_block(block: str, console: bool = False) -> tuple[list[str], list[str]]:
    """The commands of a shell block, and what in it the shell reads otherwise than it looks.

    Continuations are joined and comment lines dropped. A line continues
    only when it ends in an unescaped backslash: a backslash followed by
    spaces ends the command in bash, so it is reported. A here-document's
    body is data and is skipped, but a ``tatarusctl`` in it is reported,
    since a shell may run it unchecked. In a console block only a line after
    a ``$ `` prompt is a command; the rest is output.
    """
    commands: list[str] = []
    problems: list[str] = []
    pending = ""
    heredocs: list[tuple[str, bool]] = []
    for raw in block.splitlines():
        if heredocs:
            terminator, tabs = heredocs[0]
            if (raw.lstrip("\t") if tabs else raw) == terminator:
                heredocs.pop(0)
            elif "tatarusctl" in raw:
                problems.append(
                    f"names tatarusctl in a here-document, where this check cannot read it: {raw.strip()!r}"
                )
            continue
        if console:
            prompt = raw.lstrip()
            if pending:
                raw = prompt[2:] if prompt.startswith("> ") else raw
            elif prompt.startswith("$ "):
                raw = prompt[2:]
            else:
                continue
        text = raw.rstrip()
        if not pending and (not text.strip() or text.strip().startswith("#")):
            continue
        if (len(text) - len(text.rstrip("\\"))) % 2:
            if text == raw:
                # Bash removes the backslash and the newline and adds nothing,
                # so `--dir d\` joined to `--tenant t` is `--dir d--tenant t`.
                pending += text[:-1]
                continue
            problems.append(
                "a line ends in a backslash followed by spaces, which ends the command in bash "
                f"instead of continuing it: {text.strip()!r}"
            )
            text = text[:-1]
        line = (pending + text).strip()
        pending = ""
        commands.append(line)
        outside = _outside_quotes(line)
        for match in HEREDOC.finditer(line):
            if outside[match.start()]:
                heredocs.append((match.group(2), match.group(0).startswith("<<-")))
    if pending.strip():
        commands.append(pending.strip())
    for terminator, _ in heredocs:
        problems.append(f"a here-document is never closed by {terminator!r}, so the rest of the block is its body")
    return commands, problems


def command_lines(block: str, console: bool = False) -> list[str]:
    """The commands of a shell block: continuations joined, comments and here-documents dropped."""
    return scan_block(block, console)[0]


def shell_words(line: str) -> list[str]:
    """The words of one shell line, as the shell splits them.

    A run of ``;``, ``&`` and ``|`` is a word of its own even when it touches
    another (``TXN; do``), and stays inside a quoted word. An ``&`` that is
    part of a redirection (``2>&1``, ``&> log``) is spelled ``@``, so that it
    does not split the command. A comment starts at a word that begins with
    ``#``, as in the shell, not at a ``#`` inside a word. Raises ValueError on
    an unbalanced quote.
    """
    outside = _outside_quotes(line)
    spelled = "".join(
        "@" if char == "&" and outside[index]
        and (line[index - 1:index] in ("<", ">") or line[index + 1:index + 2] == ">") else char
        for index, char in enumerate(line)
    )
    lexer = shlex.shlex(spelled, posix=True, punctuation_chars=SEPARATOR_CHARS)
    lexer.whitespace_split = True
    lexer.commenters = ""
    words: list[str] = []
    for word in lexer:
        if word.startswith("#"):
            break
        words.append(word)
    return words


def simple_commands(words: list[str]) -> list[list[str]]:
    """The simple commands of a line: its words split at ``;``, ``&&``, ``|`` and the like."""
    found: list[list[str]] = [[]]
    for word in words:
        if word and set(word) <= set(SEPARATOR_CHARS):
            found.append([])
        else:
            found[-1].append(word)
    return [command for command in found if command]


def _redirection(word: str) -> int:
    """How many words a redirection that starts at ``word`` takes: 0 when it is not one."""
    match = REDIRECTION.match(word)
    if match is None:
        return 0
    return 2 if match.end() == len(word) else 1


def _substitutes(word: str) -> bool:
    """Whether ``word`` opens a command that the shell runs on its own: $(...), `...`, a subshell."""
    return word.startswith("(") or any(mark in word for mark in SUBSTITUTIONS)


def without_redirections(words: list[str]) -> list[str]:
    """The arguments a command receives: ``words`` without redirections and their targets.

    The shell takes a redirection out wherever it stands, so
    ``--tenant > out x`` hands the command ``--tenant x``.
    """
    kept: list[str] = []
    skip = 0
    for word in words:
        if skip:
            skip -= 1
            continue
        taken = _redirection(word)
        if taken:
            skip = taken - 1
            continue
        kept.append(word)
    return kept


def command_word(command: list[str]) -> int | None:
    """Where the program a simple command runs is named, if anywhere.

    Assignments, keywords and redirections before it are passed over, and a
    command that runs the one after it (``timeout 15``, ``sudo -u tatarus``,
    ``env -i``) is read with its own options, so the program is the word
    after them. ``command -v`` only describes the program named after it,
    so the program is ``command`` itself then.
    """
    index = 0
    # The shell reads NAME=VALUE before a command as an assignment, and so do
    # env and sudo after their options; timeout would run it as a program.
    assignments = True
    while index < len(command):
        word = command[index]
        taken = _redirection(word)
        if taken:
            index += taken
        elif (assignments and ASSIGNMENT.fullmatch(word)) or word in KEYWORDS:
            index += 1
            assignments = True
            if word == "time" and command[index:index + 1] == ["-p"]:
                index += 1
        elif word in WRAPPERS:
            start = index
            values, positionals = WRAPPERS[word]
            index += 1
            while index < len(command) and command[index].startswith("-") and command[index] != "-":
                option = command[index]
                index += 1
                if option == "--":
                    break
                if option.startswith("--"):
                    index += option in values
                    continue
                if word == "command" and set(option[1:]) & {"v", "V"}:
                    return start
                # A cluster of short options: the first that takes a value
                # takes the rest of the word, or the next word if none is left.
                for position, letter in enumerate(option[1:], start=1):
                    if f"-{letter}" in values:
                        index += position == len(option) - 1
                        break
            assignments = word in ("env", "sudo")
            index += positionals
        else:
            return index
    return None


def unchecked_mentions(command: list[str], index: int | None, runs: bool) -> list[str]:
    """The first ``tatarusctl`` in a simple command that this check does not read as a command.

    ``index`` is where the program is named and ``runs`` whether it is the
    ``tatarusctl`` this check reads. The tool may stand as that program or
    among its arguments, as a plain argument of a command in READERS, or as
    a redirection's target. Anywhere else a shell may run it unchecked:
    inside $(...), backticks or a subshell, from a variable, or behind
    ``ssh``, ``xargs``, ``bash -c`` or a function. Once a word opens a
    substitution, the rest of the simple command is read as inside it.
    """
    reader = index is not None and Path(command[index]).name in READERS
    substituted = target = False
    for position, word in enumerate(command):
        substituted = substituted or _substitutes(word)
        is_target, target = target, False
        if not substituted and _redirection(word):
            is_target, target = True, _redirection(word) == 2
        if "tatarusctl" not in word:
            continue
        if substituted:
            allowed = False
        elif is_target:
            allowed = True
        elif index is None or position < index:
            allowed = False
        else:
            allowed = runs or reader
        if not allowed:
            return [
                f"names tatarusctl where this check cannot read the command, in {word!r}: run tatarusctl "
                "as a plain command, behind timeout, sudo or env at most, or name it only as an argument "
                f"of {', '.join(sorted(READERS))}"
            ]
    return []


def check_command(line: str, tool: Subcommand) -> list[str]:
    """What is wrong with the ``tatarusctl`` commands of one shell line, if anything."""
    try:
        words = shell_words(line)
    except ValueError as unbalanced:
        return [f"cannot read the command {line!r}: {unbalanced}"]
    errors: list[str] = []
    for command in simple_commands(words):
        index = command_word(command)
        program = command[index] if index is not None else ""
        runs = index is not None and Path(program).name == "tatarusctl" and not _substitutes(program)
        if index is not None and VARIABLE_ONLY.fullmatch(program):
            errors.append(
                f"`{program}` names the program only by a variable, so this check cannot tell what "
                "runs: write the program's name, as in \"$BIN/tatarusctl\""
            )
        if runs:
            errors.extend(check_arguments(command[index + 1:], tool))
        errors.extend(unchecked_mentions(command, index, runs))
    return errors


def check_arguments(words: list[str], tool: Subcommand) -> list[str]:
    """What is wrong with the arguments of one ``tatarusctl`` command, as clap would read them."""
    words = without_redirections(words)
    if tool.version and words[:1] in (["--version"], ["-V"]):
        return []
    errors: list[str] = []
    level, path = tool.subcommands, ["tatarusctl"]
    command: Subcommand | None = None
    while words and not words[0].startswith("-"):
        name = words.pop(0)
        if name == "help" and level:
            return []
        if name not in level:
            return [f"`{' '.join(path)}` has no subcommand {name!r}"]
        command, level = level[name], level[name].subcommands
        path.append(name)
        if not level:
            break
    # Clap prints the help and runs nothing, whatever else the line holds.
    if "--help" in words or "-h" in words:
        return []
    where = " ".join(path)
    if command is None or command.subcommands:
        return [f"`{where}` needs a subcommand"]
    # Every flag the line names, and the value of each that has one: a flag
    # given without its value is reported once, not again as missing.
    present: set[str] = set()
    given: dict[str, str] = {}
    inline: set[str] = set()
    while words:
        word = words.pop(0)
        if not word.startswith("--") or word == "--":
            errors.append(f"`{where}`: unexpected argument {word!r}")
            continue
        name, separator, value = word[2:].partition("=")
        flag = command.flags.get(name)
        if flag is None:
            errors.append(f"`{where}` has no flag --{name}")
            continue
        if name in present and not flag.multiple:
            errors.append(f"`{where}`: --{name} is given twice")
        present.add(name)
        if not flag.takes_value:
            if separator:
                errors.append(f"`{where}`: --{name} takes no value")
            given[name] = ""
            continue
        if separator:
            inline.add(name)
            if not value:
                errors.append(f"`{where}`: --{name}= gives an empty value")
                continue
        elif not words or words[0].startswith("--"):
            errors.append(f"`{where}`: --{name} needs a value")
            continue
        else:
            value = words.pop(0)
            inline.discard(name)
            # Clap takes a word that starts with - for a flag, unless the
            # value is joined to its flag with =. A lone - is a value.
            if value.startswith("-") and value != "-":
                errors.append(
                    f"`{where}`: clap reads {value!r} as a flag, not as the value of --{name}: "
                    f"write --{name}={value}"
                )
                given[name] = value
                continue
        given[name] = value
        if flag.choices is not None and "$" not in value and value not in flag.choices:
            errors.append(f"`{where}`: --{name} takes one of {', '.join(flag.choices)}, not {value!r}")
    for name, flag in command.flags.items():
        if flag.required and name not in present and not (flag.unless and flag.unless in present):
            errors.append(f"`{where}` needs --{name}" + (f" or --{flag.unless}" if flag.unless else ""))
        if flag.conflicts and name in present and flag.conflicts in present:
            errors.append(f"`{where}`: --{name} cannot be used with --{flag.conflicts}")
    pair = EXACTLY_ONE.get(tuple(path[1:]))
    if pair is not None and sum(name in present for name in pair) != 1:
        errors.append(f"`{where}` needs exactly one of --{pair[0]} or --{pair[1]}")
    errors.extend(_value_problems(where, path[1:] in SELECTOR_COMMANDS, given, inline))
    return errors


def _value_problems(command: str, selector: bool, given: dict[str, str], inline: set[str]) -> list[str]:
    """Values the revocation authority refuses, or that clap may misread.

    A cluster or node name must be an identifier on every subcommand; so must
    a kill's or a watch's (``selector``) tenant, value, owner and reason code.
    A value holding a shell variable is set when the runbook runs and cannot
    be checked here. A selector's must be joined to its flag with ``=``: the
    authority accepts an identifier that starts with ``-`` (a tool's name
    may), and clap would read such a value, standing as a word of its own, as
    a flag.
    """
    checked = NAME_FLAGS + (IDENTIFIER_FLAGS if selector else ())
    errors = [
        f"`{command}`: --{name} {given[name]!r} is not an identifier the revocation "
        "authority accepts (1 to 256 letters, digits and ._:/-)"
        for name in checked
        if name in given and "$" not in given[name] and not IDENTIFIER.fullmatch(given[name])
    ]
    if not selector:
        return errors
    errors += [
        f"`{command}`: write --{name}=\"{given[name]}\", joined with =, so that a value starting "
        "with - is not read as a flag"
        for name in IDENTIFIER_FLAGS
        if name in given and "$" in given[name] and name not in inline
    ]
    # "${TENANT}" and "$TENANT" are the same value.
    same = [re.sub(r"\$\{(\w+)\}", r"$\1", given.get(name, "")) for name in ("tenant", "value")]
    if given.get("kind") == "tenant" and same[0] != same[1]:
        errors.append(f"`{command}`: a tenant selector names the same tenant in --tenant and --value")
    return errors


# ------------------------------------------------------------- the runbooks


@dataclass
class Runbook:
    """A runbook file, read into its title and sections."""

    path: Path
    title: str | None
    sections: list[tuple[str, list[str]]]
    blocks: list[tuple[str, str]]


def fences(lines: list[str]) -> list[tuple[str, str, int]]:
    """Each line's place among fenced blocks: (role, language, indent).

    The role is ``open``, ``inside``, ``close`` or ``outside``. As in
    Markdown, a fence is three or more backticks or tildes; the first word
    of its info string is the language (``bash title=probe`` is bash), and a
    backtick fence's info string holds no backtick. A block closes at a
    fence of the same character, at least as long, with nothing after it, or
    at the end of the text. Every reader of fences uses this one rule, so no
    two can disagree on what is code.
    """
    roles: list[tuple[str, str, int]] = []
    current: tuple[str, str, int] | None = None
    for line in lines:
        match = FENCE.match(line)
        if current is not None:
            marks, language, indent = current
            closes = (
                match is not None
                and match.group(2)[0] == marks[0]
                and len(match.group(2)) >= len(marks)
                and not match.group(3).strip()
            )
            roles.append(("close" if closes else "inside", language, indent))
            if closes:
                current = None
        elif match is not None and not (match.group(2)[0] == "`" and "`" in match.group(3)):
            info = match.group(3).split()
            current = (match.group(2), info[0].lower() if info else "", len(match.group(1)))
            roles.append(("open", current[1], current[2]))
        else:
            roles.append(("outside", "", 0))
    return roles


def shell_blocks(lines: list[str]) -> list[tuple[str, str]]:
    """The fenced blocks among ``lines``: (language, text without the fence's indentation)."""
    blocks: list[tuple[str, list[str]]] = []
    for line, (role, language, indent) in zip(lines, fences(lines)):
        if role == "open":
            blocks.append((language, []))
        elif role == "inside":
            blocks[-1][1].append(dedent(line, indent))
    return [(language, "\n".join(body)) for language, body in blocks]


def outside(lines: list[str]) -> list[str]:
    """The lines outside fenced blocks, with HTML comments blanked, as Markdown shows them."""
    kept = [line for line, (role, _, _) in zip(lines, fences(lines)) if role == "outside"]
    text = re.sub(r"<!--.*?(?:-->|\Z)", lambda match: "\n" * match.group(0).count("\n"),
                  "\n".join(kept), flags=re.DOTALL)
    return text.split("\n")


def read_runbook(path: Path) -> Runbook:
    """A runbook's title, its level-two sections and its fenced blocks.

    A heading inside a fenced block is part of the block, not a section.
    """
    title: str | None = None
    sections: list[tuple[str, list[str]]] = []
    lines = path.read_text(encoding="utf-8").splitlines()
    for line, (role, _, _) in zip(lines, fences(lines)):
        if role == "outside" and line.startswith("# ") and title is None and not sections:
            title = line[2:].strip()
        elif role == "outside" and line.startswith("## "):
            sections.append((line[3:].strip(), []))
        elif sections:
            sections[-1][1].append(line)
    return Runbook(path=path, title=title, sections=sections, blocks=shell_blocks(lines))


def first_paragraph(lines: list[str]) -> str:
    """The first paragraph of a section, as one line of plain text."""
    paragraph: list[str] = []
    for line in lines:
        if not line.strip():
            if paragraph:
                break
            continue
        paragraph.append(line)
    return normalise(" ".join(paragraph))


def steps(lines: list[str]) -> list[str]:
    """The top-level numbered items of a Steps section, each as its text.

    A step is a list item numbered ``1.`` or ``1)``, indented by at most
    three spaces, outside fenced blocks and HTML comments.
    """
    items: list[list[str]] = []
    shown = iter(outside(lines))
    for line, (role, _, _) in zip(lines, fences(lines)):
        visible = next(shown) if role == "outside" else ""
        if role == "outside" and STEP.match(visible):
            items.append([line])
        elif items:
            items[-1].append(line)
    return ["\n".join(item) for item in items]


def has_command(text: str) -> bool:
    """Whether a step holds a shell block with at least one command."""
    return any(
        command_lines(body, console=language == "console")
        for language, body in shell_blocks(text.splitlines())
        if language in SHELLS
    )


def is_marked(text: str) -> bool:
    """Whether a step says it is a decision or not yet possible: a paragraph opens with a marker.

    The marker opens the step's text or one of its paragraphs (a sub-item's
    number or bullet aside) and has words after it, so that a marker quoted
    in passing does not excuse a step with no command.
    """
    for paragraph in re.split(r"\n\s*\n", prose(text)):
        opening = re.sub(r"^\s*(?:\d+[.)]|[-*+])\s+", "", paragraph.lstrip())
        if any(opening.startswith(marker) and opening[len(marker):].strip() for marker in MARKERS):
            return True
    return False


def dedent(line: str, indent: int) -> str:
    """A line of a fenced block without the fence's indentation, as Markdown shows it.

    Markdown takes up to as many spaces from each line as the opening fence
    is indented, so a here-document's end marker in a list item reads as the
    shell will see it once copied.
    """
    spaces = len(line) - len(line.lstrip(" "))
    return line[min(spaces, indent):]


def table(lines: list[str]) -> tuple[list[str], list[list[str]]] | None:
    """The first table outside fenced blocks and comments: its header cells and its rows.

    A header with no delimiter row under it is not a table in Markdown, so
    it yields an empty header.
    """
    shown = outside(lines)
    for index, line in enumerate(shown):
        if not line.strip().startswith("|"):
            continue
        cells = lambda row: [cell.strip() for cell in row.strip().strip("|").split("|")]  # noqa: E731
        header = cells(line)
        following = shown[index + 1] if index + 1 < len(shown) else ""
        delimiter = cells(following)
        if not following.strip().startswith("|") or len(delimiter) != len(header) or not all(
            re.fullmatch(r":?-{3,}:?", cell) for cell in delimiter
        ):
            return [], []
        rows = []
        for row in shown[index + 2:]:
            if not row.strip().startswith("|"):
                break
            rows.append(cells(row))
        return header, rows
    return None


def prose(text: str) -> str:
    """A step's text outside its fenced blocks and HTML comments."""
    return "\n".join(outside(text.splitlines()))


def drill_problems(opening: str, lines: list[str]) -> list[str]:
    """What is wrong with a Drill record section, given its first paragraph and its lines.

    RMP-073: each record names its date and who ran the drill. OPS-046: a
    target no drill has measured is reported as unconfirmed, so a section
    that opens ``Confirmed:`` needs a complete row, and its last row must not
    record a missed target.
    """
    found = table(lines)
    if found is None:
        return ["its `## Drill record` has no table to record each drill in"]
    header, rows = found
    if not header:
        return ["its `## Drill record` table has no delimiter row under its header, so Markdown shows no table"]
    errors = []
    missing = [column for column in DRILL_COLUMNS if column not in header]
    if missing:
        errors.append(
            f"its `## Drill record` table has no {', '.join(repr(column) for column in missing)} column "
            "(each record names its date and who ran the drill, RMP-073)"
        )
    if not opening.startswith("Confirmed:"):
        return errors
    wanted = [header.index(column) for column in DRILL_COLUMNS if column in header]
    complete = [row for row in rows if len(row) == len(header) and all(row[index] for index in wanted)]
    if not complete:
        errors.append(
            "its `## Drill record` opens with 'Confirmed:' but has no row naming the drill's date, "
            "who ran it and its record (OPS-046)"
        )
    targets = [index for index, column in enumerate(header) if column.lower().startswith("target")]
    if rows and targets and not all(
        len(rows[-1]) > index and rows[-1][index].lower().startswith("yes") for index in targets
    ):
        errors.append(
            "its `## Drill record` opens with 'Confirmed:' but its last drill did not meet the target (OPS-046)"
        )
    return errors


def check_runbook(runbook: Runbook, row: dict[str, str] | None, tool: Subcommand) -> list[str]:
    """What is wrong with one runbook, given its row of the table."""
    errors: list[str] = []
    if runbook.title is None:
        return ["has no `# ` title on its first heading line"]
    if row is None:
        errors.append(f"its title {runbook.title!r} is not a runbook in the specification's table")
    if runbook.path.stem != slug(runbook.title):
        errors.append(f"is named {runbook.path.name}, not {slug(runbook.title)}.md after its title")

    names = [name for name, _ in runbook.sections]
    for name in SECTIONS:
        count = names.count(name)
        if count == 0:
            errors.append(f"has no `## {name}` section")
        elif count > 1:
            errors.append(f"has `## {name}` {count} times")
    present = [name for name in names if name in SECTIONS]
    in_order = [name for name in SECTIONS if name in present]
    if len(set(present)) == len(present) and present != in_order:
        errors.append(f"its sections are in the order {present}, not {in_order}")

    for name, lines in runbook.sections:
        if name not in SECTIONS:
            continue
        text = first_paragraph(lines)
        if not text:
            errors.append(f"its `## {name}` section is empty")
            continue
        if name in FROM_TABLE and row is not None and text != normalise(row[name]):
            errors.append(
                f"its `## {name}` section opens with {text!r}, "
                f"but the table says {normalise(row[name])!r}"
            )
        if name == "Drill record" and not text.startswith(DRILL_STATES):
            errors.append(
                f"its `## Drill record` opens with {text[:40]!r}, not "
                f"{' or '.join(repr(state) for state in DRILL_STATES)}"
            )
        if name == "Drill record":
            errors.extend(drill_problems(text, lines))
        if name == "Steps":
            items = steps(lines)
            if not items:
                errors.append("its `## Steps` section has no numbered steps")
            for number, item in enumerate(items, start=1):
                if not has_command(item) and not is_marked(item):
                    errors.append(
                        f"step {number} is not a command block and is not marked "
                        f"{' or '.join(repr(marker) for marker in MARKERS)}"
                    )

    errors.extend(block_problems(runbook.blocks, tool))
    return errors


def block_problems(blocks: list[tuple[str, str]], tool: Subcommand) -> list[str]:
    """What is wrong with the commands of some fenced blocks: (language, text) each."""
    errors: list[str] = []
    for language, block in blocks:
        if language not in SHELLS:
            # An on-call engineer copies a command from any block, but only a
            # shell block is checked.
            if "tatarusctl" in block:
                errors.append(
                    f"a {language or 'plain'} block names tatarusctl: write a command in a bash "
                    "block, where this check reads it"
                )
            continue
        lines, problems = scan_block(block, console=language == "console")
        errors.extend(problems)
        for line in lines:
            errors.extend(check_command(line, tool))
    return errors


def constant(root: Path, source: Path, name: str) -> int | None:
    """The value of ``const NAME: <type> = <integer>;`` in ``source``, if any."""
    try:
        text = (root / source).read_text(encoding="utf-8")
    except OSError:
        return None
    found = re.findall(rf"\bconst {re.escape(name)}\s*:\s*\w+\s*=\s*([0-9][0-9_]*)\s*;", text)
    # Two definitions would leave the quote's meaning open: read neither.
    return int(found[0].replace("_", "")) if len(found) == 1 else None


def quoted_numbers(text: str, root: Path) -> list[str]:
    """Each number ``text`` quotes from the code that the code does not set."""
    errors = []
    flat = normalise(text)
    for pattern, source, name in QUOTED_NUMBERS:
        for match in re.finditer(pattern, flat):
            quoted = match.group(1)
            value = constant(root, source, name)
            if value is None:
                errors.append(f"quotes {quoted} for {name}, which {source} does not define once")
            elif int(quoted.replace(",", "")) != value:
                errors.append(f"quotes {quoted} for {name}, but {source} sets it to {value}")
    return errors


def unconfirmed(root: Path) -> list[str]:
    """The runbooks whose target no drill has confirmed (``OPS-046``)."""
    found = []
    for path in sorted((root / RUNBOOKS).glob("*.md")):
        if path.name == INDEX:
            continue
        sections = dict(read_runbook(path).sections)
        if first_paragraph(sections.get("Drill record", [])).startswith("Unconfirmed:"):
            found.append(path.name)
    return found


def check(root: Path) -> tuple[list[str], int]:
    """Every problem found under ``root``, and how many runbooks were read."""
    try:
        rows = spec_rows((root / SPEC).read_text(encoding="utf-8"))
        source = "\n".join(
            path.read_text(encoding="utf-8") for path in sorted((root / CLI_SOURCE).glob("*.rs"))
        )
        tool = cli_commands(source)
    except (OSError, SpecError) as unreadable:
        return [f"cannot read what the runbooks are checked against: {unreadable}"], 0

    folder = root / RUNBOOKS
    files = sorted(path for path in folder.glob("*.md") if path.name != INDEX)
    errors: list[str] = []
    seen: dict[str, Path] = {}
    for path in files:
        runbook = read_runbook(path)
        if runbook.title is not None:
            if runbook.title in seen:
                errors.append(f"{path.relative_to(root)}: has the title of {seen[runbook.title].name}")
            seen.setdefault(runbook.title, path)
        problems = check_runbook(runbook, rows.get(runbook.title or ""), tool)
        problems += quoted_numbers(path.read_text(encoding="utf-8"), root)
        errors.extend(f"{path.relative_to(root)}: {problem}" for problem in problems)
    for name in rows:
        if name not in seen:
            errors.append(f"{RUNBOOKS}: no runbook for the table's row {name!r} (expected {slug(name)}.md)")

    index = folder / INDEX
    if not index.is_file():
        errors.append(f"{RUNBOOKS / INDEX}: missing; it lists every runbook")
    else:
        text = index.read_text(encoding="utf-8")
        linked = set(re.findall(r"\]\(([^)#\s]+\.md)\)", text))
        for path in files:
            if path.name not in linked:
                errors.append(f"{RUNBOOKS / INDEX}: does not link {path.name}")
        errors.extend(f"{RUNBOOKS / INDEX}: {problem}" for problem in index_table_problems(text, rows))
        # The index holds commands too (how to reach the authority), which an
        # on-call engineer copies as readily as a runbook's.
        errors.extend(
            f"{RUNBOOKS / INDEX}: {problem}" for problem in block_problems(shell_blocks(text.splitlines()), tool)
        )
        errors.extend(f"{RUNBOOKS / INDEX}: {problem}" for problem in quoted_numbers(text, root))
    return errors, len(files)


INDEX_COLUMNS = ["Runbook", "Owner", "Target"]
INDEX_LINK = re.compile(r"\[([^\]]+)\]\(([^)#\s]+\.md)\)")


def index_table_problems(text: str, rows: dict[str, dict[str, str]]) -> list[str]:
    """Where the index's own table disagrees with the specification's.

    The index repeats each runbook's owner and target in a table that an
    on-call engineer reads first, so a drift there misstates who acts and by
    when as surely as a drift in the runbook. An index with no such table has
    nothing to drift.
    """
    lines = text.splitlines()
    header: list[str] | None = None
    listed: set[str] = set()
    problems: list[str] = []
    for line in lines:
        if not line.startswith("|"):
            if header is not None:
                break
            continue
        cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
        if header is None:
            if cells[: len(INDEX_COLUMNS)] != INDEX_COLUMNS:
                continue
            header = cells
            continue
        if all(re.fullmatch(r":?-{3,}:?", cell) for cell in cells):
            continue
        row = dict(zip(header, cells))
        link = INDEX_LINK.fullmatch(row.get("Runbook", ""))
        name = link.group(1) if link else row.get("Runbook", "")
        spec = rows.get(name)
        if spec is None:
            problems.append(f"its table lists {name!r}, which is not a row of the specification's table")
            continue
        listed.add(name)
        if link and link.group(2) != f"{slug(name)}.md":
            problems.append(f"its table links {name!r} to {link.group(2)}, not {slug(name)}.md")
        for column in INDEX_COLUMNS[1:]:
            if normalise(row.get(column, "")) != normalise(spec[column]):
                problems.append(
                    f"its table gives {name!r} the {column.lower()} {row.get(column, '')!r}; "
                    f"the specification says {spec[column]!r}"
                )
    if header is not None:
        for name in rows:
            if name not in listed:
                problems.append(f"its table has no row for {name!r}")
    return problems


def main(argv: list[str]) -> int:
    if len(argv) > 2:
        print(f"usage: {argv[0]} [ROOT]", file=sys.stderr)
        return 2
    root = Path(argv[1]) if len(argv) == 2 else ROOT
    errors, count = check(root)
    if errors:
        print(f"{len(errors)} problem(s) with the runbooks:")
        for error in errors:
            print(f"  {error}")
        return 1
    print(f"ok: {count} runbooks match the table in {SPEC} and name only real tatarusctl commands")
    waiting = unconfirmed(root)
    if waiting:
        print(f"note: {len(waiting)} of {count} targets are unconfirmed by a drill (OPS-046)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
