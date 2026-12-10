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
* a step is not a command block and is not marked ``Manual:`` (a decision or
  a message, which no command makes) or ``Not yet available:`` (an action no
  command performs yet, with the reason);
* a ``tatarusctl`` command, wherever it stands in a line of a shell block
  (after ``&&``, ``;`` or ``|``, after ``do``, or behind ``timeout``,
  ``sudo`` or ``env``), names a subcommand, a flag or a selector kind that
  ``crates/tatarusctl/src`` does not define, leaves out a flag the
  subcommand requires, or gives a kill or a watch a tenant, value, owner or
  reason code that the revocation authority refuses;
* a number it quotes from the code, such as the journal capacity that a
  capacity check computes with or the heartbeat skew bound, differs from the
  constant in the code, or that constant cannot be read;
* its drill record does not open with ``Unconfirmed:`` or ``Confirmed:``
  (``OPS-046``: a target no drill has measured is reported as unconfirmed),
  or has no table whose columns include the date, who ran the drill and the
  record (``RMP-073``: each rehearsal record names its date and who ran it);
* the index, ``docs/runbooks/README.md``, does not link every runbook.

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
SHELLS = {"bash", "sh", "shell", "console"}
# A `tatarusctl` command is checked wherever it stands in a line: after `&&`,
# `;` or `|`, after a keyword such as `do`, or behind a command that runs the
# one after it, as in `timeout 15 tatarusctl watch ...`. A command the check
# could not see would reach the on-call engineer unchecked.
SEPARATOR_CHARS = ";&|"
KEYWORDS = {"if", "then", "else", "elif", "while", "until", "do", "!", "{", "time"}
WRAPPERS = {"timeout", "sudo", "env", "exec", "command", "nice", "nohup", "stdbuf"}
ASSIGNMENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*=.*")
# A redirection ends a command's arguments: >, >>, 2>, &>, < and the like.
REDIRECTION = re.compile(r"^(?:\d*|&)(?:>>?|<)")
FENCE = re.compile(r"^(\s*)(`{3,}|~{3,})\s*([A-Za-z0-9_+-]*)\s*$")
STEP = re.compile(r"^(\d+)\.\s+(.*)$")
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


@dataclass
class Subcommand:
    """The options and nested subcommands of one ``tatarusctl`` subcommand."""

    flags: dict[str, Flag] = field(default_factory=dict)
    subcommands: dict[str, "Subcommand"] = field(default_factory=dict)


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


def _blocks(text: str, opener: str) -> dict[str, str]:
    """The bodies of every ``opener Name {`` block, by name, braces matched."""
    found: dict[str, str] = {}
    for match in re.finditer(rf"\b{opener}\s+(\w+)\s*(?:<[^>{{]*>)?\s*\{{", text):
        depth, index = 1, match.end()
        while depth and index < len(text):
            depth += {"{": 1, "}": -1}.get(text[index], 0)
            index += 1
        found[match.group(1)] = text[match.end():index - 1]
    return found


def _items(body: str) -> list[tuple[str, str, str]]:
    """The top-level items of an enum or struct body: (attributes, name, rest).

    For an enum, ``rest`` is a variant's field block (empty for a unit
    variant); for a struct it is the field's type.
    """
    items: list[tuple[str, str, str]] = []
    attributes: list[str] = []
    depth, index = 0, 0
    while index < len(body):
        line_end = body.find("\n", index)
        line_end = len(body) if line_end == -1 else line_end
        line = body[index:line_end].strip()
        if depth == 0 and line.startswith("#["):
            attributes.append(line)
        elif depth == 0 and line and not line.startswith("//"):
            variant = re.match(r"^(\w+)\s*\{", line)
            member = re.match(r"^(?:pub(?:\([^)]*\))?\s+)?(\w+)\s*:\s*(.+?),?$", line)
            unit = re.match(r"^(\w+)\s*,?$", line)
            if variant:
                start = body.index("{", index) + 1
                depth_inner, cursor = 1, start
                while depth_inner and cursor < len(body):
                    depth_inner += {"{": 1, "}": -1}.get(body[cursor], 0)
                    cursor += 1
                items.append(("\n".join(attributes), variant.group(1), body[start:cursor - 1]))
                attributes = []
                line_end = body.find("\n", cursor)
                line_end = len(body) if line_end == -1 else line_end
            elif member:
                items.append(("\n".join(attributes), member.group(1), member.group(2)))
                attributes = []
            elif unit:
                items.append(("\n".join(attributes), unit.group(1), ""))
                attributes = []
        index = line_end + 1
    return items


def cli_commands(source: str) -> dict[str, Subcommand]:
    """The ``tatarusctl`` subcommands, read from the clap derive source.

    ``source`` is every ``.rs`` file of the tool, joined. The top level is the
    ``Command`` enum. A ``#[command(subcommand)]`` field opens a nested enum,
    a ``#[command(flatten)]`` field brings in a struct's fields, and a field
    whose type is an enum of unit variants takes one of their names.
    """
    enums = _blocks(source, "enum")
    structs = _blocks(source, "struct")
    if "Command" not in enums:
        raise SpecError("no `enum Command` in the command-line source")

    def choices(type_name: str) -> list[str] | None:
        body = enums.get(type_name)
        if body is None:
            return None
        variants = _items(body)
        if variants and all(rest == "" for _, _, rest in variants):
            return [kebab(name) for _, name, _ in variants]
        return None

    def fields(body: str, into: Subcommand) -> None:
        for attributes, name, type_text in _items(body):
            type_text = type_text.strip().rstrip(",")
            bare = type_text.split("::")[-1]
            if "command(subcommand)" in attributes:
                into.subcommands.update(subcommands(enums.get(bare, "")))
            elif "command(flatten)" in attributes:
                fields(structs.get(bare, ""), into)
            else:
                optional = (
                    type_text.startswith("Option<")
                    or type_text == "bool"
                    or "default_value" in attributes
                    or "required_unless_present" in attributes
                )
                into.flags[kebab(name)] = Flag(
                    name=kebab(name),
                    takes_value=type_text != "bool",
                    required=not optional,
                    choices=choices(bare),
                )

    def subcommands(body: str) -> dict[str, Subcommand]:
        found: dict[str, Subcommand] = {}
        for _, name, rest in _items(body):
            command = Subcommand()
            fields(rest, command)
            found[kebab(name)] = command
        return found

    return subcommands(enums["Command"])


def command_lines(block: str) -> list[str]:
    """The commands of a shell block: continuations joined, comments dropped."""
    joined: list[str] = []
    pending = ""
    for raw in block.splitlines():
        line = raw.rstrip()
        if not pending and (not line.strip() or line.strip().startswith("#")):
            continue
        if line.endswith("\\"):
            pending += line[:-1] + " "
            continue
        joined.append((pending + line).strip())
        pending = ""
    if pending.strip():
        joined.append(pending.strip())
    return joined


def shell_words(line: str) -> list[str]:
    """The words of one shell line, as the shell splits them.

    A run of ``;``, ``&`` and ``|`` is a word of its own even when it touches
    another (``TXN; do``), and stays inside a quoted word. A comment starts
    at a word that begins with ``#``, as in the shell, not at a ``#`` inside a
    word. Raises ValueError on an unbalanced quote.
    """
    lexer = shlex.shlex(line, posix=True, punctuation_chars=SEPARATOR_CHARS)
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


def tatarusctl_arguments(command: list[str]) -> list[str] | None:
    """The words after ``tatarusctl`` when this simple command runs it, else None.

    Variable assignments and keywords before the command are skipped, and a
    command such as ``timeout``, ``sudo`` or ``env`` is read as running the
    ``tatarusctl`` named after it.
    """
    words = list(command)
    while words and (ASSIGNMENT.fullmatch(words[0]) or words[0] in KEYWORDS):
        words.pop(0)
    if not words:
        return None
    if Path(words[0]).name == "tatarusctl":
        return words[1:]
    if words[0] in WRAPPERS:
        for index, word in enumerate(words):
            if Path(word).name == "tatarusctl":
                return words[index + 1:]
    return None


def check_command(line: str, commands: dict[str, Subcommand]) -> list[str]:
    """What is wrong with the ``tatarusctl`` commands of one shell line, if anything."""
    try:
        words = shell_words(line)
    except ValueError as unbalanced:
        return [f"cannot read the command {line!r}: {unbalanced}"]
    errors: list[str] = []
    for command in simple_commands(words):
        arguments = tatarusctl_arguments(command)
        if arguments is not None:
            errors.extend(check_arguments(arguments, commands))
    return errors


def check_arguments(words: list[str], commands: dict[str, Subcommand]) -> list[str]:
    """What is wrong with the arguments of one ``tatarusctl`` command."""
    words = list(words)
    errors: list[str] = []
    level, path = commands, ["tatarusctl"]
    command: Subcommand | None = None
    while words and not words[0].startswith("-"):
        name = words.pop(0)
        if name not in level:
            return [f"`{' '.join(path)}` has no subcommand {name!r}"]
        command, level = level[name], level[name].subcommands
        path.append(name)
        if not level:
            break
    if command is None or command.subcommands:
        return [f"`{' '.join(path)}` needs a subcommand"]
    given: dict[str, str] = {}
    while words:
        word = words.pop(0)
        if REDIRECTION.match(word):
            break
        if not word.startswith("--"):
            errors.append(f"`{' '.join(path)}`: unexpected argument {word!r}")
            continue
        name, _, inline = word[2:].partition("=")
        flag = command.flags.get(name)
        if flag is None:
            errors.append(f"`{' '.join(path)}` has no flag --{name}")
            continue
        given[name] = ""
        if not flag.takes_value:
            continue
        value = inline if inline else (words.pop(0) if words else None)
        if value is None or value.startswith("--") or REDIRECTION.match(value):
            errors.append(f"`{' '.join(path)}`: --{name} needs a value")
            continue
        given[name] = value
        if flag.choices is not None and not value.startswith("$") and value not in flag.choices:
            errors.append(
                f"`{' '.join(path)}`: --{name} takes one of {', '.join(flag.choices)}, not {value!r}"
            )
    for name, flag in command.flags.items():
        if flag.required and name not in given:
            errors.append(f"`{' '.join(path)}` needs --{name}")
    if path[1:] in SELECTOR_COMMANDS:
        errors.extend(_selector_problems(" ".join(path), given))
    return errors


def _selector_problems(command: str, given: dict[str, str]) -> list[str]:
    """Values of a kill or a watch that the revocation authority refuses.

    A value holding a shell variable is set when the runbook runs and cannot
    be checked here.
    """
    errors = [
        f"`{command}`: --{name} {given[name]!r} is not an identifier the revocation "
        "authority accepts (1 to 256 letters, digits and ._:/-)"
        for name in IDENTIFIER_FLAGS
        if name in given and "$" not in given[name] and not IDENTIFIER.fullmatch(given[name])
    ]
    if given.get("kind") == "tenant" and given.get("tenant") != given.get("value"):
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


def read_runbook(path: Path) -> Runbook:
    """A runbook's title, its level-two sections and its fenced blocks.

    A heading inside a fenced block is part of the block, not a section.
    """
    title: str | None = None
    sections: list[tuple[str, list[str]]] = []
    blocks: list[tuple[str, str]] = []
    fence: tuple[str, str, list[str]] | None = None
    for line in path.read_text(encoding="utf-8").splitlines():
        opened = FENCE.match(line)
        if fence is not None:
            marks, language, body = fence
            closes = (
                opened is not None
                and not opened.group(3)
                and opened.group(2)[0] == marks[0]
                and len(opened.group(2)) >= len(marks)
            )
            if closes:
                blocks.append((language, "\n".join(body)))
                fence = None
            else:
                body.append(line)
            if sections:
                sections[-1][1].append(line)
            continue
        if opened:
            fence = (opened.group(2), opened.group(3).lower(), [])
            if sections:
                sections[-1][1].append(line)
            continue
        if line.startswith("# ") and title is None and not sections:
            title = line[2:].strip()
        elif line.startswith("## "):
            sections.append((line[3:].strip(), []))
        elif sections:
            sections[-1][1].append(line)
    if fence is not None:
        blocks.append((fence[1], "\n".join(fence[2])))
    return Runbook(path=path, title=title, sections=sections, blocks=blocks)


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
    """The top-level numbered items of a Steps section, each as its text."""
    items: list[list[str]] = []
    fenced = False
    for line in lines:
        if FENCE.match(line):
            fenced = not fenced
        if not fenced and STEP.match(line):
            items.append([line])
        elif items:
            items[-1].append(line)
    return ["\n".join(item) for item in items]


def has_command(text: str) -> bool:
    """Whether a step holds a shell block with at least one command."""
    inside: list[str] | None = None
    for line in text.splitlines():
        opened = FENCE.match(line)
        if inside is None and opened and opened.group(3).lower() in SHELLS:
            inside = []
        elif inside is not None and opened and not opened.group(3):
            if command_lines("\n".join(inside)):
                return True
            inside = None
        elif inside is not None:
            inside.append(line)
    return False


def table_header(lines: list[str]) -> list[str] | None:
    """The cells of the first table row outside fenced blocks, if there is one."""
    fenced = False
    for line in lines:
        if FENCE.match(line):
            fenced = not fenced
            continue
        stripped = line.strip()
        if not fenced and stripped.startswith("|"):
            return [cell.strip() for cell in stripped.strip("|").split("|")]
    return None


def prose(text: str) -> str:
    """A step's text outside its fenced blocks."""
    kept, fenced = [], False
    for line in text.splitlines():
        if FENCE.match(line):
            fenced = not fenced
            continue
        if not fenced:
            kept.append(line)
    return "\n".join(kept)


def check_runbook(runbook: Runbook, row: dict[str, str] | None,
                  commands: dict[str, Subcommand]) -> list[str]:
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
            header = table_header(lines)
            if header is None:
                errors.append("its `## Drill record` has no table to record each drill in")
            else:
                missing = [column for column in DRILL_COLUMNS if column not in header]
                if missing:
                    errors.append(
                        f"its `## Drill record` table has no "
                        f"{', '.join(repr(column) for column in missing)} column "
                        "(each record names its date and who ran the drill, RMP-073)"
                    )
        if name == "Steps":
            items = steps(lines)
            if not items:
                errors.append("its `## Steps` section has no numbered steps")
            for number, item in enumerate(items, start=1):
                if not has_command(item) and not any(marker in prose(item) for marker in MARKERS):
                    errors.append(
                        f"step {number} is not a command block and is not marked "
                        f"{' or '.join(repr(marker) for marker in MARKERS)}"
                    )

    for language, block in runbook.blocks:
        if language not in SHELLS:
            continue
        for line in command_lines(block):
            errors.extend(check_command(line, commands))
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
        commands = cli_commands(source)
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
        problems = check_runbook(runbook, rows.get(runbook.title or ""), commands)
        problems += quoted_numbers(path.read_text(encoding="utf-8"), root)
        errors.extend(f"{path.relative_to(root)}: {problem}" for problem in problems)
    for name in rows:
        if name not in seen:
            errors.append(f"{RUNBOOKS}: no runbook for the table's row {name!r} (expected {slug(name)}.md)")

    index = folder / INDEX
    if not index.is_file():
        errors.append(f"{RUNBOOKS / INDEX}: missing; it lists every runbook")
    else:
        linked = set(re.findall(r"\]\(([^)#\s]+\.md)\)", index.read_text(encoding="utf-8")))
        for path in files:
            if path.name not in linked:
                errors.append(f"{RUNBOOKS / INDEX}: does not link {path.name}")
    return errors, len(files)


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
