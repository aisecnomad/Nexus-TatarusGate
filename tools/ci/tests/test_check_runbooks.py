"""Tests for check_runbooks.py. Run: python3 -m unittest discover -s tools/ci/tests

The first test checks the repository's own runbooks, so Verified CI fails
when a runbook drifts from the specification's table (OPS-045, OPS-082) or
names a tatarusctl command, flag or selector kind the tool does not have.
"""

import contextlib
import io
import shlex
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from check_runbooks import (  # noqa: E402
    EXACTLY_ONE,
    QUOTED_NUMBERS,
    ROOT,
    SpecError,
    check,
    check_command,
    cli_commands,
    kebab,
    main,
    normalise,
    slug,
    spec_rows,
    unconfirmed,
)

SPEC = textwrap.dedent(
    """\
    # Architecture

    ### Runbooks

    Each runbook is a versioned document.


    | Runbook | Trigger | Owner | Target | What stops while it runs |
    |---|---|---|---|---|
    | Node compromise | An integrity alert | Platform security on-call | Contained in 5 minutes | Trees the node served count as tainted |
    | Clock fault | A node reports skew above 500 ms | Platform on-call | Node drained in 5 minutes | That node, which is already stale |

    The last column answers the question.

    ### Drills
    """
)

MAIN_RS = textwrap.dedent(
    """\
    #[derive(Parser)]
    #[command(about, version)]
    struct Args {
        #[command(subcommand)]
        command: Command,
    }

    #[derive(Subcommand)]
    enum Command {
        /// Submit a kill.
        Kill {
            #[arg(long)]
            dir: PathBuf,
            /// The selector.
            #[command(flatten)]
            selector: SelectorArgs,
            #[arg(long)]
            owner: Option<String>,
            #[arg(long)]
            reason_code: String,
            #[arg(long)]
            drill_timing: bool,
            #[arg(long)]
            checkpoint: Option<PathBuf>,
        },
        /// Watch the kill list.
        Watch {
            #[arg(long, required_unless_present = "network_config")]
            dir: Option<PathBuf>,
            #[arg(long, conflicts_with = "dir")]
            network_config: Option<PathBuf>,
            #[command(flatten)]
            selector: SelectorArgs,
        },
        /// Policy commands.
        Policy {
            #[command(subcommand)]
            action: policy::PolicyCommand,
        },
    }

    #[derive(Clone, clap::Args)]
    struct SelectorArgs {
        #[arg(long)]
        tenant: String,
        #[arg(long)]
        kind: SelectorKind,
        #[arg(long)]
        value: String,
    }

    #[derive(Clone, ValueEnum)]
    enum SelectorKind {
        Tenant,
        Workload,
        LogicalAgent,
    }
    """
)

POLICY_RS = textwrap.dedent(
    """\
    #[derive(Subcommand)]
    pub(crate) enum PolicyCommand {
        /// Verify a bundle.
        Verify {
            #[arg(long)]
            bundle: PathBuf,
            #[arg(long, default_value_t = 0)]
            as_of_ms: u64,
        },
        /// Roll back to a bundle.
        Rollback {
            #[arg(long)]
            current: Option<PathBuf>,
            #[arg(long, default_value_t = false)]
            no_current: bool,
        },
    }
    """
)

KILL = (
    'tatarusctl kill --dir "$DIR" --tenant="$TENANT" --kind logical-agent \\\n'
    '  --value="$AGENT" --reason-code node-compromise'
)


def quiet(function, *args):
    """Call ``function`` with its output kept out of the test log."""
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        return function(*args)


DRILL_TABLE = (
    "| Date | Where | Run by | Contained in | Target met | Record |\n"
    "|---|---|---|---|---|---|\n"
)


def runbook(
    title="Node compromise",
    trigger="An integrity alert",
    owner="Platform security on-call",
    target="Contained in 5 minutes",
    stops="Trees the node served count as tainted",
    steps=None,
    exit_check="Manual: confirm the node serves no streams.",
    drill="Unconfirmed: no drill has run.\n\n" + DRILL_TABLE,
    extra="",
):
    """A runbook in the form the check expects, with parts to override."""
    if steps is None:
        steps = (
            "1. Revoke the node.\n\n"
            "   ```bash\n"
            f"   {KILL}\n"
            "   ```\n\n"
            "2. Manual: tell the incident channel.\n\n"
            "3. Not yet available: no command re-signs a tree.\n"
        )
    return (
        f"# {title}\n\n"
        f"## Trigger\n\n{trigger}\n\n"
        f"## Owner\n\n{owner}\n\n"
        f"## Target\n\n{target}\n\n"
        f"## What stops while it runs\n\n{stops}\n\n"
        f"## Steps\n\n{steps}\n"
        f"## Exit check\n\n{exit_check}\n\n"
        f"## Drill record\n\n{drill}\n"
        f"{extra}"
    )


CLOCK = runbook(
    title="Clock fault",
    trigger="A node reports skew above 500 ms",
    owner="Platform on-call",
    target="Node drained in 5 minutes",
    stops="That node, which is already stale",
)


class Fixture(unittest.TestCase):
    """A small repository with a table of two runbooks, both written."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        (self.root / "docs" / "spec").mkdir(parents=True)
        (self.root / "docs" / "spec" / "architecture.md").write_text(SPEC, encoding="utf-8")
        cli = self.root / "crates" / "tatarusctl" / "src"
        cli.mkdir(parents=True)
        (cli / "main.rs").write_text(MAIN_RS, encoding="utf-8")
        (cli / "policy.rs").write_text(POLICY_RS, encoding="utf-8")
        self.folder = self.root / "docs" / "runbooks"
        self.folder.mkdir(parents=True)
        self.write("node-compromise.md", runbook())
        self.write("clock-fault.md", CLOCK)
        self.write(
            "README.md",
            "# Runbooks\n\n- [Node compromise](node-compromise.md)\n- [Clock fault](clock-fault.md)\n",
        )

    def tearDown(self):
        self.temp.cleanup()

    def write(self, name, text):
        (self.folder / name).write_text(text, encoding="utf-8")

    def errors(self):
        return check(self.root)[0]

    def assertOneError(self, *fragments):
        errors = self.errors()
        self.assertEqual(len(errors), 1, errors)
        for fragment in fragments:
            self.assertIn(fragment, errors[0])


class TheRepository(unittest.TestCase):
    def test_the_repository_runbooks_match_the_table_and_the_tool(self):
        errors, count = check(ROOT)
        self.assertEqual(errors, [])
        rows = spec_rows((ROOT / "docs" / "spec" / "architecture.md").read_text(encoding="utf-8"))
        self.assertEqual(count, len(rows))

    def test_the_identifier_rule_is_the_revocation_authoritys(self):
        source = (ROOT / "crates" / "tatarus-revocation-state" / "src" / "signed.rs").read_text(
            encoding="utf-8"
        )
        body = source[source.index("fn validate_id"):][:400]
        self.assertIn("value.len() <= 256", body)
        self.assertIn('b.is_ascii_alphanumeric() || b"._:/-".contains(&b)', body)
        self.assertIn("!value.is_empty()", body)

    def test_the_real_tool_is_read_with_its_required_flags_and_selector_kinds(self):
        source = "\n".join(
            path.read_text(encoding="utf-8")
            for path in sorted((ROOT / "crates" / "tatarusctl" / "src").glob("*.rs"))
        )
        tool = cli_commands(source)
        self.assertTrue(tool.version)
        kill = tool.subcommands["kill"]
        self.assertTrue(kill.flags["reason-code"].required)
        self.assertIn("logical-agent", kill.flags["kind"].choices)
        watch = tool.subcommands["watch"].flags
        self.assertEqual((watch["dir"].required, watch["dir"].unless), (True, "network-config"))
        self.assertEqual(watch["network-config"].conflicts, "dir")
        self.assertIn("verify", tool.subcommands["policy"].subcommands)

    def test_each_rule_the_check_adds_to_clap_is_still_the_tools(self):
        # EXACTLY_ONE copies checks the tool makes after parsing. When one of
        # them moves or becomes a clap setting, the copy must change with it.
        source = (ROOT / "crates" / "tatarusctl" / "src" / "policy.rs").read_text(encoding="utf-8")
        self.assertEqual(EXACTLY_ONE, {("policy", "rollback"): ("current", "no-current")})
        self.assertIn("current.is_some() != no_current", source)
        self.assertIn("needs exactly one of --current", source)


    def test_each_quoted_number_still_finds_its_quote_and_its_constant(self):
        # A pattern that no longer matches would let a runbook's number go
        # unchecked, and a constant that cannot be read fails every quote.
        text = normalise(
            " ".join(
                path.read_text(encoding="utf-8")
                for path in sorted((ROOT / "docs" / "runbooks").glob("*.md"))
            )
        )
        for pattern, source, name in QUOTED_NUMBERS:
            with self.subTest(name=name, pattern=pattern):
                self.assertRegex(text, pattern)
                self.assertIn(f"const {name}:", (ROOT / source).read_text(encoding="utf-8"))


class AWellFormedSet(Fixture):
    def test_passes(self):
        errors, count = check(self.root)
        self.assertEqual(errors, [])
        self.assertEqual(count, 2)
        self.assertEqual(quiet(main, ["check_runbooks.py", str(self.root)]), 0)

    def test_a_cell_may_be_wrapped_over_several_lines(self):
        self.write("node-compromise.md", runbook(stops="Trees the node\nserved   count as tainted"))
        self.assertEqual(self.errors(), [])

    def test_more_paragraphs_and_sections_may_follow(self):
        self.write(
            "node-compromise.md",
            runbook(trigger="An integrity alert\n\nThe alert is raised by the reconciler.",
                    extra="\n## Why\n\nBecause the node may be lying.\n"),
        )
        self.assertEqual(self.errors(), [])


class TheTable(Fixture):
    def test_a_row_with_no_runbook_is_reported(self):
        (self.folder / "clock-fault.md").unlink()
        self.write("README.md", "- [Node compromise](node-compromise.md)\n")
        self.assertOneError("no runbook for the table's row 'Clock fault'", "clock-fault.md")

    def test_a_runbook_with_no_row_is_reported(self):
        self.write("regional-failover.md", runbook(title="Regional failover"))
        errors = self.errors()
        self.assertTrue(any("'Regional failover' is not a runbook" in error for error in errors), errors)

    def test_a_file_not_named_after_its_title_is_reported(self):
        (self.folder / "clock-fault.md").rename(self.folder / "clock.md")
        self.write("README.md", "[a](node-compromise.md) [b](clock.md)")
        self.assertOneError("clock.md", "not clock-fault.md")

    def test_two_files_with_one_title_are_reported(self):
        self.write("clock-fault-2.md", CLOCK)
        self.write("README.md", "[a](node-compromise.md) [b](clock-fault.md) [c](clock-fault-2.md)")
        errors = self.errors()
        self.assertTrue(
            any("has the title of clock-fault" in error for error in errors), errors
        )

    def test_a_table_with_other_columns_is_not_read(self):
        spec = SPEC.replace("| Target |", "| Goal |")
        (self.root / "docs" / "spec" / "architecture.md").write_text(spec, encoding="utf-8")
        self.assertOneError("cannot read what the runbooks are checked against", "columns")
        with self.assertRaises(SpecError):
            spec_rows(spec)

    def test_a_runbook_listed_twice_or_a_short_row_is_not_read(self):
        row = "| Clock fault | A node reports skew above 500 ms | Platform on-call | Node drained in 5 minutes | That node, which is already stale |\n"
        for spec, fragment in [(SPEC.replace(row, row + row), "twice"),
                               (SPEC.replace(row, "| Clock fault | A node | Platform on-call |\n"), "3 cells")]:
            with self.subTest(fragment=fragment):
                self.assertNotEqual(spec, SPEC)
                (self.root / "docs" / "spec" / "architecture.md").write_text(spec, encoding="utf-8")
                self.assertOneError("cannot read what the runbooks are checked against", fragment)

    def test_a_missing_table_is_not_read(self):
        with self.assertRaises(SpecError):
            spec_rows("# Architecture\n\nNo runbooks here.\n")


class TheSections(Fixture):
    def test_each_section_from_the_table_must_open_with_its_cell(self):
        cases = {
            "trigger": ("An integrity alarm", "Trigger"),
            "owner": ("Platform on-call", "Owner"),
            "target": ("Contained in 10 minutes", "Target"),
            "stops": ("Nothing stops", "What stops while it runs"),
        }
        for part, (text, section) in cases.items():
            with self.subTest(part=part):
                self.write("node-compromise.md", runbook(**{part: text}))
                self.assertOneError(f"`## {section}` section opens with {text!r}", "the table says")

    def test_a_missing_section_is_reported(self):
        text = runbook().replace("## Exit check\n\nManual: confirm the node serves no streams.\n\n", "")
        self.write("node-compromise.md", text)
        self.assertOneError("has no `## Exit check` section")

    def test_a_section_twice_is_reported(self):
        self.write("node-compromise.md", runbook(extra="\n## Owner\n\nPlatform security on-call\n"))
        self.assertOneError("has `## Owner` 2 times")

    def test_sections_out_of_order_are_reported(self):
        text = runbook()
        owner = "## Owner\n\nPlatform security on-call\n\n"
        text = text.replace(owner, "").replace("## Steps", owner + "## Steps")
        self.write("node-compromise.md", text)
        self.assertOneError("its sections are in the order")

    def test_an_empty_section_is_reported(self):
        self.write("node-compromise.md", runbook(exit_check=""))
        self.assertOneError("`## Exit check` section is empty")

    def test_a_drill_record_must_say_whether_the_target_is_confirmed(self):
        self.write("node-compromise.md", runbook(drill="We should drill this soon.\n\n" + DRILL_TABLE))
        self.assertOneError("`## Drill record` opens with", "'Unconfirmed:' or 'Confirmed:'")

    def test_a_drill_record_must_name_who_ran_each_drill(self):
        # RMP-073: every rehearsal record names its date and who ran it.
        table = DRILL_TABLE.replace("| Run by ", "").replace("|---|---|---|", "|---|---|", 1)
        self.write("node-compromise.md", runbook(drill="Unconfirmed: no drill has run.\n\n" + table))
        self.assertOneError("`## Drill record` table has no 'Run by' column")

    def test_a_drill_record_with_no_table_is_reported(self):
        self.write("node-compromise.md", runbook(drill="Unconfirmed: no drill has run."))
        self.assertOneError("`## Drill record` has no table")

    def test_a_table_inside_a_code_block_is_not_the_drill_record(self):
        fenced = "```text\n" + DRILL_TABLE + "```\n"
        self.write("node-compromise.md", runbook(drill="Unconfirmed: no drill has run.\n\n" + fenced))
        self.assertOneError("`## Drill record` has no table")

    def test_a_table_inside_an_html_comment_is_not_the_drill_record(self):
        hidden = "<!--\n" + DRILL_TABLE + "-->\n"
        self.write("node-compromise.md", runbook(drill="Unconfirmed: no drill has run.\n\n" + hidden))
        self.assertOneError("`## Drill record` has no table")

    def test_a_drill_table_with_no_delimiter_row_is_reported(self):
        header = DRILL_TABLE.splitlines()[0] + "\n"
        self.write("node-compromise.md", runbook(drill="Unconfirmed: no drill has run.\n\n" + header))
        self.assertOneError("no delimiter row")

    def test_a_drill_table_needs_a_date_and_a_record_column(self):
        for column in ("Date", "Record"):
            with self.subTest(column=column):
                table = DRILL_TABLE.replace(f"| {column} ", "| Other ", 1)
                self.assertNotEqual(table, DRILL_TABLE)
                self.write("node-compromise.md", runbook(drill="Unconfirmed: no drill has run.\n\n" + table))
                self.assertOneError(f"has no '{column}' column")

    def test_a_confirmed_target_needs_a_complete_row_that_met_it(self):
        row = "| 2026-12-01 | staging | A. Operator | 3 min | yes | DR-1 |\n"
        for rows, fragment in [
            ("", "no row naming the drill's date"),
            (row.replace("A. Operator", ""), "no row naming the drill's date"),
            (row.replace("| DR-1 |", "|  |"), "no row naming the drill's date"),
            (row + row.replace("| yes |", "| no, 7 min |"), "last drill did not meet the target"),
        ]:
            with self.subTest(rows=rows):
                drill = "Confirmed: drill of 2026-12-01.\n\n" + DRILL_TABLE + rows
                self.write("node-compromise.md", runbook(drill=drill))
                self.assertOneError(fragment, "OPS-046")
        self.write("node-compromise.md", runbook(drill="Confirmed: drill of 2026-12-01.\n\n" + DRILL_TABLE + row))
        self.assertEqual(self.errors(), [])

    def test_unconfirmed_targets_are_counted(self):
        confirmed = CLOCK.replace("Unconfirmed: no drill has run.", "Confirmed: drill of 2026-12-01 took 3 minutes.")
        confirmed = confirmed.replace(DRILL_TABLE, DRILL_TABLE + "| 2026-12-01 | staging | A. Operator | 3 min | yes | DR-1 |\n")
        self.assertNotEqual(confirmed, CLOCK)
        self.write("clock-fault.md", confirmed)
        self.assertEqual(self.errors(), [])
        self.assertEqual(unconfirmed(self.root), ["node-compromise.md"])

    def test_a_heading_inside_a_code_block_is_not_a_section(self):
        steps = "1. Run it.\n\n   ```bash\n   # ## Trigger\n   " + KILL + "\n   ```\n"
        self.write("node-compromise.md", runbook(steps=steps))
        self.assertEqual(self.errors(), [])

    def test_a_file_with_no_title_is_reported(self):
        self.write("node-compromise.md", runbook().replace("# Node compromise\n", ""))
        errors = self.errors()
        self.assertTrue(any("has no `# ` title" in error for error in errors), errors)


class TheSteps(Fixture):
    def test_a_step_that_is_neither_a_command_nor_marked_is_reported(self):
        self.write("node-compromise.md", runbook(steps="1. Think about it.\n"))
        self.assertOneError("step 1 is not a command block", "Manual:", "Not yet available:")

    def test_a_block_of_comments_alone_is_not_a_command(self):
        steps = "1. Look.\n\n   ```bash\n   # nothing to run\n   ```\n"
        self.write("node-compromise.md", runbook(steps=steps))
        self.assertOneError("step 1 is not a command block")

    def test_a_marker_inside_a_code_block_does_not_count(self):
        steps = "1. Look.\n\n   ```text\n   Manual: no\n   ```\n"
        self.write("node-compromise.md", runbook(steps=steps))
        self.assertOneError("step 1 is not a command block")

    def test_a_section_with_no_numbered_steps_is_reported(self):
        self.write("node-compromise.md", runbook(steps="Do what seems right.\n"))
        self.assertOneError("has no numbered steps")

    def test_numbers_inside_a_code_block_do_not_start_a_step(self):
        steps = "1. Run it.\n\n   ```bash\n2. not a step\n   " + KILL + "\n   ```\n"
        self.write("node-compromise.md", runbook(steps=steps))
        errors = self.errors()
        self.assertFalse(any("step 2" in error for error in errors), errors)

    def test_a_step_numbered_with_a_parenthesis_or_indented_is_a_step(self):
        for steps in ("1) Think about it.\n", " 1. Think about it.\n", "   1) Think about it.\n"):
            with self.subTest(steps=steps):
                self.write("node-compromise.md", runbook(steps=steps))
                self.assertOneError("step 1 is not a command block")

    def test_a_number_indented_four_spaces_does_not_start_a_step(self):
        steps = "1. Manual: decide.\n\n    2. Think about it.\n"
        self.write("node-compromise.md", runbook(steps=steps))
        self.assertEqual(self.errors(), [])

    def test_a_marker_must_open_a_paragraph_and_say_something(self):
        for steps in ("1. Decide, as the Manual: note says.\n",
                      "1. Not yet available:\n",
                      "1. Decide.\n\n   <!-- Manual: hidden from the reader -->\n"):
            with self.subTest(steps=steps):
                self.write("node-compromise.md", runbook(steps=steps))
                self.assertOneError("step 1 is not a command block")

    def test_a_marker_may_open_a_later_paragraph_or_a_sub_item(self):
        for steps in ("1. Tell them.\n\n   Manual: post in the incident channel.\n",
                      "1. Tell them.\n\n   - Manual: post in the incident channel.\n"):
            with self.subTest(steps=steps):
                self.write("node-compromise.md", runbook(steps=steps))
                self.assertEqual(self.errors(), [])


class TheCommands(Fixture):
    def setUp(self):
        super().setUp()
        source = MAIN_RS + POLICY_RS
        self.commands = cli_commands(source)

    def problems(self, line):
        return check_command(line, self.commands)

    def test_a_correct_command_passes_in_each_spelling(self):
        for line in [
            'tatarusctl kill --dir "$DIR" --tenant t --kind tenant --value t --reason-code r',
            "tatarusctl kill --dir=/d --tenant=t --kind=logical-agent --value=a --reason-code=r "
            "--drill-timing",
            'TENANT=t tatarusctl kill --dir d --tenant="$TENANT" --kind "$KIND" --value v '
            "--reason-code r",
            "tatarusctl kill --dir - --tenant t --kind workload --value=-tool --reason-code r",
            "/opt/tatarus/bin/tatarusctl kill --dir d --tenant t --kind tenant --value t "
            "--reason-code r",
            "tatarusctl kill --dir d --tenant spiffe://t.example/ns/a --kind workload "
            "--value spiffe://t.example/ns/a/sa/b --reason-code node-compromise:2026-12-10",
            "tatarusctl policy verify --bundle b.json",
            "echo tatarusctl kill --nonsense",
        ]:
            with self.subTest(line=line):
                self.assertEqual(self.problems(line), [])

    def test_an_unknown_subcommand_is_reported(self):
        self.assertEqual(self.problems("tatarusctl drain --node n"),
                         ["`tatarusctl` has no subcommand 'drain'"])

    def test_an_unknown_flag_is_reported(self):
        problems = self.problems(
            "tatarusctl kill --dir d --tenant t --kind tenant --value t --reason-code r --force"
        )
        self.assertEqual(problems, ["`tatarusctl kill` has no flag --force"])

    def test_a_selector_kind_the_tool_does_not_have_is_reported(self):
        problems = self.problems("tatarusctl kill --dir d --tenant t --kind node --value n --reason-code r")
        self.assertEqual(len(problems), 1)
        self.assertIn("--kind takes one of tenant, workload, logical-agent, not 'node'", problems[0])

    def test_a_missing_required_flag_is_reported(self):
        problems = self.problems("tatarusctl kill --dir d --tenant t --kind tenant --value t")
        self.assertEqual(problems, ["`tatarusctl kill` needs --reason-code"])

    def test_a_flag_without_its_value_is_reported(self):
        problems = self.problems("tatarusctl kill --dir d --tenant t --kind tenant --value t --reason-code")
        self.assertIn("`tatarusctl kill`: --reason-code needs a value", problems)
        # The next flag is not taken for the value: clap reads it as a flag.
        self.assertEqual(self.problems("tatarusctl kill --dir --tenant t --kind tenant --value t --reason-code r"),
                         ["`tatarusctl kill`: --dir needs a value"])

    def test_a_nested_subcommand_is_required_and_checked(self):
        self.assertEqual(self.problems("tatarusctl policy"), ["`tatarusctl policy` needs a subcommand"])
        self.assertEqual(self.problems("tatarusctl policy publish --x y"),
                         ["`tatarusctl policy` has no subcommand 'publish'"])
        self.assertEqual(self.problems("tatarusctl policy verify"),
                         ["`tatarusctl policy verify` needs --bundle"])

    def test_a_default_value_makes_a_flag_optional(self):
        self.assertFalse(self.commands.subcommands["policy"].subcommands["verify"].flags["as-of-ms"].required)

    def test_a_bad_command_in_a_runbook_is_reported_with_its_file(self):
        steps = "1. Drain.\n\n   ```bash\n   tatarusctl drain --node n\n   ```\n"
        self.write("node-compromise.md", runbook(steps=steps))
        self.assertOneError("docs/runbooks/node-compromise.md", "no subcommand 'drain'")

    def test_a_command_in_the_exit_check_is_checked_too(self):
        check_text = "```bash\ntatarusctl kill --dir d\n```"
        self.write("node-compromise.md", runbook(exit_check=check_text))
        errors = self.errors()
        self.assertTrue(any("needs --tenant" in error for error in errors), errors)

    def test_continued_lines_are_read_as_one_command(self):
        steps = (
            "1. Kill.\n\n   ```bash\n   tatarusctl kill --dir d \\\n"
            "     --tenant t --kind tenant --value t \\\n     --reason-code r\n   ```\n"
        )
        self.write("node-compromise.md", runbook(steps=steps))
        self.assertEqual(self.errors(), [])

    def test_a_value_the_revocation_authority_refuses_is_reported(self):
        good = {"dir": "d", "tenant": "t", "kind": "workload", "value": "w", "owner": "o",
                "reason-code": "r"}
        for flag, value in [
            ("reason-code", "node+compromise"),
            ("owner", "alice smith"),
            ("tenant", "x" * 257),
            ("value", "w;rm"),
        ]:
            with self.subTest(flag=flag, value=value):
                flags = {**good, flag: value}
                line = "tatarusctl kill " + " ".join(
                    f"--{name} {shlex.quote(text)}" for name, text in flags.items()
                )
                problems = self.problems(line)
                self.assertEqual(len(problems), 1, problems)
                self.assertIn(f"--{flag}", problems[0])
                self.assertIn("is not an identifier the revocation authority accepts", problems[0])

    def test_a_watch_value_the_authority_refuses_is_reported(self):
        problems = self.problems("tatarusctl watch --dir d --tenant 'a tenant' --kind tenant --value 'a tenant'")
        self.assertEqual(len(problems), 2, problems)
        for problem in problems:
            self.assertIn("is not an identifier the revocation authority accepts", problem)

    def test_a_cluster_or_node_name_the_authority_refuses_is_reported_on_any_subcommand(self):
        source = MAIN_RS.replace(
            "    /// Policy commands.",
            "    /// Write a checkpoint.\n    RevocationCheckpoint {\n        #[arg(long)]\n        cluster: String,\n    },\n"
            "    /// Verify receipts.\n    ReceiptVerify {\n        #[arg(long)]\n        node: String,\n    },\n"
            "    /// Policy commands.", 1)
        tool = cli_commands(source + POLICY_RS)
        for line in ('tatarusctl revocation-checkpoint --cluster "$CLUSTER"',
                     "tatarusctl revocation-checkpoint --cluster prod-east.1",
                     "tatarusctl receipt-verify --node spiffe://example.org/node/1"):
            self.assertEqual(check_command(line, tool), [], line)
        for line in ("tatarusctl revocation-checkpoint --cluster 'prod east'", "tatarusctl receipt-verify --node=n@1"):
            problems = check_command(line, tool)
            self.assertEqual(len(problems), 1, problems)
            self.assertIn("is not an identifier the revocation authority accepts", problems[0])

    def test_underscores_and_the_other_allowed_punctuation_pass(self):
        line = ("tatarusctl kill --dir d --tenant acme_eu --kind workload "
                "--value spiffe://acme.example/ns/pay-1 --owner oncall:alice_b --reason-code node_compromise")
        self.assertEqual(self.problems(line), [])

    def test_a_value_set_by_a_shell_variable_is_left_to_the_run(self):
        line = 'tatarusctl kill --dir d --tenant="$T" --kind workload --value="w-$N" --reason-code="$R"'
        self.assertEqual(self.problems(line), [])

    def test_a_shell_value_for_an_identifier_must_be_joined_to_its_flag(self):
        # The authority accepts an identifier that starts with -, and clap
        # reads such a value standing alone as a flag: `--value "$X"` breaks
        # on the tool named -x, `--value="$X"` does not.
        for flag, line in [
            ("tenant", 'tatarusctl kill --dir d --tenant "$T" --kind workload --value=w --reason-code=r'),
            ("value", 'tatarusctl watch --dir d --tenant=t --kind workload --value "$W"'),
            ("reason-code", 'tatarusctl kill --dir d --tenant=t --kind workload --value=w --reason-code "$R"'),
            ("owner", 'tatarusctl kill --dir d --tenant=t --kind workload --value=w --reason-code=r --owner "$O"'),
        ]:
            with self.subTest(flag=flag):
                problems = self.problems(line)
                self.assertEqual(len(problems), 1, problems)
                self.assertIn(f'write --{flag}="$', problems[0])

    def test_a_value_that_clap_reads_as_a_flag_is_reported(self):
        problems = self.problems("tatarusctl kill --dir d --tenant t --kind workload --value -abc --reason-code r")
        self.assertEqual(problems, [
            "`tatarusctl kill`: clap reads '-abc' as a flag, not as the value of --value: write --value=-abc"
        ])

    def test_an_empty_value_after_the_equals_sign_is_reported(self):
        # `--reason-code= r` gives clap an empty reason code and a stray `r`.
        problems = self.problems("tatarusctl kill --dir d --tenant t --kind tenant --value t --reason-code= r")
        self.assertIn("`tatarusctl kill`: --reason-code= gives an empty value", problems)
        self.assertIn("`tatarusctl kill`: unexpected argument 'r'", problems)

    def test_a_switch_given_a_value_is_reported(self):
        problems = self.problems(
            "tatarusctl kill --dir d --tenant t --kind tenant --value t --reason-code r --drill-timing=true"
        )
        self.assertEqual(problems, ["`tatarusctl kill`: --drill-timing takes no value"])

    def test_a_flag_given_twice_is_reported(self):
        problems = self.problems(
            "tatarusctl kill --dir d --tenant t --kind tenant --value t --reason-code r --dir e"
        )
        self.assertEqual(problems, ["`tatarusctl kill`: --dir is given twice"])

    def test_a_flag_required_unless_another_is_given_needs_one_of_them(self):
        selector = " --tenant t --kind tenant --value t"
        self.assertEqual(self.problems("tatarusctl watch" + selector),
                         ["`tatarusctl watch` needs --dir or --network-config"])
        self.assertEqual(self.problems("tatarusctl watch --dir d" + selector), [])
        self.assertEqual(self.problems("tatarusctl watch --network-config n.json" + selector), [])

    def test_flags_that_conflict_are_reported(self):
        problems = self.problems("tatarusctl watch --dir d --network-config n.json --tenant t --kind tenant --value t")
        self.assertEqual(problems, ["`tatarusctl watch`: --network-config cannot be used with --dir"])

    def test_a_rule_the_tool_checks_after_parsing_is_checked(self):
        self.assertEqual(self.problems("tatarusctl policy rollback"),
                         ["`tatarusctl policy rollback` needs exactly one of --current or --no-current"])
        self.assertEqual(self.problems("tatarusctl policy rollback --current c --no-current"),
                         ["`tatarusctl policy rollback` needs exactly one of --current or --no-current"])
        self.assertEqual(self.problems("tatarusctl policy rollback --no-current"), [])

    def test_help_and_version_need_nothing_else(self):
        for line in ["tatarusctl --help", "tatarusctl -h", "tatarusctl --version", "tatarusctl -V",
                     "tatarusctl help", "tatarusctl help kill", "tatarusctl kill --help",
                     "tatarusctl policy -h", "tatarusctl policy rollback --help"]:
            with self.subTest(line=line):
                self.assertEqual(self.problems(line), [])
        self.assertEqual(self.problems("tatarusctl drain --help"), ["`tatarusctl` has no subcommand 'drain'"])

    def test_a_tenant_selector_must_name_the_tenant_twice(self):
        self.assertEqual(self.problems('tatarusctl kill --dir d --tenant="$T" --kind tenant --value="${T}" --reason-code r'), [])
        problems = self.problems("tatarusctl kill --dir d --tenant t --kind tenant --value u --reason-code r")
        self.assertEqual(len(problems), 1)
        self.assertIn("same tenant in --tenant and --value", problems[0])

    def test_an_unbalanced_quote_is_reported(self):
        problems = self.problems('tatarusctl kill --dir "d')
        self.assertEqual(len(problems), 1)
        self.assertIn("cannot read the command", problems[0])

    def test_a_command_after_a_separator_or_a_keyword_is_checked(self):
        for line in [
            "cd /srv && tatarusctl drain --node n",
            "true;tatarusctl drain --node n",
            "false || tatarusctl drain --node n",
            "while read -r T X; do tatarusctl drain --node n; done",
            "if tatarusctl drain --node n; then echo stopped; fi",
            "! tatarusctl drain --node n",
        ]:
            with self.subTest(line=line):
                self.assertEqual(self.problems(line), ["`tatarusctl` has no subcommand 'drain'"])

    def test_a_command_run_behind_another_is_checked(self):
        for line in [
            "timeout 15 tatarusctl drain --node n",
            "sudo -u tatarus tatarusctl drain --node n",
            "env RUST_LOG=info tatarusctl drain --node n",
            "nohup /opt/tatarus/bin/tatarusctl drain --node n",
        ]:
            with self.subTest(line=line):
                self.assertEqual(self.problems(line), ["`tatarusctl` has no subcommand 'drain'"])

    def test_every_tatarusctl_command_of_a_line_is_checked(self):
        line = "tatarusctl drain --node n | tatarusctl kill --dir d --tenant t --kind tenant --value u"
        self.assertEqual(self.problems(line), [
            "`tatarusctl` has no subcommand 'drain'",
            "`tatarusctl kill` needs --reason-code",
            "`tatarusctl kill`: a tenant selector names the same tenant in --tenant and --value",
        ])

    def test_a_redirection_and_its_target_are_not_arguments(self):
        kill = "tatarusctl kill --dir d --tenant t --kind tenant --value t --reason-code r"
        for tail in [' 2>&1 | tee k.json', ' >> "$E/kills.jsonl"', ' >"$E/k.json"', " &> log",
                     " &>> log", " >& log", " 2>/dev/null", " < /dev/null", ' > "$E/k.json"; echo done']:
            with self.subTest(tail=tail):
                self.assertEqual(self.problems(kill + tail), [])
        # The shell takes a redirection out wherever it stands.
        self.assertEqual(self.problems(
            "tatarusctl kill > k.json --dir d --tenant t --kind tenant --value t --reason-code > f r"
        ), [])

    def test_the_arguments_after_a_redirection_are_checked(self):
        for tail in [" >> out.jsonl --force", " 2>&1 --force", " &> log --force", " < /dev/null --force"]:
            with self.subTest(tail=tail):
                problems = self.problems(
                    "tatarusctl kill --dir d --tenant t --kind tenant --value t --reason-code r" + tail
                )
                self.assertEqual(problems, ["`tatarusctl kill` has no flag --force"])

    def test_a_redirection_is_not_a_flag_value(self):
        problems = self.problems("tatarusctl kill --dir d --tenant t --kind tenant --value t --reason-code > f")
        self.assertIn("`tatarusctl kill`: --reason-code needs a value", problems)

    def test_other_commands_that_name_the_tool_are_left_alone(self):
        for line in ["grep tatarusctl notes.txt", "which tatarusctl", "ls -l /opt/tatarusctl",
                     "if grep -q tatarusctl notes.txt; then echo found; fi",
                     "pgrep -af 'tatarusctl serve'", "command -v tatarusctl",
                     "timeout 5 grep tatarusctl notes.txt", "sudo -u tatarus grep -c tatarusctl log",
                     'jq . k.json > "$E/tatarusctl-kill.json"']:
            with self.subTest(line=line):
                self.assertEqual(self.problems(line), [])

    def test_tatarusctl_where_the_check_cannot_read_it_is_reported(self):
        # Each of these would run tatarusctl, or could, with nothing checked.
        for line in [
            'echo "$(tatarusctl kill --dir d --force)"',
            "x=$(tatarusctl kill --force)",
            "X=`tatarusctl drain`",
            "echo $(sudo tatarusctl drain)",
            "diff <(tatarusctl drain) expected.txt",
            "(tatarusctl drain --node n)",
            "( tatarusctl drain --node n )",
            "ssh authority-host tatarusctl drain --node n",
            "kubectl exec -n x pod -- tatarusctl drain --node n",
            "cut -f2 list | xargs -n1 tatarusctl drain --value",
            "bash -c 'tatarusctl drain --node n'",
            "f() { tatarusctl drain; }",
            "$ tatarusctl drain --node n",
            "TOOL=tatarusctl",
            "env -S 'tatarusctl drain'",
            "/opt/bin/tatarusctl-old kill --force",
            "echo `tatarusctl drain`",
            "X=tatarusctl grep -c y log",
            "timeout 15 TZ=UTC tatarusctl drain",
        ]:
            with self.subTest(line=line):
                problems = self.problems(line)
                self.assertEqual(len(problems), 1, problems)
                self.assertIn("names tatarusctl where this check cannot read the command", problems[0])

    def test_a_program_named_only_by_a_variable_is_reported(self):
        for line in ['"$TATARUSCTL" kill --force', "${T} kill --force", 'sudo "$T" kill']:
            with self.subTest(line=line):
                problems = self.problems(line)
                self.assertEqual(len(problems), 1, problems)
                self.assertIn("names the program only by a variable", problems[0])
        self.assertEqual(self.problems('"$EVIDENCE_DIR/bin/slsa-verifier" verify-artifact a'), [])
        self.assertEqual(self.problems('"$BIN/tatarusctl" drain'), ["`tatarusctl` has no subcommand 'drain'"])

    def test_the_options_of_a_command_that_runs_another_are_read(self):
        for line in [
            "timeout -k 5 -s KILL 15 tatarusctl drain",
            "timeout --kill-after=5 --signal KILL 15s tatarusctl drain",
            "sudo -u tatarus -g tatarus -- tatarusctl drain",
            "sudo -nu tatarus tatarusctl drain",
            "sudo -E RUST_LOG=info tatarusctl drain",
            "env -i -u HOME PATH=/usr/bin tatarusctl drain",
            "TZ=UTC timeout 15 tatarusctl drain",
            "nice -n 5 tatarusctl drain",
            "stdbuf -oL tatarusctl drain",
            "exec -a authority tatarusctl drain",
            "command tatarusctl drain",
            "time -p tatarusctl drain",
            ">out.json tatarusctl drain",
            "2>/dev/null timeout 15 tatarusctl drain",
        ]:
            with self.subTest(line=line):
                self.assertEqual(self.problems(line), ["`tatarusctl` has no subcommand 'drain'"])

    def test_a_hash_inside_a_word_is_not_a_comment(self):
        problems = self.problems(
            "tatarusctl kill --dir d#1 --tenant t --kind tenant --value t --reason-code r --force"
        )
        self.assertEqual(problems, ["`tatarusctl kill` has no flag --force"])
        self.assertEqual(self.problems(
            "tatarusctl kill --dir d --tenant t --kind tenant --value t --reason-code r # --force"
        ), [])

    def test_a_command_bounded_by_timeout_in_an_exit_check_is_checked(self):
        check_text = (
            "```bash\ntimeout 15 tatarusctl kill --dir d --tenant t --kind node --value v \\\n"
            '  --reason-code r > "$E/out.jsonl"\n'
            'tail -n 1 "$E/out.jsonl" | grep -q \'"status":"revoked"\'\n```'
        )
        self.write("node-compromise.md", runbook(exit_check=check_text))
        errors = self.errors()
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("--kind takes one of", errors[0])

    def test_a_backslash_followed_by_spaces_is_reported(self):
        # Bash ends the command there and runs the next line on its own.
        steps = (
            "1. Kill.\n\n   ```bash\n   tatarusctl kill --dir d --tenant t --kind tenant \\ \n"
            "     --value t --reason-code r\n   ```\n"
        )
        self.write("node-compromise.md", runbook(steps=steps))
        errors = self.errors()
        self.assertIn("ends in a backslash followed by spaces", errors[0])
        self.assertTrue(any("needs --value" in error for error in errors), errors)

    def test_a_here_document_body_is_data(self):
        steps = (
            "1. Note it.\n\n   ```bash\n   cat > note.txt <<'EOF'\n   the operator's note\n"
            "   EOF\n   " + KILL.replace("\n", "\n   ") + "\n   ```\n"
        )
        self.write("node-compromise.md", runbook(steps=steps))
        self.assertEqual(self.errors(), [])

    def test_a_here_document_with_a_dash_ends_at_a_tab_indented_marker(self):
        steps = "1. Note it.\n\n   ```bash\n   cat > note.txt <<-EOF\n   \tthe operator's note\n   \tEOF\n   tatarusctl drain\n   ```\n"
        self.write("node-compromise.md", runbook(steps=steps))
        self.assertOneError("has no subcommand 'drain'")

    def test_a_continued_line_is_joined_as_bash_joins_it(self):
        # Bash adds no space where it removes the backslash and the newline.
        steps = "1. Run it.\n\n   ```bash\n   tatarusctl drain\\\n   --node n\n   ```\n"
        self.write("node-compromise.md", runbook(steps=steps))
        self.assertOneError("has no subcommand 'drain--node'")

    def test_tatarusctl_in_a_here_document_is_reported(self):
        steps = (
            "1. Run it there.\n\n   ```bash\n   ssh authority-host bash <<'EOF'\n"
            "   tatarusctl drain --node n\n   EOF\n   ```\n"
        )
        self.write("node-compromise.md", runbook(steps=steps))
        self.assertOneError("names tatarusctl in a here-document")

    def test_a_here_document_that_is_never_closed_is_reported(self):
        steps = "1. Note it.\n\n   ```bash\n   cat > note.txt <<EOF\n   tail\n   ```\n"
        self.write("node-compromise.md", runbook(steps=steps))
        self.assertOneError("never closed by 'EOF'")

    def test_a_console_block_reads_only_the_lines_after_a_prompt(self):
        steps = (
            "1. Kill.\n\n   ```console\n   $ " + KILL.replace("\n", "\n   ") + "\n"
            "   {\"sequence\":3}\n   Error: it's output, not a command\n"
            "   $ tatarusctl drain --node n\n   ```\n"
        )
        self.write("node-compromise.md", runbook(steps=steps))
        self.assertOneError("has no subcommand 'drain'")

    def test_a_console_block_of_output_alone_is_not_a_command(self):
        steps = "1. Expect this.\n\n   ```console\n   Error: journal already in use\n   ```\n"
        self.write("node-compromise.md", runbook(steps=steps))
        self.assertOneError("step 1 is not a command block")

    def test_a_block_that_is_not_a_shell_block_may_not_name_the_tool(self):
        for fence in ("```text", "```"):
            with self.subTest(fence=fence):
                steps = f"1. Run this.\n\n   {fence}\n   tatarusctl drain --node n\n   ```\n\n" + (
                    "   ```bash\n   " + KILL.replace("\n", "\n   ") + "\n   ```\n"
                )
                self.write("node-compromise.md", runbook(steps=steps))
                self.assertOneError("block names tatarusctl: write a command in a bash block")


class TheClapSource(Fixture):
    """A setting in the tool's source that the check does not read fails it."""

    def assertUnread(self, old, new, *fragments):
        source = MAIN_RS.replace(old, new, 1)
        self.assertNotEqual(source, MAIN_RS, "the replacement did not apply")
        (self.root / "crates" / "tatarusctl" / "src" / "main.rs").write_text(source, encoding="utf-8")
        self.assertOneError("cannot read what the runbooks are checked against", *fragments)

    def test_an_arg_setting_the_check_does_not_model_fails_it(self):
        for setting in ("short", "requires = \"owner\"", "num_args = 2", "action = ArgAction::Count",
                        "env = \"TATARUS_DIR\"", "group = \"where\"", "allow_hyphen_values = true",
                        "conflicts_with_all = [\"owner\"]", "required_if_eq(\"kind\", \"tenant\")"):
            with self.subTest(setting=setting):
                key = setting.split(" ")[0].split("(")[0]
                self.assertUnread("        #[arg(long)]\n        dir: PathBuf,",
                                  f"        #[arg(long, {setting})]\n        dir: PathBuf,",
                                  f"clap setting {key!r}")

    def test_a_field_with_no_long_flag_fails_it(self):
        self.assertUnread("        #[arg(long)]\n        dir: PathBuf,", "        dir: PathBuf,",
                          "positional argument")

    def read(self, old, new):
        source = MAIN_RS.replace(old, new, 1)
        self.assertNotEqual(source, MAIN_RS, "the replacement did not apply")
        return cli_commands(source + POLICY_RS)

    def test_an_attribute_rustfmt_wraps_over_several_lines_is_read_whole(self):
        tool = self.read(
            '        #[arg(long, required_unless_present = "network_config")]\n        dir: Option<PathBuf>,',
            '        #[arg(\n            long,\n            required_unless_present = "network_config",\n'
            '        )]\n        dir: Option<PathBuf>,',
        )
        dir_flag = tool.subcommands["watch"].flags["dir"]
        self.assertEqual((dir_flag.required, dir_flag.unless), (True, "network-config"))
        tool = self.read("        #[command(flatten)]\n        selector: SelectorArgs,\n        #[arg(long)]\n        owner",
                         "        #[command(\n            flatten\n        )]\n        selector: SelectorArgs,\n"
                         "        #[arg(long)]\n        owner")
        self.assertIn("tenant", tool.subcommands["kill"].flags)
        tool = self.read("#[derive(Parser)]\n#[command(about, version)]\nstruct Args {",
                         "#[derive(Parser)]\n#[command(\n    about,\n    version,\n)]\nstruct Args {")
        self.assertTrue(tool.version)

    def test_an_attribute_that_never_closes_fails_it(self):
        self.assertUnread("        #[arg(long)]\n        dir: PathBuf,",
                          "        #[arg(long,\n        dir: PathBuf,",
                          "cannot read the attribute")
        self.assertUnread("#[derive(Parser)]\n#[command(about, version)]\nstruct Args {",
                          "#[derive(Parser)]\n    about, version)]\nstruct Args {",
                          "cannot read the attribute")

    def test_braces_and_attributes_in_comments_and_strings_are_not_code(self):
        tool = self.read(
            "    /// Submit a kill.\n    Kill {",
            '    /// Submit a kill: prints {"sequence": n\n    Kill {',
        )
        self.assertIn("watch", tool.subcommands)
        tool = self.read(
            "        #[arg(long)]\n        owner: Option<String>,",
            '        #[arg(long, help = "who owns it } until {")]\n        owner: Option<String>,\n'
            '        // #[arg(long, short)]\n        /* } */',
        )
        self.assertFalse(tool.subcommands["kill"].flags["owner"].required)
        self.assertIn("watch", tool.subcommands)
        tool = self.read("        #[arg(long)]\n        drill_timing: bool,",
                         "        #[arg(long)] // timed\n        drill_timing: bool, // a switch")
        self.assertFalse(tool.subcommands["kill"].flags["drill-timing"].takes_value)

    def test_an_optional_or_repeated_subcommand_or_flatten_fails_it(self):
        self.assertUnread("        #[command(flatten)]\n        selector: SelectorArgs,\n        #[arg(long)]\n        owner",
                          "        #[command(flatten)]\n        selector: Option<SelectorArgs>,\n        #[arg(long)]\n        owner",
                          "optional or repeated flatten")
        self.assertUnread("    #[command(subcommand)]\n    command: Command,",
                          "    #[command(subcommand)]\n    command: Option<Command>,",
                          "optional or repeated subcommand")

    def test_the_parser_must_be_one_struct(self):
        self.assertUnread("#[derive(Parser)]\n", "", "0 definitions in the command-line source derive clap's Parser")
        self.assertUnread("#[derive(Subcommand)]\nenum Command {", "#[derive(Parser)]\nenum Command {",
                          "2 definitions")

    def test_a_field_over_several_lines_fails_it(self):
        self.assertUnread("        reason_code: String,", "        reason_code:\n            String,",
                          "cannot read the line")

    def test_a_renamed_or_hidden_subcommand_or_choice_fails_it(self):
        for old, new in [
            ("    Kill {", '    #[command(name = "revoke")]\n    Kill {'),
            ("    Tenant,", '    #[value(name = "whole-tenant")]\n    Tenant,'),
            ("#[derive(Subcommand)]\nenum Command {", '#[derive(Subcommand)]\n#[command(rename_all = "snake_case")]\nenum Command {'),
            ("#[derive(Clone, clap::Args)]", "#[derive(Clone, clap::Args)]\n#[group(required = true)]"),
        ]:
            with self.subTest(new=new):
                self.assertUnread(old, new, "this check does not read")

    def test_a_field_attribute_other_than_arg_fails_it(self):
        for attribute in ("#[clap(long)]", "#[command(long)]", "#[value(long)]"):
            with self.subTest(attribute=attribute):
                self.assertUnread("        #[arg(long)]\n        dir: PathBuf,", f"        {attribute}\n        dir: PathBuf,",
                                  f"has {attribute}, which this check does not read")

    def test_a_choice_that_is_not_a_unit_variant_fails_it(self):
        self.assertUnread("    Tenant,\n", "    Tenant { id: u8 },\n", "not a list of unit variants")

    def test_text_after_a_variant_fails_it(self):
        self.assertUnread("    },\n    /// Watch the kill list.", "    }, Extra,\n    /// Watch the kill list.",
                          "after the variant Kill")

    def test_a_brace_that_never_closes_fails_it(self):
        self.assertUnread("    LogicalAgent,\n}\n", "    LogicalAgent,\n", "never closed")

    def test_a_tuple_variant_fails_it(self):
        self.assertUnread("    Kill {", "    Show(ShowArgs),\n    Kill {", "cannot read the line")

    def test_an_option_of_the_parsed_struct_fails_it(self):
        self.assertUnread("    #[command(subcommand)]\n    command: Command,",
                          "    #[arg(long)]\n    config: PathBuf,\n    #[command(subcommand)]\n    command: Command,",
                          "top-level options ['config']")

    def test_a_setting_of_the_parsed_struct_the_check_does_not_read_fails_it(self):
        for setting in ("propagate_version = true", "subcommand_required = false",
                        "args_conflicts_with_subcommands = true", "allow_external_subcommands = true"):
            with self.subTest(setting=setting):
                self.assertUnread("#[command(about, version)]", f"#[command(about, version, {setting})]",
                                  "#[command(about, version, " + setting.split(" ")[0])

    def test_the_parsed_struct_may_carry_its_about_author_and_version(self):
        tool = self.read("#[command(about, version)]", '#[command(about, long_about = None, author, version = "1")]')
        self.assertTrue(tool.version)
        self.assertEqual(check_command("tatarusctl -V", tool), [])

    def test_version_is_taken_only_when_the_tool_declares_it(self):
        tool = self.read("#[command(about, version)]", "#[command(about)]")
        self.assertFalse(tool.version)
        self.assertEqual(check_command("tatarusctl --version", tool), ["`tatarusctl` needs a subcommand"])
        self.assertEqual(check_command("tatarusctl kill --version", tool)[0], "`tatarusctl kill` has no flag --version")

    def test_a_definition_given_twice_fails_it(self):
        self.assertUnread("#[derive(Clone, ValueEnum)]", "enum SelectorKind {\n    Other,\n}\n\n#[derive(Clone, ValueEnum)]",
                          "defined 2 times")

    def test_a_flag_named_twice_fails_it(self):
        self.assertUnread("        #[arg(long)]\n        reason_code: String,",
                          "        #[arg(long)]\n        reason_code: String,\n        #[arg(long = \"dir\")]\n        other_dir: PathBuf,",
                          "defines --dir twice")

    def test_a_constraint_on_a_flag_the_subcommand_lacks_fails_it(self):
        self.assertUnread('conflicts_with = "dir"', 'conflicts_with = "directory"', "names 'directory'")

    def test_a_list_flag_may_be_given_more_than_once_and_is_not_required(self):
        source = MAIN_RS.replace("        #[arg(long)]\n        drill_timing: bool,",
                                 "        #[arg(long)]\n        drill_timing: bool,\n        #[arg(long)]\n        label: Vec<String>,", 1)
        commands = cli_commands(source + POLICY_RS)
        kill = "tatarusctl kill --dir d --tenant t --kind tenant --value t --reason-code r"
        self.assertEqual(check_command(kill, commands), [])
        self.assertEqual(check_command(kill + " --label a --label b", commands), [])
        self.assertTrue(commands.subcommands["kill"].flags["label"].multiple)


QUOTING = (
    "1. Check that the kills fit. A journal holds at most\n"
    "   10,000 entries; this runbook leaves at least 2,000 entries free, the\n"
    "   size of the operator reserve, and a spool can name up to 100,000 receipts.\n\n"
    "   ```bash\n"
    "   echo \"free: $(( 10000 - $(jq '.sequence' head.json) - 1 ))\"\n"
    "   ```\n\n"
    "   The line must print at least 2000. If it is below 2,000, stop. An\n"
    "   empty journal means none are in use, so 10,000 less the lines stay free.\n"
    "   A heartbeat that arrives more than\n"
    "   500 ms late is refused.\n"
)


class TheQuotedNumbers(Fixture):
    """Numbers a runbook quotes from the code must be the code's."""

    def setUp(self):
        super().setUp()
        self.source = self.root / "crates" / "tatarus-revocation-state" / "src"
        self.source.mkdir(parents=True)
        self.limits(entries="10_000", reserve="2_000", receipts="100_000")
        self.write("node-compromise.md", runbook(steps=QUOTING))

    def limits(self, entries, reserve, receipts, skew="500"):
        (self.source / "revocation.rs").write_text(
            f"pub const MAX_ENTRIES: usize = {entries};\n"
            f"pub const DEFAULT_OPERATOR_RESERVE: usize = {reserve};\n"
            f"const MAX_CLOCK_SKEW_MS: u64 = {skew};\n",
            encoding="utf-8",
        )
        (self.source / "receipt.rs").write_text(
            f"pub const MAX_RECEIPTS: usize = {receipts};\n", encoding="utf-8"
        )

    def test_numbers_the_code_sets_pass_even_when_a_quote_wraps(self):
        self.assertEqual(self.errors(), [])

    def test_a_capacity_changed_in_the_code_is_reported_in_prose_and_formula(self):
        self.limits(entries="20_000", reserve="2_000", receipts="100_000")
        errors = self.errors()
        self.assertEqual(len(errors), 3, errors)
        for error in errors:
            self.assertIn("node-compromise.md: quotes", error)
            self.assertIn("MAX_ENTRIES", error)
            self.assertIn("sets it to 20000", error)

    def test_the_reserve_and_the_spool_limit_are_checked(self):
        self.limits(entries="10_000", reserve="1_000", receipts="50_000")
        errors = self.errors()
        self.assertEqual(len(errors), 4, errors)
        self.assertIn("quotes 2,000 for DEFAULT_OPERATOR_RESERVE, but", "\n".join(errors))
        self.assertEqual(sum("DEFAULT_OPERATOR_RESERVE" in error for error in errors), 3)
        self.assertEqual(sum("MAX_RECEIPTS" in error for error in errors), 1)

    def test_a_skew_bound_changed_in_the_code_is_reported(self):
        self.limits(entries="10_000", reserve="2_000", receipts="100_000", skew="400")
        self.assertOneError("quotes 500 for MAX_CLOCK_SKEW_MS", "sets it to 400")

    def test_a_constant_that_cannot_be_read_fails_closed(self):
        (self.source / "revocation.rs").unlink()
        errors = self.errors()
        self.assertEqual(len(errors), 7, errors)
        self.assertTrue(all("does not define once" in error for error in errors), errors)

    def test_a_constant_defined_twice_fails_closed(self):
        (self.source / "receipt.rs").write_text(
            "pub const MAX_RECEIPTS: usize = 100_000;\nconst MAX_RECEIPTS: usize = 5;\n",
            encoding="utf-8",
        )
        self.assertOneError("quotes 100,000 for MAX_RECEIPTS", "does not define once")

    def test_a_runbook_that_quotes_no_number_needs_no_constant(self):
        (self.source / "revocation.rs").unlink()
        (self.source / "receipt.rs").unlink()
        self.write("node-compromise.md", runbook())
        self.assertEqual(self.errors(), [])


class TheIndex(Fixture):
    def test_a_runbook_the_index_does_not_link_is_reported(self):
        self.write("README.md", "- [Node compromise](node-compromise.md)\n")
        self.assertOneError("README.md: does not link clock-fault.md")

    def test_a_missing_index_is_reported(self):
        (self.folder / "README.md").unlink()
        self.assertOneError("README.md: missing")

    def test_the_command_line_reports_problems_and_fails(self):
        (self.folder / "README.md").unlink()
        self.assertEqual(quiet(main, ["check_runbooks.py", str(self.root)]), 1)
        self.assertEqual(quiet(main, ["check_runbooks.py", "a", "b"]), 2)

    def test_a_bad_command_in_the_index_is_reported(self):
        self.write("README.md", "- [Node compromise](node-compromise.md)\n- [Clock fault](clock-fault.md)\n\n"
                                "```bash\ntatarusctl drain --node n\n```\n")
        self.assertOneError("README.md: `tatarusctl` has no subcommand 'drain'")

    def test_a_number_the_index_quotes_from_the_code_is_checked(self):
        self.write("README.md", "- [Node compromise](node-compromise.md)\n- [Clock fault](clock-fault.md)\n\n"
                                "A journal holds at most 10,000 entries.\n")
        self.assertOneError("README.md: quotes 10,000 for MAX_ENTRIES")


INDEX_TABLE = (
    "| Runbook | Owner | Target | Requirements |\n"
    "|---|---|---|---|\n"
    "| [Node compromise](node-compromise.md) | Platform security on-call | Contained in 5 minutes | `OPS-048` |\n"
    "| [Clock fault](clock-fault.md) | Platform on-call | Node drained in 5 minutes | `OPS-080` |\n"
)


class TheIndexTable(Fixture):
    """The index's table repeats each row's owner and target, and must not drift from the specification."""

    def test_a_table_that_matches_passes(self):
        self.write("README.md", INDEX_TABLE)
        self.assertEqual(self.errors(), [])

    def test_a_cell_may_be_spaced_differently(self):
        self.write("README.md", INDEX_TABLE.replace("| Node drained in 5 minutes |", "|  Node drained  in 5 minutes |"))
        self.assertEqual(self.errors(), [])

    def test_a_shortened_target_is_reported(self):
        self.write("README.md", INDEX_TABLE.replace("Node drained in 5 minutes", "Drained in 5 minutes"))
        self.assertOneError("README.md", "'Clock fault' the target 'Drained in 5 minutes'", "Node drained in 5 minutes")

    def test_another_owner_is_reported(self):
        self.write("README.md", INDEX_TABLE.replace("| Platform on-call |", "| Security operations |"))
        self.assertOneError("README.md", "'Clock fault' the owner 'Security operations'")

    def test_a_row_the_specification_lacks_is_reported(self):
        self.write("README.md", INDEX_TABLE + "| [Clock drift](clock-fault.md) | Platform on-call | Soon | - |\n")
        self.assertOneError("README.md", "'Clock drift', which is not a row")

    def test_a_missing_row_is_reported(self):
        table = "\n".join(line for line in INDEX_TABLE.splitlines() if "Node compromise" not in line)
        self.write("README.md", table + "\n\n[Node compromise](node-compromise.md)\n")
        self.assertOneError("README.md", "no row for 'Node compromise'")

    def test_a_row_linking_another_file_is_reported(self):
        self.write("README.md", INDEX_TABLE.replace("[Clock fault](clock-fault.md)", "[Clock fault](node-compromise.md)")
                   + "\n[c](clock-fault.md)\n")
        self.assertOneError("README.md", "links 'Clock fault' to node-compromise.md")

    def test_the_table_ends_at_its_first_line_that_is_not_a_row(self):
        # A later table in the index, such as a glossary, holds no runbook rows.
        self.write("README.md", INDEX_TABLE + "\nTerms used above:\n\n"
                                "| Term | Meaning |\n|---|---|\n| Kill | A signed entry |\n")
        self.assertEqual(self.errors(), [])

    def test_an_index_with_no_such_table_has_nothing_to_compare(self):
        self.write("README.md", "| Term | Meaning |\n|---|---|\n| Kill | A signed entry |\n\n"
                                "- [Node compromise](node-compromise.md)\n- [Clock fault](clock-fault.md)\n")
        self.assertEqual(self.errors(), [])


class TheFences(Fixture):
    """Every reader of fenced blocks uses one rule, Markdown's."""

    BAD = "tatarusctl drain --node n"

    def steps_with(self, block):
        return "1. Run it.\n\n" + textwrap.indent(block, "   ") + "\n"

    def test_the_first_word_of_the_info_string_is_the_language(self):
        self.write("node-compromise.md", runbook(steps=self.steps_with(f"```bash title=probe\n{self.BAD}\n```")))
        self.assertOneError("has no subcommand 'drain'")

    def test_a_tilde_fence_holds_a_block(self):
        self.write("node-compromise.md", runbook(steps=self.steps_with(f"~~~bash\n{self.BAD}\n~~~")))
        self.assertOneError("has no subcommand 'drain'")

    def test_an_sh_block_is_checked(self):
        self.write("node-compromise.md", runbook(steps=self.steps_with(f"```sh\n{self.BAD}\n```")))
        self.assertOneError("has no subcommand 'drain'")

    def test_a_longer_fence_holds_a_shorter_one(self):
        block = f"````markdown\n```bash\n{self.BAD}\n```\n````"
        self.write("node-compromise.md", runbook(steps="1. Manual: read this.\n\n" + textwrap.indent(block, "   ") + "\n"))
        self.assertOneError("a markdown block names tatarusctl")

    def test_a_fence_of_the_other_character_does_not_close_a_block(self):
        self.write("node-compromise.md", runbook(steps=self.steps_with(f"```bash\n~~~\n{self.BAD}\n```")))
        self.assertOneError("has no subcommand 'drain'")

    def test_a_fence_with_text_after_it_does_not_close_a_block(self):
        self.write("node-compromise.md", runbook(steps=self.steps_with(f"```bash\n``` still code\n{self.BAD}\n```")))
        errors = self.errors()
        self.assertTrue(any("has no subcommand 'drain'" in error for error in errors), errors)

    def test_a_backtick_in_the_info_string_makes_no_fence(self):
        # Markdown shows "``` a`b" as text, so the bash block after it is code.
        steps = f"1. Manual: read this.\n\n   ``` not`a`fence\n\n2. Run it.\n\n   ```bash\n   {self.BAD}\n   ```\n"
        self.write("node-compromise.md", runbook(steps=steps))
        self.assertOneError("has no subcommand 'drain'")


class Names(unittest.TestCase):
    def test_slug(self):
        self.assertEqual(
            slug("Release-pipeline compromise, upstream or own"),
            "release-pipeline-compromise-upstream-or-own",
        )
        self.assertEqual(slug("Deep-path outage"), "deep-path-outage")

    def test_kebab(self):
        self.assertEqual(kebab("InitKey"), "init-key")
        self.assertEqual(kebab("LogicalAgent"), "logical-agent")
        self.assertEqual(kebab("reason_code"), "reason-code")
        self.assertEqual(kebab("dir"), "dir")


if __name__ == "__main__":
    unittest.main()
