# Skill activation for Python hook and middleware hosts

Call `tatarusgate_hooks.skills.start_session(skills, start)` on Python 3.12+ on POSIX.
The host supplies one open directory descriptor and a complete, previously approved
mapping of relative file names to lowercase SHA-256 digests for each skill.
Obtain these pins and the startup skill list through the host's authenticated
configuration. A manifest from the checkout being inspected cannot authorize it.

Only the callback obtains the verified package bytes. Mint the session transaction
inside that callback and load skills from the supplied snapshots. Repeat the check
on reload. An activation exception must prevent minting or using the replacement.
The root descriptor anchors lookups. Run the loader unprivileged against an
untrusted checkout on a filesystem which disallows device access.

This increment covers byte verification at startup. Publisher approval, scanning,
Registry ingestion and the native agents' own file-loading paths need separate
integration. Hosts that re-open a path after verification lose the byte binding.

Run `PYTHONPATH=sdk/python python3 -m unittest discover -s sdk/python/tests` from
the repository root.

## Workstation rule files

For a host that loads AGENTS.md, CLAUDE.md or editor rule files, display
`rules.prepare_rule(source).content` during review and bind both returned
SHA-256 pins to the approved path in trusted configuration. The source pin
detects any byte change. The second pin binds what the user saw and what the
agent receives. The review helper computes pins and grants no approval.

At startup, call
`rules.start_session_with_rules(skills, rule_sources, start)` from
`tatarusgate_hooks`. Each entry in `rule_sources` maps a relative path to
`(root_directory_fd, approved_rule_pins)`. The callback receives the skill
snapshots and an immutable mapping of rule paths to normalized UTF-8 bytes.
Load those bytes directly and repeat verification on reload. A failed rule or
skill prevents the callback. Both share the session byte budget.

This SDK profile uses NFC and LF line endings. It accepts ordinary text in
right-to-left scripts, tabs and newlines. It refuses non-printing characters,
Unicode 15.1 default-ignorable code points, invalid UTF-8, lone carriage
returns and runs of more than 30 consecutive nonzero combining classes after
canonical decomposition.
Keep both hashes when upgrading the reviewer or host. A difference in
normalization then requires fresh review.

The trusted host must supply the complete effective rule list and disable the
agent's independent file discovery or reload. Keep rule files and host
configuration read-only to the agent using OS controls. A client that opens
other files itself remains outside this check.
