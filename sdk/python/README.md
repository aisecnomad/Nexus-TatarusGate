# Skill activation for Python hook and middleware hosts

## Managed admission

Use `tatarusgate_hooks.admission` with Python 3.12 on POSIX and the
`cryptography` version pinned in `reference/requirements.txt`. This profile
adds publisher and scan verification to the snapshot loader.

1. Provision an isolated review worker with a read-only installation of
   [SkillSpector](https://github.com/NVIDIA/SkillSpector) 2.13.8 at
   `/usr/local/bin/skillspector`. Pin its image and deny network, repository
   execution and credentials. Bound the worker's memory, CPU and scratch
   volume. Its static scan uses `--no-llm --fail-on-incomplete`. A different
   path can be supplied through a trusted wrapper around `admission.skillspector`.
2. Resolve the publisher public key from administrator configuration. Call
   `admission.prepare(tenant, name, publisher, anchor_pem, directory_fd, signature)`
   with the detached [OpenSSF Model Signing](https://github.com/sigstore/model-transparency)
   bundle. This profile accepts the v1 file manifest, SHA-256, one P-256 key
   and the exact signed directory name. It refuses unsigned extra files even
   if the signer normally ignores them. The Registry directory digest is
   SHA-256 of the compact ASCII JSON array of sorted path and lowercase
   digest pairs. This also binds renames.
3. The scanner sees the exact verified snapshot. The worker accepts a
   single successful SARIF 2.1.0 invocation with complete coverage and no
   findings. An alternate trusted scanner adapter must hash every input in
   `artifacts` using relative path URIs and `sha-256`. Configure its exact
   `(name, version)` and supply a runner taking the immutable file map.
   Never pass a report provided by a checkout as the runner's result.
4. Keep the returned evidence in protected storage. Display the exact name,
   description, dependencies and files to independent reviewers. Pin or block
   outbound references. Publish the returned `Review` only after approval in
   the tenant's signed Registry. A candidate cannot grant its own approval.
5. At startup and each reload, the trusted host must authenticate the tenant,
   verify the current signed Registry and obtain its **complete** nonempty
   map of approved reviews and current publisher anchors. Call
   `admission.start_session(tenant, approved, anchors, sources, rule_sources, record, start)`.
   Map each name in `sources` to its directory descriptor and stored evidence.
   The receipt sink must durably commit and return true. Mint only in `start`
   and consume the two immutable mappings it receives. A per-skill receipt
   attests to that read only. A failed rule can still prevent the session.
   Monitor denied activations, unavailable scanners and missing receipts.
   Roll back by restoring a previously approved, still valid plan and
   rechecking it. Keep sessions blocked if verification is unavailable.

The fixture under `tests/fixtures/approved_skill` was signed and verified
using model-signing 1.1.1. Only its public key, sample content and detached
bundle are included. The tests run without the signing or scanning tools.
For deployment qualification, run the real review worker on that fixture
and repeat after editing one byte. Confirm a single receipt and mint on
success and zero mints on failure. Also qualify native auto-loading and
reload behavior separately. The SDK cannot observe files opened outside it.

## Previously approved pin maps

The lower-level `tatarusgate_hooks.skills.start_session(skills, start)`
accepts already authenticated pins on Python 3.12+ on POSIX.
The host supplies one open directory descriptor and a complete, previously approved
mapping of relative file names to lowercase SHA-256 digests for each skill.
Obtain these pins and the startup skill list through the host's authenticated
configuration. A manifest from the checkout being inspected cannot authorize it.

Only the callback obtains the verified package bytes. Mint the session transaction
inside that callback and load skills from the supplied snapshots. Repeat the check
on reload. An activation exception must prevent minting or using the replacement.
The root descriptor anchors lookups. Run the loader unprivileged against an
untrusted checkout on a filesystem which disallows device access.

This lower-level function performs only byte verification. Do not expose it
as an alternative entry point in a managed host. Hosts that re-open a path
after verification lose the byte binding.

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
