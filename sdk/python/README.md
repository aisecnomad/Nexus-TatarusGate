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
