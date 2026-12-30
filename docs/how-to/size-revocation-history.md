# Size a retained revocation history

The default authority and subscribers keep at most 10,000 signed entries. Every
entry remains in the journal, including superseded session cutoffs. No command
in this procedure deletes a kill, resets a cursor or replaces a journal.

An authority that will run the production RC-6 campaign needs room for 43,200
new commits, plus existing history, emergency operator kills and normal intake.
Decide that capacity before freezing the candidate. For an otherwise empty
history, this explicit plan holds the campaign and 2,000 additional entries:

```json
{"max_entries":45200,"reserved_bytes":370278400}
```

Each retained entry reserves 8,192 bytes. A plan must reserve at least that
amount per entry and no more than 536,870,912 bytes (512 MiB) per history. The
encoded signed entry, including its newline, is itself limited to 8 KiB; kill
identifiers have separate length limits. The reservation accounts conservatively
for the retained record, selector and index copies. It is a capacity-planning
reservation, not a measurement of total process RSS: allow separately for TLS,
connections, other services and allocator overhead. Multiple replicas or the
CLI's independent push and pull views each hold their own history.

Save the plan as an owner-controlled JSON file. Use the same plan for the
existing journal, all its consumers, restart and repair:

- Add `--journal-budget /run/tatarus/config/revocation-budget.json` to
  `tatarusctl serve`, `watch`, `revocation-checkpoint` and `repair-journal`.
- Add `--revocation-journal-budget /run/tatarus/config/revocation-budget.json`
  to `tatarus-extproc-server`.
- Add the object as `revocation.journal_budget` in the Token Service's JSON
  configuration.

Omitting a plan preserves the default 10,000-entry limit. The CLI authority
continues to reserve 2,000 entries from automated intake, and retains the
1,000-entry effective automated quota per tenant. The library's
`AuthorityCapacity::with_budget` accepts explicit quotas when a deployment
requires another reviewed split. Operator-origin drills may use the complete
journal; their planned emergency allowance must therefore be additional to the
drill count. Existing history and concurrent intake consume capacity too.

A consumer with a smaller plan refuses new entries at its boundary and loses
freshness; it never discards earlier kills to fit. Reducing a plan below existing
history refuses startup or repair. Restore the previous sufficient plan instead
of starting a new journal. Replay still verifies every signature, predecessor,
sequence and independently retained checkpoint. A larger reservation grants no
new revocation or minting authority.

Monitor remaining operator and automated slots throughout the campaign. The
finite limit still exists: this is an explicit resource plan for retained
history, not indefinite retention. The 43,200-entry test uses one bulk-written
signed fixture, then exercises full authority replay, subscriber verification
and another restart. It establishes those boundaries and continuity, not a
30-day deployment result or a storage-throughput measurement.
