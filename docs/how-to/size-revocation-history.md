# Size a retained revocation history

The default authority and subscribers keep at most 63,200 signed entries. Every
entry remains in the journal, including superseded session cutoffs. No command
in this procedure deletes a kill, resets a cursor or replaces a journal.

An authority that will run the production RC-6 campaign needs room for 43,200
new commits, plus existing history, emergency operator kills and normal intake.
Decide that capacity before freezing the candidate. For an otherwise empty
history, this explicit plan holds the campaign, the 8,000-entry automated pool
and the 2,000-entry emergency reserve. The default leaves another 10,000
slots. The CLI accepts 10,000 through 65,536 entries.

```json
{"max_entries":53200,"reserved_bytes":435814400}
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

Omitting a plan preserves the default 63,200-entry limit. The CLI authority
caps automated intake at 8,000 physical entries and retains the 1,000-entry
effective automated quota per tenant. Operator drills must leave the 2,000
emergency slots available. Existing history and concurrent intake also consume
capacity. Check available drill slots before scheduling the campaign.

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
