# Size a retained revocation history

The default authority and subscribers retain up to 63,200 signed entries.
Every entry stays in the journal, including superseded session cutoffs.
The default accommodates 10,000 prior entries, 43,200 minute drills for the
production RC-6 campaign, 8,000 automated entries and 2,000 emergency kills.

Allow for existing history and concurrent intake before freezing a candidate.
A larger plan can reserve up to 65,536 entries. This example reserves room
for 64,000 entries at 8 KiB each.

```json
{"max_entries":64000,"reserved_bytes":524288000}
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

The CLI authority accepts plans from 10,000 through 65,536 entries. It keeps
the 8,000-entry automated pool and the effective 1,000-entry per-tenant cap.
Drills must leave 2,000 emergency slots and the unused automated pool free.
A 10,000-entry plan therefore leaves no initial drill capacity. A real
operator kill can use emergency space. The library's
`AuthorityCapacity::with_budget` supports separately reviewed custom quotas.

A consumer with a smaller plan refuses new entries at its boundary and loses
freshness; it never discards earlier kills to fit. Reducing a plan below existing
history refuses startup or repair. Restore the previous sufficient plan instead
of starting a new journal. Replay still verifies every signature, predecessor,
sequence and independently retained checkpoint. A larger reservation grants no
new revocation or minting authority.

Run the [capacity preflight](collect-revocation-evidence.md) against the
running authority before scheduling drills. The authority compares the
requested entry limit with its configured limit before replaying the journal.
A mismatched plan cannot produce a free-slot report.

Monitor remaining operator and automated slots throughout the campaign. The
finite limit still exists: this is an explicit resource plan for retained
history, not indefinite retention. The 43,200-entry test uses one bulk-written
signed fixture, then exercises full authority replay, subscriber verification
and another restart. It establishes those boundaries and continuity, not a
30-day deployment result or a storage-throughput measurement.
