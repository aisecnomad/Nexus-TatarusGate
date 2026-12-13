import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { canonicalize } from "../src/canonical.ts";

// Independent arithmetic and canonical equality for the fixed refund fixture.
// The Rust consumer signs these same clauses with the actual owner ceremony.
test("an owner-authorized refund is bounded even with trusted arguments", () => {
  const fixture = JSON.parse(readFileSync(new URL("../vectors/task-grants.json", import.meta.url), "utf8"));
  const [orders, recipient, amount] = fixture.clauses;
  const limit = amount.bound.max_minor_units;
  const spent: { at: number; units: number }[] = [];
  for (const proposal of fixture.proposals) {
    const { arguments: args, at_ms: at, id } = proposal;
    const previous = spent
      .filter(entry => at - entry.at < limit.window_ms)
      .reduce((total, entry) => total + entry.units, 0);
    const within = orders.bound.one_of.includes(canonicalize(args.order))
      && recipient.bound.equals === canonicalize(args.recipient)
      && Number.isSafeInteger(args.amount)
      && args.amount >= 0 && args.amount <= limit.max - previous;
    assert.equal(within ? "allow" : "hold", proposal.expect, id);
    if (within) spent.push({ at, units: args.amount });
  }
});
