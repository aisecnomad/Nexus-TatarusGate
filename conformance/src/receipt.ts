import { canonicalize, type Json } from "./canonical.ts";
import { sha256Hex } from "./sha256.ts";

export const GENESIS = "0".repeat(64);

export interface ReceiptBody {
  seq: number;
  prev: string;
  time: number;
  traceId: string;
  txn: string;
  sub: string;
  actor: string;
  tool: string;
  decision: string;
  reason: string;
  http: number;
  rule?: string;
  outcome?: string;
}

export interface SealedReceipt extends ReceiptBody {
  hash: string;
}

export function sealReceipt(body: ReceiptBody): SealedReceipt {
  const hash = sha256Hex(canonicalize(receiptJson(body)));
  return { ...body, hash };
}

export function verifyChain(receipts: SealedReceipt[]): { ok: true } | { ok: false; brokenAt: number } {
  let prev = GENESIS;
  for (let i = 0; i < receipts.length; i++) {
    const receipt = receipts[i]!;
    if (receipt.prev !== prev) return { ok: false, brokenAt: i };
    const { hash, ...body } = receipt;
    const again = sealReceipt(body);
    if (again.hash !== hash) return { ok: false, brokenAt: i };
    prev = hash;
  }
  return { ok: true };
}

function receiptJson(body: ReceiptBody): Json {
  const json: { [key: string]: Json } = {
    actor: body.actor,
    decision: body.decision,
    http: body.http,
    prev: body.prev,
    reason: body.reason,
    seq: body.seq,
    sub: body.sub,
    time: body.time,
    tool: body.tool,
    traceId: body.traceId,
    txn: body.txn,
  };
  if (body.outcome !== undefined) json.outcome = body.outcome;
  if (body.rule !== undefined) json.rule = body.rule;
  return json;
}

export interface Velocity {
  spentMinor: number;
  ceilingMinor: number;
}

/** A counter only rises. A lost cache cannot reset it: the caller passes the authoritative total. */
export function reserve(window: Velocity, amountMinor: number): { ok: true; next: Velocity } | { ok: false; reason: "cumulative_ceiling" } {
  if (!Number.isSafeInteger(amountMinor) || amountMinor < 0) {
    return { ok: false, reason: "cumulative_ceiling" };
  }
  if (!Number.isSafeInteger(window.spentMinor) || window.spentMinor < 0) {
    return { ok: false, reason: "cumulative_ceiling" };
  }
  if (!Number.isSafeInteger(window.ceilingMinor) || window.ceilingMinor < 0) {
    return { ok: false, reason: "cumulative_ceiling" };
  }
  if (amountMinor > window.ceilingMinor - window.spentMinor) {
    return { ok: false, reason: "cumulative_ceiling" };
  }
  return { ok: true, next: { spentMinor: window.spentMinor + amountMinor, ceilingMinor: window.ceilingMinor } };
}
