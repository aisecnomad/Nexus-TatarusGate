import { constantTimeEqual } from "./approval.ts";
import { canonicalize, type Json } from "./canonical.ts";
import { sha256Hex } from "./sha256.ts";

export const GENESIS = "0".repeat(64);

const REQUIRED_RECEIPT_KEYS = [
  "seq",
  "prev",
  "time",
  "traceId",
  "txn",
  "sub",
  "actor",
  "tool",
  "decision",
  "reason",
  "http",
  "hash",
] as const;
const ALLOWED_RECEIPT_KEYS = new Set<string>([...REQUIRED_RECEIPT_KEYS, "rule", "outcome"]);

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
  if (!Array.isArray(receipts) || receipts.length === 0) return { ok: false, brokenAt: 0 };
  let prev = GENESIS;
  let prevTime: number | undefined;
  for (let i = 0; i < receipts.length; i++) {
    const receipt = receipts[i];
    if (typeof receipt !== "object" || receipt === null || Array.isArray(receipt)) {
      return { ok: false, brokenAt: i };
    }
    for (const key of Object.keys(receipt)) {
      if (!ALLOWED_RECEIPT_KEYS.has(key)) return { ok: false, brokenAt: i };
    }
    for (const req of REQUIRED_RECEIPT_KEYS) {
      if (!Object.hasOwn(receipt, req)) return { ok: false, brokenAt: i };
    }
    if (typeof receipt.seq !== "number" || !Number.isSafeInteger(receipt.seq) || receipt.seq !== i + 1) {
      return { ok: false, brokenAt: i };
    }
    if (typeof receipt.time !== "number" || !Number.isSafeInteger(receipt.time) || receipt.time < 0) {
      return { ok: false, brokenAt: i };
    }
    if (prevTime !== undefined && receipt.time < prevTime) {
      return { ok: false, brokenAt: i };
    }
    prevTime = receipt.time;
    if (typeof receipt.prev !== "string" || typeof receipt.hash !== "string" || !constantTimeEqual(receipt.prev, prev)) {
      return { ok: false, brokenAt: i };
    }
    if (receipt.rule !== undefined && typeof receipt.rule !== "string") return { ok: false, brokenAt: i };
    if (receipt.outcome !== undefined && typeof receipt.outcome !== "string") return { ok: false, brokenAt: i };
    const { hash, ...body } = receipt;
    try {
      const again = sealReceipt(body);
      if (!constantTimeEqual(again.hash, hash)) return { ok: false, brokenAt: i };
    } catch {
      return { ok: false, brokenAt: i };
    }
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
