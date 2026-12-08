import { timingSafeEqual } from "node:crypto";
import { canonicalize, type Json } from "./canonical.ts";
import { approvalCode, sha256Hex } from "./sha256.ts";
import type { Actor } from "./delegation.ts";

export interface ApprovalSubject {
  tool: string;
  toolPin: string;
  arguments: Json;
  idempotencyKey?: string;
  target: string;
  sub: string;
  actorChain: Actor;
  txn: string;
  policyVersion: string;
  holdingRules: string[];
  nonce: string;
  expiry: number;
  previewDigest?: string;
}

/** H, the digest a human approves. Recomputed by every component that relies on it. */
export function approvalDigest(subject: ApprovalSubject): string {
  const body: Record<string, Json> = Object.create(null);
  body.actorChain = actorToJson(subject.actorChain);
  body.arguments = subject.arguments;
  body.expiry = subject.expiry;
  body.holdingRules = [...subject.holdingRules].sort();
  body.nonce = subject.nonce;
  body.policyVersion = subject.policyVersion;
  body.sub = subject.sub;
  body.target = subject.target;
  body.tool = subject.tool;
  body.toolPin = subject.toolPin;
  body.txn = subject.txn;
  if (subject.idempotencyKey !== undefined) body.idempotencyKey = subject.idempotencyKey;
  if (subject.previewDigest !== undefined) body.previewDigest = subject.previewDigest;
  return sha256Hex(canonicalize(body));
}

function actorToJson(actor: Actor): Json {
  const out: { [key: string]: Json } = Object.create(null);
  out.sub = actor.sub;
  if (actor.act) out.act = actorToJson(actor.act);
  return out;
}

/** Constant-time string comparison over UTF-8 bytes (TG-AUD-043). */
export function constantTimeStringEqual(a: string, b: string): boolean {
  const left = Buffer.from(a, "utf8");
  const right = Buffer.from(b, "utf8");
  if (left.length !== right.length) return false;
  return timingSafeEqual(left, right);
}

export interface ApprovalCheck {
  subject: ApprovalSubject;
  presentedDigest: string;
  used: boolean;
  challengeAgeSeconds: number;
  /** Current verification timestamp (seconds); checked against subject.expiry (TG-AUD-009). */
  now?: number;
  /** Entry mode: the approver typed the code from the independent notice. */
  code?: { key: string; presented: string };
}

export type ApprovalVerdict =
  | { ok: true; digest: string }
  | {
      ok: false;
      reason: "approval_mismatch" | "approval_used" | "approval_expired" | "challenge_stale" | "code_mismatch";
    };

const CHALLENGE_FRESH_SECONDS = 5 * 60;

export function checkApproval(check: ApprovalCheck): ApprovalVerdict {
  const digest = approvalDigest(check.subject);
  if (check.used) return { ok: false, reason: "approval_used" };
  // TG-AUD-009: Reject expired approvals before digest comparison (INV-05 Vector 5.3).
  if (check.now !== undefined && check.now >= check.subject.expiry) {
    return { ok: false, reason: "approval_expired" };
  }
  if (check.challengeAgeSeconds > CHALLENGE_FRESH_SECONDS) return { ok: false, reason: "challenge_stale" };
  if (!constantTimeStringEqual(check.presentedDigest, digest)) return { ok: false, reason: "approval_mismatch" };
  if (check.code) {
    const expected = approvalCode(check.code.key, digest);
    if (!constantTimeStringEqual(check.code.presented, expected)) return { ok: false, reason: "code_mismatch" };
  }
  return { ok: true, digest };
}
