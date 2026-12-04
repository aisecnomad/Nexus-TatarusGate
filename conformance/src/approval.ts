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
  const body: Record<string, Json> = {
    actorChain: actorToJson(subject.actorChain),
    arguments: subject.arguments,
    expiry: subject.expiry,
    holdingRules: [...subject.holdingRules].sort(),
    nonce: subject.nonce,
    policyVersion: subject.policyVersion,
    sub: subject.sub,
    target: subject.target,
    tool: subject.tool,
    toolPin: subject.toolPin,
    txn: subject.txn,
  };
  if (subject.idempotencyKey !== undefined) body.idempotencyKey = subject.idempotencyKey;
  if (subject.previewDigest !== undefined) body.previewDigest = subject.previewDigest;
  return sha256Hex(canonicalize(body));
}

function actorToJson(actor: Actor): Json {
  const out: { [key: string]: Json } = { sub: actor.sub };
  if (actor.act) out.act = actorToJson(actor.act);
  return out;
}

export interface ApprovalCheck {
  subject: ApprovalSubject;
  presentedDigest: string;
  used: boolean;
  challengeAgeSeconds: number;
  /** Entry mode: the approver typed the code from the independent notice. */
  code?: { key: string; presented: string };
}

export type ApprovalVerdict =
  | { ok: true; digest: string }
  | { ok: false; reason: "approval_mismatch" | "approval_used" | "challenge_stale" | "code_mismatch" };

const CHALLENGE_FRESH_SECONDS = 5 * 60;

export function checkApproval(check: ApprovalCheck): ApprovalVerdict {
  const digest = approvalDigest(check.subject);
  if (check.used) return { ok: false, reason: "approval_used" };
  if (check.challengeAgeSeconds > CHALLENGE_FRESH_SECONDS) return { ok: false, reason: "challenge_stale" };
  if (check.presentedDigest !== digest) return { ok: false, reason: "approval_mismatch" };
  if (check.code) {
    const expected = approvalCode(check.code.key, digest);
    if (check.code.presented !== expected) return { ok: false, reason: "code_mismatch" };
  }
  return { ok: true, digest };
}
