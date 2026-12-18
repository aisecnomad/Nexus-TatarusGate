import { timingSafeEqual } from "node:crypto";
import { canonicalize, type Json } from "./canonical.ts";
import { approvalCode, sha256Hex } from "./sha256.ts";
import type { Actor } from "./delegation.ts";

export function constantTimeEqual(a: string, b: string): boolean {
  const bufA = Buffer.from(a, "utf8");
  const bufB = Buffer.from(b, "utf8");
  if (bufA.length !== bufB.length) return false;
  return timingSafeEqual(bufA, bufB);
}

/**
 * Normative schema tag for cross-component approval subject binding (`ADR 0012`, `CCA-036`).
 */
export const APPROVAL_SUBJECT_V2_SCHEMA = "tatarusgate/approval-subject/v2";

/**
 * Preview binding variant in the normative `tatarusgate/approval-subject/v2` JSON object.
 */
export type PreviewBindingV2 =
  | { mode: "digest"; digest: string; enforced_at_commit: boolean }
  | { mode: "not_supported" }
  | { mode: "not_required" };

/**
 * Normative `tatarusgate/approval-subject/v2` subject hashed as `H = SHA-256(JCS(subject))`
 * across Rust (`tatarus-approval`), Go, and TypeScript (`CCA-036`).
 */
export interface ApprovalSubjectV2 {
  schema?: typeof APPROVAL_SUBJECT_V2_SCHEMA;
  backend: string;
  tool: string;
  tool_pin: string;
  arguments: Record<string, Json>;
  idempotency_key: string | null;
  target: string;
  sub: string;
  actor_chain: string[];
  txn: string;
  policy_version: string;
  holding_rules: string[];
  scopes: string[];
  ticket_nonce: string;
  expires_at_ms: number;
  preview: PreviewBindingV2;
}

const PREFIXED_SHA256_RE = /^sha256:[0-9a-f]{64}$/;
const BACKEND_NAME_RE = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/;
const TXN_ID_RE = /^del-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const SCOPE_NAME_RE = /^[a-z0-9][a-z0-9:._-]{0,63}$/;
const CONTROL_CHAR_RE = /[\x00-\x1f\x7f]/;
const WHITESPACE_OR_CONTROL_RE = /[\s\x00-\x1f\x7f]/;

/** Converts an `ApprovalSubjectV2` into the exact canonical JSON object hashed by `H`. */
export function approvalSubjectV2ToJson(subject: ApprovalSubjectV2): Record<string, Json> {
  if (subject.schema !== undefined && subject.schema !== APPROVAL_SUBJECT_V2_SCHEMA) {
    throw new Error(`unexpected approval subject schema: ${subject.schema}`);
  }
  if (typeof subject.backend !== "string" || !BACKEND_NAME_RE.test(subject.backend)) {
    throw new Error("backend must be a valid RFC 1123 lowercase label");
  }
  if (
    typeof subject.tool !== "string" ||
    subject.tool.length === 0 ||
    Buffer.byteLength(subject.tool, "utf8") > 128 ||
    WHITESPACE_OR_CONTROL_RE.test(subject.tool)
  ) {
    throw new Error("tool must be 1..=128 bytes without whitespace or control characters");
  }
  if (
    typeof subject.target !== "string" ||
    subject.target.length === 0 ||
    Buffer.byteLength(subject.target, "utf8") > 2048 ||
    WHITESPACE_OR_CONTROL_RE.test(subject.target)
  ) {
    throw new Error("target must be 1..=2048 bytes without whitespace or control characters");
  }
  if (
    typeof subject.sub !== "string" ||
    subject.sub.length === 0 ||
    Buffer.byteLength(subject.sub, "utf8") > 256 ||
    WHITESPACE_OR_CONTROL_RE.test(subject.sub)
  ) {
    throw new Error("sub must be 1..=256 bytes without whitespace or control characters");
  }
  if (typeof subject.txn !== "string" || !TXN_ID_RE.test(subject.txn)) {
    throw new Error("txn must be del-<lowercase-uuid>");
  }
  if (!Array.isArray(subject.actor_chain) || subject.actor_chain.length === 0 || subject.actor_chain.length > 32) {
    throw new Error("actor_chain must contain 1..=32 entries");
  }
  for (const actor of subject.actor_chain) {
    if (
      typeof actor !== "string" ||
      !actor.startsWith("spiffe://") ||
      Buffer.byteLength(actor, "utf8") > 2048 ||
      WHITESPACE_OR_CONTROL_RE.test(actor)
    ) {
      throw new Error(`invalid actor_chain SPIFFE ID: ${String(actor)}`);
    }
  }
  if (!Array.isArray(subject.holding_rules) || subject.holding_rules.length === 0 || subject.holding_rules.length > 32) {
    throw new Error("holding_rules must contain 1..=32 entries");
  }
  for (const rule of subject.holding_rules) {
    if (
      typeof rule !== "string" ||
      rule.length === 0 ||
      Buffer.byteLength(rule, "utf8") > 256 ||
      WHITESPACE_OR_CONTROL_RE.test(rule)
    ) {
      throw new Error(`invalid holding_rule: ${String(rule)}`);
    }
  }
  if (!Array.isArray(subject.scopes) || subject.scopes.length === 0 || subject.scopes.length > 32) {
    throw new Error("scopes must contain 1..=32 entries");
  }
  for (const scope of subject.scopes) {
    if (typeof scope !== "string" || !SCOPE_NAME_RE.test(scope)) {
      throw new Error(`invalid scope name: ${String(scope)}`);
    }
  }
  if (
    !Number.isSafeInteger(subject.expires_at_ms) ||
    Object.is(subject.expires_at_ms, -0) ||
    subject.expires_at_ms <= 0
  ) {
    throw new Error("expires_at_ms must be a positive safe integer");
  }
  if (
    subject.arguments === null ||
    typeof subject.arguments !== "object" ||
    Array.isArray(subject.arguments)
  ) {
    throw new Error("arguments must be a JSON object");
  }
  if (typeof subject.tool_pin !== "string" || !PREFIXED_SHA256_RE.test(subject.tool_pin)) {
    throw new Error("tool_pin must be sha256:<64 lowercase hex>");
  }
  if (
    typeof subject.ticket_nonce !== "string" ||
    !subject.ticket_nonce ||
    Buffer.byteLength(subject.ticket_nonce, "utf8") > 256 ||
    CONTROL_CHAR_RE.test(subject.ticket_nonce)
  ) {
    throw new Error("ticket_nonce must be 1..=256 bytes without control characters");
  }
  if (
    typeof subject.policy_version !== "string" ||
    !subject.policy_version ||
    Buffer.byteLength(subject.policy_version, "utf8") > 256 ||
    CONTROL_CHAR_RE.test(subject.policy_version)
  ) {
    throw new Error("policy_version must be 1..=256 UTF-8 bytes without control characters");
  }
  if (
    subject.idempotency_key !== null &&
    (typeof subject.idempotency_key !== "string" ||
      subject.idempotency_key.length === 0 ||
      Buffer.byteLength(subject.idempotency_key, "utf8") > 256 ||
      CONTROL_CHAR_RE.test(subject.idempotency_key))
  ) {
    throw new Error("idempotency_key must be null or 1..=256 UTF-8 bytes without control characters");
  }

  if (
    subject.preview === null ||
    typeof subject.preview !== "object" ||
    Array.isArray(subject.preview)
  ) {
    throw new Error("preview must be an object");
  }
  const preview: Record<string, Json> = Object.create(null);
  if (subject.preview.mode === "digest") {
    if (typeof subject.preview.digest !== "string" || !PREFIXED_SHA256_RE.test(subject.preview.digest)) {
      throw new Error("preview.digest must be sha256:<64 lowercase hex>");
    }
    if (typeof subject.preview.enforced_at_commit !== "boolean") {
      throw new Error("preview.enforced_at_commit must be boolean");
    }
    preview.mode = "digest";
    preview.digest = subject.preview.digest;
    preview.enforced_at_commit = subject.preview.enforced_at_commit;
  } else if (subject.preview.mode === "not_supported" || subject.preview.mode === "not_required") {
    preview.mode = subject.preview.mode;
  } else {
    throw new Error(`unexpected preview mode: ${String((subject.preview as { mode?: unknown }).mode)}`);
  }

  const body: Record<string, Json> = Object.create(null);
  body.actor_chain = [...subject.actor_chain];
  body.arguments = subject.arguments;
  body.backend = subject.backend;
  body.expires_at_ms = subject.expires_at_ms;
  body.holding_rules = [...new Set(subject.holding_rules)].sort();
  body.scopes = [...new Set(subject.scopes)].sort();
  body.idempotency_key = subject.idempotency_key;
  body.policy_version = subject.policy_version;
  body.preview = preview;
  body.schema = APPROVAL_SUBJECT_V2_SCHEMA;
  body.sub = subject.sub;
  body.target = subject.target;
  body.ticket_nonce = subject.ticket_nonce;
  body.tool = subject.tool;
  body.tool_pin = subject.tool_pin;
  body.txn = subject.txn;
  return body;
}

/** Computes the normative prefixed digest `sha256:<hex>` for `tatarusgate/approval-subject/v2`. */
export function approvalDigestV2(subject: ApprovalSubjectV2): string {
  return `sha256:${sha256Hex(canonicalize(approvalSubjectV2ToJson(subject)))}`;
}

/** Compact conformance-harness subject model used by `conformance/vectors/decisions.json`. */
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

/** H, the digest in the compact conformance model. For wire-normative v2 `H`, use `approvalDigestV2`. */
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

export interface ApprovalCheck {
  subject: ApprovalSubject;
  presentedDigest: string;
  now: number;
  used: boolean;
  challengeAgeSeconds: number;
  /** Entry mode: the approver typed the code from the independent notice. */
  code?: { key: string; presented: string };
}

export type ApprovalVerdict =
  | { ok: true; digest: string }
  | { ok: false; reason: "approval_mismatch" | "approval_used" | "approval_expired" | "challenge_stale" | "code_mismatch" };

const CHALLENGE_FRESH_SECONDS = 5 * 60;

export function checkApproval(check: ApprovalCheck): ApprovalVerdict {
  if (check.used) return { ok: false, reason: "approval_used" };
  if (
    typeof check.now !== "number" ||
    !Number.isSafeInteger(check.now) ||
    Object.is(check.now, -0) ||
    typeof check.subject.expiry !== "number" ||
    !Number.isSafeInteger(check.subject.expiry) ||
    Object.is(check.subject.expiry, -0) ||
    check.subject.expiry <= check.now
  ) {
    return { ok: false, reason: "approval_expired" };
  }
  if (
    typeof check.challengeAgeSeconds !== "number" ||
    !Number.isFinite(check.challengeAgeSeconds) ||
    check.challengeAgeSeconds < 0 ||
    check.challengeAgeSeconds > CHALLENGE_FRESH_SECONDS
  ) {
    return { ok: false, reason: "challenge_stale" };
  }
  let digest: string;
  try {
    digest = approvalDigest(check.subject);
  } catch {
    return { ok: false, reason: "approval_mismatch" };
  }
  if (typeof check.presentedDigest !== "string" || !constantTimeEqual(check.presentedDigest, digest)) {
    return { ok: false, reason: "approval_mismatch" };
  }
  if (check.code) {
    const expected = approvalCode(check.code.key, digest);
    if (typeof check.code.presented !== "string" || !constantTimeEqual(check.code.presented, expected)) {
      return { ok: false, reason: "code_mismatch" };
    }
  }
  return { ok: true, digest };
}
