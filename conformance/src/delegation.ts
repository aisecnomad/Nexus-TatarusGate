/** Delegation exchange. Authority only narrows. Any break is a refusal. */

import { constantTimeEqual } from "./approval.ts";

export const MAX_TOKEN_TTL_SECONDS = 60;
export const MAX_HOPS = 3;
export const MAX_ACTOR_DEPTH = 8;
export const TOKEN_TYPE = "at+jwt";
export const PINNED_ALGS = ["ES256", "RS256"] as const;
const SHA256_HEX = /^[0-9a-f]{64}$/;

export interface Actor {
  sub: string;
  act?: Actor;
}

export interface Token {
  iss: string;
  sub: string;
  client_id: string;
  aud: string;
  iat: number;
  exp: number;
  jti: string;
  txn: string;
  scope: string;
  hops_left: number;
  pod_uid: string;
  cnf: { "x5t#S256": string };
  act: Actor;
  approval?: string;
}

export type CalleeKind = "agent" | "agentic_tool" | "tool" | "model";

export interface Tree {
  txn: string;
  sub: string;
  expiresAt: number;
  revoked: boolean;
  /** Audiences this tree may still reach. Fixed at the root, shrinks only. */
  targets: string[];
  /** Scopes granted at the root, meaningful only at that audience. */
  rootScopes: Record<string, string[]>;
  policyMax: Record<string, string[]>;
  /** False means the record is missing. A missing record counts as tainted. */
  taintRecordPresent: boolean;
  tainted: boolean;
  sensitive: boolean;
}

export interface ExchangeInput {
  parent: Token;
  tree: Tree;
  now: number;
  ttlSeconds: number;
  jti: string;
  podUid: string;
  presenterSpiffeId: string;
  presenterThumbprint: string;
  /** Must be the registered identity of parent.aud. A sibling fails closed. */
  exchangerSpiffeId: string;
  audienceIdentity: string;
  childThumbprint: string;
  /** Ignored. act.sub is taken from the verified exchanger, never the request. */
  claimedActor?: string;
  /** Ignored. Tokens carry no tenant claim. */
  claimedTenant?: string;
  newAudience: string;
  requestedScopes: string[];
  calleeKind: CalleeKind;
  clientId: string;
  effect: "read_only" | "additive" | "destructive";
  actionClass:
    | "code_execution"
    | "financial_transaction"
    | "production_filesystem"
    | "production_database"
    | "external_sink"
    | "internal_record";
  approvalDigest?: string;
}

export type ExchangeError =
  | "invalid_target"
  | "widened"
  | "revoked"
  | "expired"
  | "unbound"
  | "not_audience"
  | "actor_mismatch"
  | "hop_exhausted"
  | "approval_required"
  | "ttl"
  | "live_lineage";

export type ExchangeResult =
  | { ok: true; token: Token; tainted: boolean }
  | { ok: false; error: ExchangeError; http: 401 | 403 };

function subset(child: string[], parent: string[]): boolean {
  const have = new Set(parent);
  return child.every((scope) => have.has(scope));
}

function spendsHop(kind: CalleeKind): boolean {
  return kind === "agent" || kind === "agentic_tool";
}

function actorDepth(actor: Actor | undefined): number {
  let depth = 0;
  let current = actor;
  while (current) {
    depth += 1;
    if (depth > MAX_ACTOR_DEPTH || !current.sub) return MAX_ACTOR_DEPTH + 1;
    current = current.act;
  }
  return depth;
}

export function isTainted(tree: Tree): boolean {
  return !tree.taintRecordPresent || tree.tainted;
}

/**
 * Exchange parent for one narrower, key-bound token.
 * The caller cannot choose the actor, the issuer, or a tenant.
 */
export function exchange(
  input: ExchangeInput,
  verifiedApproval?: { digest: string } | null,
): ExchangeResult {
  const { parent, tree } = input;
  const parentThumbprint = parent.cnf["x5t#S256"];
  if (!input.presenterThumbprint || !parentThumbprint || !constantTimeEqual(input.presenterThumbprint, parentThumbprint)) {
    return { ok: false, error: "unbound", http: 401 };
  }
  if (!parent.act?.sub || input.presenterSpiffeId !== parent.act.sub) {
    return { ok: false, error: "actor_mismatch", http: 401 };
  }
  if (!input.exchangerSpiffeId || input.exchangerSpiffeId !== input.audienceIdentity) {
    return { ok: false, error: "not_audience", http: 403 };
  }
  if (!input.childThumbprint) return { ok: false, error: "unbound", http: 401 };
  if (tree.revoked || !parent.sub || !tree.sub || parent.txn !== tree.txn || parent.sub !== tree.sub) {
    return { ok: false, error: "revoked", http: 401 };
  }
  if (
    !Number.isSafeInteger(input.now) ||
    !Number.isSafeInteger(parent.iat) ||
    !Number.isSafeInteger(parent.exp) ||
    !Number.isSafeInteger(tree.expiresAt) ||
    parent.iat <= 0 ||
    parent.exp <= parent.iat ||
    parent.exp - parent.iat > MAX_TOKEN_TTL_SECONDS
  ) {
    return { ok: false, error: "ttl", http: 401 };
  }
  if (parent.iat > input.now || input.now >= tree.expiresAt || input.now >= parent.exp) {
    return { ok: false, error: "expired", http: 401 };
  }
  if (!Number.isSafeInteger(input.ttlSeconds) || input.ttlSeconds <= 0 || input.ttlSeconds > MAX_TOKEN_TTL_SECONDS) {
    return { ok: false, error: "ttl", http: 403 };
  }
  if (!input.newAudience || input.newAudience.includes(" ")) {
    return { ok: false, error: "invalid_target", http: 403 };
  }
  if (!tree.targets.includes(input.newAudience)) {
    return { ok: false, error: "invalid_target", http: 403 };
  }

  if (
    !Array.isArray(input.requestedScopes) ||
    input.requestedScopes.length === 0 ||
    input.requestedScopes.some(
      (s) => typeof s !== "string" || s.length === 0 || /[\s\x00-\x1f\x7f]/.test(s),
    )
  ) {
    return { ok: false, error: "widened", http: 403 };
  }
  const canonicalScopes = [...new Set(input.requestedScopes)].sort();

  const root = Object.hasOwn(tree.rootScopes, input.newAudience) ? (tree.rootScopes[input.newAudience] ?? []) : [];
  const max = Object.hasOwn(tree.policyMax, input.newAudience) ? (tree.policyMax[input.newAudience] ?? []) : [];
  if (input.newAudience === parent.aud && !subset(canonicalScopes, parent.scope.split(" ").filter(Boolean))) {
    return { ok: false, error: "widened", http: 403 };
  }
  if (!subset(canonicalScopes, root) || !subset(canonicalScopes, max)) {
    return { ok: false, error: "widened", http: 403 };
  }

  if (!Number.isSafeInteger(parent.hops_left) || parent.hops_left < 0 || parent.hops_left > MAX_HOPS) {
    return { ok: false, error: "hop_exhausted", http: 403 };
  }
  if (spendsHop(input.calleeKind) && parent.hops_left <= 0) {
    return { ok: false, error: "hop_exhausted", http: 403 };
  }
  if (actorDepth(parent.act) >= MAX_ACTOR_DEPTH) {
    return { ok: false, error: "hop_exhausted", http: 403 };
  }

  const tainted = isTainted(tree);
  const needsApproval =
    input.effect === "destructive" ||
    (input.actionClass === "external_sink" && tainted && tree.sensitive);

  // TG-AUD-010: Never trust an unverified caller-supplied approvalDigest; require a verified approval argument.
  let boundApproval: string | undefined;
  if (verifiedApproval == null) {
    if (needsApproval || input.approvalDigest !== undefined) {
      return { ok: false, error: "approval_required", http: 403 };
    }
  } else {
    if (!SHA256_HEX.test(verifiedApproval.digest)) {
      return { ok: false, error: "approval_required", http: 403 };
    }
    if (input.approvalDigest !== undefined && !constantTimeEqual(input.approvalDigest, verifiedApproval.digest)) {
      return { ok: false, error: "approval_required", http: 403 };
    }
    boundApproval = verifiedApproval.digest;
  }
  if (needsApproval && !boundApproval) {
    return { ok: false, error: "approval_required", http: 403 };
  }

  const hops = spendsHop(input.calleeKind) ? parent.hops_left - 1 : parent.hops_left;
  const childExp = Math.min(parent.exp, tree.expiresAt, input.now + input.ttlSeconds, input.now + MAX_TOKEN_TTL_SECONDS);
  if (childExp <= input.now) {
    return { ok: false, error: "expired", http: 401 };
  }
  const token: Token = {
    iss: parent.iss,
    sub: parent.sub,
    client_id: input.clientId,
    aud: input.newAudience,
    iat: input.now,
    exp: childExp,
    jti: input.jti,
    txn: parent.txn,
    scope: canonicalScopes.join(" "),
    hops_left: hops,
    pod_uid: input.podUid,
    cnf: { "x5t#S256": input.childThumbprint },
    act: { sub: input.exchangerSpiffeId, act: parent.act },
  };
  if (boundApproval) token.approval = boundApproval;
  return { ok: true, token, tainted };
}

export interface TokenHeader {
  typ?: string;
  alg?: string;
}

export function verifyTokenHeader(header: TokenHeader, pinned: readonly string[] = PINNED_ALGS): { ok: true } | { ok: false; reason: string } {
  if (header.typ !== TOKEN_TYPE) return { ok: false, reason: "typ" };
  if (!header.alg || header.alg === "none" || header.alg.startsWith("HS")) {
    return { ok: false, reason: "alg" };
  }
  if (!pinned.includes(header.alg)) return { ok: false, reason: "alg" };
  return { ok: true };
}
