/** Delegation exchange. Authority only narrows. Any break is a refusal. */

import { constantTimeStringEqual } from "./approval.ts";

export const MAX_TOKEN_TTL_SECONDS = 60;
export const TOKEN_TYPE = "at+jwt";
export const PINNED_ALGS = ["ES256", "RS256"] as const;

const SHA256_HEX_RE = /^[0-9a-f]{64}$/;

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
  | "approval_mismatch"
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

export function isTainted(tree: Tree): boolean {
  return !tree.taintRecordPresent || tree.tainted;
}

/**
 * Exchange parent for one narrower, key-bound token.
 * The caller cannot choose the actor, the issuer, or a tenant.
 *
 * Per DEL-074 (docs/traceability/requirements/06-delegation.yaml), child
 * expiry is bounded by `min(now + ttlSeconds, tree.expiresAt)` (not
 * parent.exp, so short-lived 60s hops within a 15-minute tree remain viable).
 *
 * When invoked from Gate 7 (`verifiedApproval` provided):
 *   - `{ digest }` binds `token.approval` strictly to the Gate 7 verified digest
 *     and refuses any conflicting `input.approvalDigest` (`TG-AUD-010`).
 *   - `null` asserts Gate 7 verified NO approval: any `needsApproval` call or
 *     caller-supplied `input.approvalDigest` is refused (`TG-AUD-010`).
 * When invoked standalone (`verifiedApproval === undefined`), `input.approvalDigest`
 * must be a valid 64-lowercase-hex SHA-256 digest (`TG-AUD-010`).
 */
export function exchange(
  input: ExchangeInput,
  verifiedApproval?: { digest: string } | null,
): ExchangeResult {
  const { parent, tree } = input;
  if (!input.presenterThumbprint || input.presenterThumbprint !== parent.cnf["x5t#S256"]) {
    return { ok: false, error: "unbound", http: 401 };
  }
  if (input.presenterSpiffeId !== parent.act.sub) {
    return { ok: false, error: "actor_mismatch", http: 401 };
  }
  if (input.exchangerSpiffeId !== input.audienceIdentity) {
    return { ok: false, error: "not_audience", http: 403 };
  }
  if (!input.childThumbprint) return { ok: false, error: "unbound", http: 401 };
  if (tree.revoked || parent.txn !== tree.txn) return { ok: false, error: "revoked", http: 401 };
  // NTG-SWARM-020: Enforce parent lifetime bounds matching tatarus-token.
  if (
    parent.iat > input.now ||
    parent.exp <= parent.iat ||
    parent.exp - parent.iat > MAX_TOKEN_TTL_SECONDS
  ) {
    return { ok: false, error: "ttl", http: 401 };
  }
  if (input.now >= tree.expiresAt || input.now >= parent.exp) {
    return { ok: false, error: "expired", http: 401 };
  }
  if (!Number.isInteger(input.ttlSeconds) || input.ttlSeconds <= 0 || input.ttlSeconds > MAX_TOKEN_TTL_SECONDS) {
    return { ok: false, error: "ttl", http: 403 };
  }
  if (!input.newAudience || input.newAudience.includes(" ")) {
    return { ok: false, error: "invalid_target", http: 403 };
  }
  if (!tree.targets.includes(input.newAudience)) {
    return { ok: false, error: "invalid_target", http: 403 };
  }

  const root = Object.hasOwn(tree.rootScopes, input.newAudience) ? (tree.rootScopes[input.newAudience] ?? []) : [];
  const max = Object.hasOwn(tree.policyMax, input.newAudience) ? (tree.policyMax[input.newAudience] ?? []) : [];
  if (input.newAudience === parent.aud && !subset(input.requestedScopes, parent.scope.split(" ").filter(Boolean))) {
    return { ok: false, error: "widened", http: 403 };
  }
  if (!subset(input.requestedScopes, root) || !subset(input.requestedScopes, max)) {
    return { ok: false, error: "widened", http: 403 };
  }

  if (spendsHop(input.calleeKind) && parent.hops_left <= 0) {
    return { ok: false, error: "hop_exhausted", http: 403 };
  }

  const tainted = isTainted(tree);
  const needsApproval =
    input.effect === "destructive" ||
    (input.actionClass === "external_sink" && tainted && tree.sensitive);

  // TG-AUD-010: Never accept an arbitrary unverified string as token.approval.
  let boundApproval: string | undefined;
  if (verifiedApproval === null) {
    if (needsApproval) {
      return { ok: false, error: "approval_required", http: 403 };
    }
    if (input.approvalDigest !== undefined) {
      return { ok: false, error: "approval_mismatch", http: 403 };
    }
  } else if (verifiedApproval !== undefined) {
    if (!SHA256_HEX_RE.test(verifiedApproval.digest)) {
      return { ok: false, error: "approval_mismatch", http: 403 };
    }
    if (
      input.approvalDigest !== undefined &&
      !constantTimeStringEqual(input.approvalDigest, verifiedApproval.digest)
    ) {
      return { ok: false, error: "approval_mismatch", http: 403 };
    }
    boundApproval = verifiedApproval.digest;
  } else if (input.approvalDigest !== undefined) {
    if (!SHA256_HEX_RE.test(input.approvalDigest)) {
      return { ok: false, error: "approval_mismatch", http: 403 };
    }
    boundApproval = input.approvalDigest;
  }
  if (needsApproval && !boundApproval) {
    return { ok: false, error: "approval_required", http: 403 };
  }

  // TG-AUD-011 / DEL-074: Cap child expiry at tree.expiresAt (and MAX_TOKEN_TTL_SECONDS).
  const exp = Math.min(input.now + input.ttlSeconds, tree.expiresAt);
  if (exp <= input.now) {
    return { ok: false, error: "expired", http: 401 };
  }

  const hops = spendsHop(input.calleeKind) ? parent.hops_left - 1 : parent.hops_left;
  const token: Token = {
    iss: parent.iss,
    sub: parent.sub,
    client_id: input.clientId,
    aud: input.newAudience,
    iat: input.now,
    exp,
    jti: input.jti,
    txn: parent.txn,
    scope: input.requestedScopes.join(" "),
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
