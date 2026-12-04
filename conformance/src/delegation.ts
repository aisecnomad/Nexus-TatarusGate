/** Delegation exchange. Authority only narrows. Any break is a refusal. */

export const MAX_TOKEN_TTL_SECONDS = 60;
export const TOKEN_TYPE = "at+jwt";
export const PINNED_ALGS = ["ES256", "RS256"] as const;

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

export function isTainted(tree: Tree): boolean {
  return !tree.taintRecordPresent || tree.tainted;
}

/**
 * Exchange parent for one narrower, key-bound token.
 * The caller cannot choose the actor, the issuer, or a tenant.
 */
export function exchange(input: ExchangeInput): ExchangeResult {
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

  const root = tree.rootScopes[input.newAudience] ?? [];
  const max = tree.policyMax[input.newAudience] ?? [];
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
  if (needsApproval && !input.approvalDigest) {
    return { ok: false, error: "approval_required", http: 403 };
  }

  const hops = spendsHop(input.calleeKind) ? parent.hops_left - 1 : parent.hops_left;
  const token: Token = {
    iss: parent.iss,
    sub: parent.sub,
    client_id: input.clientId,
    aud: input.newAudience,
    iat: input.now,
    exp: input.now + input.ttlSeconds,
    jti: input.jti,
    txn: parent.txn,
    scope: input.requestedScopes.join(" "),
    hops_left: hops,
    pod_uid: input.podUid,
    cnf: { "x5t#S256": input.childThumbprint },
    act: { sub: input.exchangerSpiffeId, act: parent.act },
  };
  if (input.approvalDigest) token.approval = input.approvalDigest;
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
