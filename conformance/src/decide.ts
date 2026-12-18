import { checkApproval, approvalDigest, constantTimeEqual, type ApprovalSubject } from "./approval.ts";
import { CanonicalError } from "./canonical.ts";
import { exchange, verifyTokenHeader, type ExchangeInput, type Token, type TokenHeader } from "./delegation.ts";
import { evaluatePolicy, type Advisor, type PolicyInput, type Rule } from "./policy.ts";
import { GENESIS, reserve, sealReceipt, type SealedReceipt, type Velocity } from "./receipt.ts";

export type Mode = "gateway" | "sidecar" | "middleware";
export type FastPath = "ok" | "block" | "unsure" | "down";
export type DeepPath = "ok" | "not_aligned" | "unsure" | "down" | "slow" | "skipped";

export interface PresentedToken {
  header: TokenHeader;
  exp: number;
  aud: string;
  expectedAud: string;
  cnfProof: boolean;
}

export interface Call {
  now: number;
  traceId: string;
  txn: string;
  sub: string;
  actor: string;
  tool: string;
  actionClass: string;
  authenticated: boolean;
  treeRevoked: boolean;
  presented: PresentedToken | null;
  rateLimited: boolean;
  budgetOk: boolean;
  bytes: number;
  limit: number;
  duplicateKeys: boolean;
  headerAgrees: boolean;
  schemaOk: boolean;
  pinOk: boolean;
  mode: Mode;
  freshnessAgeSeconds: number;
  highImpact: boolean;
  newDelegation: boolean;
  externalEgress: boolean;
  memoryWrite: boolean;
  modelRoute: boolean;
  mnpi: boolean;
  trustTier: 0 | 1 | 2 | 3;
  passTainted: boolean;
  taintRecordPresent: boolean;
  tainted: boolean;
  sensitive: boolean;
  zones: Array<{ zone: 1 | 2 | 3; text: string }>;
  spotlightSeed: string;
  fastPath: FastPath;
  deepPath: DeepPath;
  approvalQueueFull: boolean;
  arguments: Record<string, unknown>;
  rules: Rule[];
  advisor?: Advisor | "down";
  exchange?: ExchangeInput;
  approval?: {
    toolPin: string;
    idempotencyKey?: string;
    target: string;
    policyVersion: string;
    nonce: string;
    expiry: number;
    previewDigest?: string;
    presentedDigest?: string;
    used: boolean;
    challengeAgeSeconds: number;
    code?: { key: string; presented: string };
    actorChain: ApprovalSubject["actorChain"];
  };
  velocity?: { window: Velocity; amountMinor: number };
  wal: "ok" | "down";
  /** What the backend did after a send. Absent when nothing was sent. */
  dispatch?: "committed" | "rejected" | "unknown";
  prevHash?: string;
  seq?: number;
}

export interface GateStep {
  gate: number;
  name: string;
  status: "pass" | "hold" | "stop" | "skip";
  reason: string;
  detail: string;
}

export type RetryAfterContract = "present" | "absent";

export function retryAfterFor(http: number): RetryAfterContract {
  // TG-AUD-041: HTTP 429 and 503 outages carry Retry-After; 504 (outcome_unknown)
  // and all non-retryable verdicts explicitly omit Retry-After.
  return http === 429 || http === 503 ? "present" : "absent";
}

export interface Decision {
  steps: GateStep[];
  decision: "allow" | "deny" | "require_approval" | "unavailable" | "unknown";
  http: number;
  retryAfter: RetryAfterContract;
  reason: string;
  rule?: string;
  token?: Token;
  digest?: string;
  receipt: SealedReceipt;
  notes: string[];
  tainted: boolean;
  spotlighted: string[];
  holds: string[];
  outcome?: string;
}

const RESERVED_GATEWAY_FACT_KEYS = new Set([
  "tainted",
  "sensitive",
  "trust_tier",
  "high_impact",
  "external_egress",
  "memory_write",
  "model_route",
  "mnpi",
  "new_delegation",
  "freshness_age_seconds",
]);

const GATE_NAMES = [
  "Authenticate",
  "Verify tokens",
  "Admit",
  "Validate",
  "Authorize",
  "Inspect",
  "Approve and dispatch",
  "Record",
] as const;

export function freshnessLimit(mode: Mode): number {
  if (mode === "gateway") return 5;
  if (mode === "sidecar") return 60;
  return 15 * 60;
}

function endsWithChars(buf: string[], pattern: string): boolean {
  const offset = buf.length - pattern.length;
  if (offset < 0) return false;
  for (let i = 0; i < pattern.length; i++) {
    if (buf[offset + i] !== pattern[i]) return false;
  }
  return true;
}

export function spotlight(text: string, seed: string): string {
  const tag = seed.slice(0, 8);
  const open = `<<Z3:${tag}>>`;
  const close = `<</Z3:${tag}>>`;
  const buf: string[] = [];
  for (let i = 0; i < text.length; i++) {
    buf.push(text[i]!);
    while (buf.length >= open.length) {
      if (endsWithChars(buf, open)) {
        buf.length -= open.length;
      } else if (endsWithChars(buf, close)) {
        buf.length -= close.length;
      } else {
        break;
      }
    }
  }
  return `${open}${buf.join("")}${close}`;
}

export function approvalSubjectFor(call: Call, holds: string[]): ApprovalSubject | undefined {
  if (!call.approval) return undefined;
  return {
    tool: call.tool,
    toolPin: call.approval.toolPin,
    arguments: argumentsJson(call.arguments),
    idempotencyKey: call.approval.idempotencyKey,
    target: call.approval.target,
    sub: call.sub,
    actorChain: call.approval.actorChain,
    txn: call.txn,
    policyVersion: call.approval.policyVersion,
    holdingRules: holds,
    nonce: call.approval.nonce,
    expiry: call.approval.expiry,
    previewDigest: call.approval.previewDigest,
  };
}

function argumentsJson(args: Record<string, unknown>): ApprovalSubject["arguments"] {
  const out: { [key: string]: ApprovalSubject["arguments"] } = Object.create(null);
  for (const key of Object.keys(args).sort()) {
    if (!key.isWellFormed()) throw new CanonicalError("strings require paired Unicode surrogates");
    const value = Object.getOwnPropertyDescriptor(args, key)?.value;
    if (typeof value === "number") {
      if (!Number.isSafeInteger(value) || Object.is(value, -0)) {
        throw new Error("arguments must be normalized to integers before H");
      }
      out[key] = value;
    } else if (typeof value === "string") {
      if (!value.isWellFormed()) throw new CanonicalError("strings require paired Unicode surrogates");
      out[key] = value;
    } else if (typeof value === "boolean" || value === null) {
      out[key] = value;
    } else {
      throw new Error(`argument ${key} is not in the digest domain`);
    }
  }
  return out;
}

const MAX_SURROGATE_SCAN_DEPTH = 64;

function valueHasLoneSurrogate(value: unknown, seen = new Set<object>(), depth = 0): boolean {
  if (typeof value === "string") return !value.isWellFormed();
  if (value === null || typeof value !== "object") return false;
  if (depth >= MAX_SURROGATE_SCAN_DEPTH) return true;
  if (seen.has(value)) return false;
  seen.add(value);
  if (Array.isArray(value)) {
    for (const item of value) {
      if (valueHasLoneSurrogate(item, seen, depth + 1)) return true;
    }
    return false;
  }
  for (const key of Object.keys(value)) {
    if (!key.isWellFormed()) return true;
    const prop = Object.getOwnPropertyDescriptor(value, key)?.value;
    if (valueHasLoneSurrogate(prop, seen, depth + 1)) return true;
  }
  return false;
}

function hasLoneSurrogate(call: Call): boolean {
  return valueHasLoneSurrogate(call);
}

function actorChainsEqual(
  left: ApprovalSubject["actorChain"] | undefined,
  right: ApprovalSubject["actorChain"] | undefined,
): boolean {
  let a: unknown = left;
  let b: unknown = right;
  const seenA = new Set<object>();
  const seenB = new Set<object>();
  while (a !== undefined || b !== undefined) {
    if (a === undefined || b === undefined || a === null || b === null) return false;
    if (typeof a !== "object" || typeof b !== "object") return false;
    if (seenA.has(a) || seenB.has(b)) return false;
    seenA.add(a);
    seenB.add(b);
    const nodeA = a as { sub?: unknown; act?: unknown };
    const nodeB = b as { sub?: unknown; act?: unknown };
    if (typeof nodeA.sub !== "string" || typeof nodeB.sub !== "string") return false;
    if (nodeA.sub !== nodeB.sub) return false;
    a = nodeA.act;
    b = nodeB.act;
  }
  return true;
}

const NON_STRING_SENTINEL = "[non-string]";
const ILL_FORMED_PREFIX = "[ill-formed-utf16:";
const ESCAPED_PREFIX = "[escaped:";

function safeReceiptString(value: unknown): string {
  if (typeof value !== "string") {
    return NON_STRING_SENTINEL;
  }
  if (!value.isWellFormed()) {
    const parts: string[] = [];
    for (let i = 0; i < value.length; i++) {
      parts.push(value.charCodeAt(i).toString(16).padStart(4, "0"));
    }
    return `${ILL_FORMED_PREFIX}${parts.join("")}]`;
  }
  if (
    value === NON_STRING_SENTINEL ||
    value.startsWith(ILL_FORMED_PREFIX) ||
    value.startsWith(ESCAPED_PREFIX)
  ) {
    return `${ESCAPED_PREFIX}${value}]`;
  }
  return value;
}

function isSafeCanonicalInt(v: unknown): v is number {
  return typeof v === "number" && Number.isSafeInteger(v) && !Object.is(v, -0);
}

function hasMalformedReceiptFields(call: Call): boolean {
  const fields: unknown[] = [call.traceId, call.txn, call.sub, call.actor, call.tool];
  if (call.prevHash !== undefined) fields.push(call.prevHash);
  if (fields.some((v) => typeof v !== "string")) return true;
  if (!isSafeCanonicalInt(call.now) || call.now < 0) return true;
  if (call.seq !== undefined && (!isSafeCanonicalInt(call.seq) || call.seq < 1)) return true;
  return false;
}

const MAX_ARG_NODES = 200_000;

function hasMalformedArgValue(
  value: unknown,
  depth: number,
  seen: Set<object>,
  budget: { remaining: number },
): boolean {
  if (depth > 32 || budget.remaining <= 0) return true;
  budget.remaining -= 1;
  if (value === null || typeof value === "boolean") return false;
  if (typeof value === "number") return !isSafeCanonicalInt(value);
  if (typeof value === "string") return !value.isWellFormed();
  if (typeof value !== "object") return true;
  if (seen.has(value)) return true;
  seen.add(value);
  try {
    if (Array.isArray(value)) {
      for (let i = 0; i < value.length; i += 1) {
        const desc = Object.getOwnPropertyDescriptor(value, i);
        if (!desc || !Object.hasOwn(desc, "value")) return true;
        if (hasMalformedArgValue(desc.value, depth + 1, seen, budget)) return true;
      }
      return false;
    }
    const proto = Object.getPrototypeOf(value);
    if (proto !== Object.prototype && proto !== null) return true;
    for (const key of Object.keys(value)) {
      if (!key.isWellFormed() || key === "$serde_json::private::Number") return true;
      const desc = Object.getOwnPropertyDescriptor(value, key);
      if (!desc || !Object.hasOwn(desc, "value")) return true;
      if (hasMalformedArgValue(desc.value, depth + 1, seen, budget)) return true;
    }
    return false;
  } finally {
    seen.delete(value);
  }
}

function hasMalformedArguments(args: unknown): boolean {
  if (typeof args !== "object" || args === null || Array.isArray(args)) return true;
  return hasMalformedArgValue(args, 0, new Set(), { remaining: MAX_ARG_NODES });
}

function criticalInspection(call: Call): boolean {
  return (
    call.highImpact ||
    call.externalEgress ||
    call.modelRoute ||
    call.memoryWrite ||
    !isSafeCanonicalInt(call.trustTier) ||
    call.trustTier >= 2 ||
    call.mnpi
  );
}

export function decide(call: Call): Decision {
  const steps: GateStep[] = [];
  const notes: string[] = [];
  const taintedFlag = !call.taintRecordPresent || call.tainted;
  let tainted = taintedFlag;
  if (!call.taintRecordPresent) notes.push("No taint record. A missing record counts as tainted.");
  const spotlighted: string[] = [];
  let holds: string[] = [];
  let rule: string | undefined;
  let token: Token | undefined;
  let digest: string | undefined;
  let outcome: string | undefined;

  const safeSeq = isSafeCanonicalInt(call.seq) && call.seq >= 1 ? call.seq : 1;
  const safeTime = isSafeCanonicalInt(call.now) && call.now >= 0 ? call.now : 0;

  const receiptFor = (decision: Decision["decision"], http: number, reason: string): SealedReceipt =>
    sealReceipt({
      seq: safeSeq,
      prev: safeReceiptString(call.prevHash ?? GENESIS),
      time: safeTime,
      traceId: safeReceiptString(call.traceId),
      txn: safeReceiptString(call.txn),
      sub: safeReceiptString(call.sub),
      actor: safeReceiptString(call.actor),
      tool: safeReceiptString(call.tool),
      decision,
      reason,
      http,
      rule,
      outcome,
    });

  const finish = (
    upto: number,
    status: GateStep["status"],
    reason: string,
    detail: string,
    decision: Decision["decision"],
    http: number,
  ): Decision => {
    steps.push({ gate: upto, name: GATE_NAMES[upto - 1]!, status, reason, detail });
    for (let gate = upto + 1; gate <= 8; gate++) {
      steps.push({ gate, name: GATE_NAMES[gate - 1]!, status: "skip", reason: "not_reached", detail: "Not evaluated." });
    }
    return {
      steps,
      decision,
      http,
      retryAfter: retryAfterFor(http),
      reason,
      rule,
      token,
      digest,
      receipt: receiptFor(decision, http, reason),
      notes,
      tainted,
      spotlighted,
      holds,
      outcome,
    };
  };

  const pass = (gate: number, detail: string) => {
    steps.push({ gate, name: GATE_NAMES[gate - 1]!, status: "pass", reason: "ok", detail });
  };

  if (!call.authenticated) {
    return finish(1, "stop", "unauthenticated", "No workload identity and no user token.", "deny", 401);
  }
  pass(1, "Peer identity bound. Caller-supplied identity headers are not trusted.");

  if (call.treeRevoked) {
    return finish(2, "stop", "revoked", "The delegation tree is on the in-memory revocation list.", "deny", 401);
  }
  if (call.presented) {
    const header = verifyTokenHeader(call.presented.header);
    if (!header.ok) {
      return finish(2, "stop", header.reason, "Token header is not an access token signed with a pinned algorithm.", "deny", 401);
    }
    if (!isSafeCanonicalInt(call.now)) {
      return finish(2, "stop", "malformed", "Request timestamp must be a canonical integer.", "deny", 400);
    }
    if (!isSafeCanonicalInt(call.presented.exp) || call.now >= call.presented.exp) {
      return finish(2, "stop", "expired", "Delegation tokens live at most 60 seconds.", "deny", 401);
    }
    if (call.presented.aud !== call.presented.expectedAud) {
      return finish(2, "stop", "audience", "The token names a different audience.", "deny", 401);
    }
    if (!call.presented.cnfProof) {
      return finish(2, "stop", "unbound", "The presenter did not prove the key in cnf.", "deny", 401);
    }
  }
  pass(2, "Signature, audience, expiry, key binding and the revocation set all hold.");

  if (call.rateLimited || !call.budgetOk) {
    return finish(3, "stop", "budget", "Rate, bulkhead or call budget exhausted.", "deny", 429);
  }
  pass(3, "Bulkhead, rate and call budget reserved.");

  if (!isSafeCanonicalInt(call.bytes) || !isSafeCanonicalInt(call.limit) || call.bytes < 0 || call.limit < 0) {
    return finish(4, "stop", "malformed", "Request size and route limit must be non-negative canonical integers.", "deny", 400);
  }
  if (call.bytes > call.limit) {
    return finish(4, "stop", "too_large", "The body is over the route limit.", "deny", 413);
  }
  if (
    call.duplicateKeys ||
    !call.headerAgrees ||
    hasLoneSurrogate(call) ||
    hasMalformedReceiptFields(call) ||
    hasMalformedArguments(call.arguments)
  ) {
    return finish(4, "stop", "malformed", "Duplicate keys, lone surrogates, non-canonical arguments/timestamps, or a header that disagrees with the body.", "deny", 400);
  }
  if (!call.schemaOk) {
    return finish(4, "stop", "schema", "Arguments do not match the pinned schema.", "deny", 400);
  }
  if (!call.pinOk) {
    return finish(4, "stop", "pin_mismatch", "The tool definition drifted from the approved pin. It is hidden.", "deny", 403);
  }
  pass(4, "Canonical request, schema and pin agree.");

  // TG-AUD-044: Keep caller arguments and gateway-verified facts in separate null-prototype maps.
  const attributes: Record<string, unknown> = Object.create(null);
  for (const key of Object.keys(call.arguments)) {
    if (!RESERVED_GATEWAY_FACT_KEYS.has(key)) {
      attributes[key] = Object.getOwnPropertyDescriptor(call.arguments, key)?.value;
    }
  }
  const facts: Record<string, unknown> = Object.create(null);
  facts.tainted = tainted ? 1 : 0;
  facts.sensitive = call.sensitive ? 1 : 0;
  facts.trust_tier = call.trustTier;
  facts.high_impact = call.highImpact ? 1 : 0;
  facts.external_egress = call.externalEgress ? 1 : 0;
  facts.memory_write = call.memoryWrite ? 1 : 0;
  facts.model_route = call.modelRoute ? 1 : 0;
  facts.mnpi = call.mnpi ? 1 : 0;
  facts.new_delegation = call.newDelegation ? 1 : 0;
  facts.freshness_age_seconds = call.freshnessAgeSeconds;
  const policyInput: PolicyInput = { tool: call.tool, action_class: call.actionClass, attributes, facts };
  const policy = evaluatePolicy(policyInput, call.rules, call.advisor);
  if (policy.kind === "deny") {
    rule = policy.ruleId;
    return finish(5, "stop", policy.reason, "A permit did not survive the floor, team policy and the advisor. An evaluation error is a deny.", "deny", 403);
  }
  if (policy.kind === "unavailable") {
    return finish(5, "stop", policy.reason, "The policy advisor missed its deadline. This is an outage, not a refusal.", "unavailable", 503);
  }
  if (policy.kind === "require_approval") holds = [...policy.holds];
  pass(5, holds.length ? `Held by ${holds.join(", ")}. A permit exists, so the hold is not in vain.` : "Floor, team policy and advisor all let the call through.");

  for (const block of call.zones) {
    if (block.zone === 3) spotlighted.push(spotlight(block.text, call.spotlightSeed));
  }
  if (spotlighted.length) notes.push("Zone 3 content is spotlighted. It cannot instruct.");

  if (call.fastPath === "block") {
    return finish(6, "stop", "inspection_block", "The fast path blocked the content.", "deny", 403);
  }
  if (call.fastPath === "down") {
    if (criticalInspection(call)) {
      return finish(6, "stop", "fast_path_unavailable", "The fast path is down on a route that cannot skip it. Retry-After applies. This is not a refusal.", "unavailable", 503);
    }
    if (!call.passTainted) {
      return finish(6, "stop", "fast_path_unavailable", "The route did not set pass_tainted.", "unavailable", 503);
    }
    notes.push("Fast path missed. The route set pass_tainted, so this decision is tainted and the call continues.");
    tainted = true;
  }
  if (call.fastPath === "unsure") holds = [...holds, "fast_path_unsure"];
  if (call.deepPath === "not_aligned") {
    return finish(6, "stop", "not_aligned", "The auditor model is not aligned with the user's verified goal. A model cannot grant.", "deny", 403);
  }
  if (call.deepPath === "unsure") holds = [...holds, "deep_path_unsure"];
  if (call.deepPath === "down" && criticalInspection(call)) {
    if (call.approvalQueueFull) {
      return finish(6, "stop", "deep_path_unavailable", "The auditor is down and the approval queue is at its limit.", "unavailable", 503);
    }
    holds = [...holds, "deep_path_down"];
    notes.push("The auditor is down. The critical call is held for a person. It is not waved through.");
  }
  if (call.deepPath === "slow" && criticalInspection(call)) {
    holds = [...holds, "audit_pending"];
  }
  pass(6, spotlighted.length ? "Zone 3 spotlighted. Inspection did not grant anything." : "Inspection did not restrict the call.");

  if (
    (call.highImpact || call.newDelegation || Boolean(call.exchange)) &&
    (!Number.isFinite(call.freshnessAgeSeconds) ||
      call.freshnessAgeSeconds < 0 ||
      call.freshnessAgeSeconds > freshnessLimit(call.mode))
  ) {
    return finish(7, "stop", "stale_freshness", `The signed freshness timestamp is outside 0..=${freshnessLimit(call.mode)}s for ${call.mode} mode.`, "unavailable", 503);
  }

  if (call.velocity) {
    const reserved = reserve(call.velocity.window, call.velocity.amountMinor);
    if (!reserved.ok) {
      return finish(7, "stop", "cumulative_ceiling", "The running total would pass the window. Splitting a transfer does not.", "deny", 403);
    }
  }

  if (holds.length > 0) {
    let subject: ApprovalSubject | null;
    try {
      subject = approvalSubjectFor(call, holds);
    } catch {
      return finish(
        7,
        "stop",
        "malformed",
        "Call arguments are outside the canonical approval digest domain.",
        "deny",
        400,
      );
    }
    if (
      call.approval &&
      (call.approval.actorChain.sub !== call.actor ||
        !call.approval.target ||
        (call.exchange !== undefined
          ? call.approval.target !== call.exchange.newAudience ||
            !actorChainsEqual(call.approval.actorChain.act, call.exchange.parent.act)
          : call.presented !== null && call.approval.target !== call.presented.expectedAud))
    ) {
      return finish(7, "stop", "approval_mismatch", "The approval actor chain or target does not match this call.", "deny", 403);
    }
    if (!call.approval || call.approval.presentedDigest === undefined || !subject) {
      if (subject) {
        try {
          digest = approvalDigest(subject);
        } catch {
          return finish(
            7,
            "stop",
            "malformed",
            "Approval subject cannot be canonicalized.",
            "deny",
            400,
          );
        }
      }
      notes.push("The ticket pauses the call. The approver signs H, not a paraphrase.");
      steps.push({ gate: 7, name: GATE_NAMES[6], status: "hold", reason: "approval_pending", detail: `Waiting on ${holds.join(", ")}.` });
      steps.push({ gate: 8, name: GATE_NAMES[7], status: "skip", reason: "not_reached", detail: "Nothing is dispatched until the approval is checked." });
      return {
        steps,
        decision: "require_approval",
        http: 403,
        retryAfter: retryAfterFor(403),
        reason: "approval_pending",
        rule: holds[0],
        ...(digest === undefined ? {} : { digest }),
        receipt: receiptFor("require_approval", 403, "approval_pending"),
        notes,
        tainted,
        spotlighted,
        holds,
      };
    }
    const verdict = checkApproval({
      subject,
      presentedDigest: call.approval.presentedDigest,
      now: call.now,
      used: call.approval.used,
      challengeAgeSeconds: call.approval.challengeAgeSeconds,
      code: call.approval.code,
    });
    if (!verdict.ok) {
      return finish(7, "stop", verdict.reason, "The signature is not an approval of this exact request.", "deny", 403);
    }
    digest = verdict.digest;
    notes.push("Approval checked again at the mint. H matches the stored request.");
  }

  if (holds.length === 0 && call.exchange?.approvalDigest !== undefined) {
    return finish(7, "stop", "approval_mismatch", "An unheld call cannot mint an approval-bound token.", "deny", 403);
  }

  if (holds.length > 0 && call.exchange) {
    if (!call.exchange.approvalDigest || !digest || !constantTimeEqual(call.exchange.approvalDigest, digest)) {
      return finish(7, "stop", "approval_mismatch", "The exchange approval digest does not match H.", "deny", 403);
    }
  }

  if (call.wal !== "ok" && (call.highImpact || Boolean(digest) || Boolean(call.exchange))) {
    return finish(7, "stop", "wal_unavailable", "The dispatch intent could not be made durable. Nothing was sent.", "unavailable", 503);
  }

  if (call.exchange) {
    if (
      call.exchange.parent.sub !== call.sub ||
      call.exchange.tree.sub !== call.sub ||
      call.exchange.parent.txn !== call.txn ||
      call.exchange.tree.txn !== call.txn ||
      call.exchange.now !== call.now ||
      call.exchange.audienceIdentity !== call.actor
    ) {
      return finish(7, "stop", "actor_mismatch", "The exchange subject, delegation tree, clock, or audience identity disagrees with the call.", "deny", 403);
    }
    const exchanged = exchange(call.exchange, digest !== undefined ? { digest } : null);
    if (!exchanged.ok) {
      return finish(7, "stop", exchanged.error, "The token exchange refused. Authority did not narrow.", "deny", exchanged.http);
    }
    token = exchanged.token;
    notes.push(`Minted a ${token.exp - token.iat}s token for one audience, hops_left ${token.hops_left}.`);
  }

  if (call.dispatch === "unknown") {
    outcome = "unknown";
    pass(7, "The request was sent. No answer came back. There is no automatic retry.");
    steps.push({
      gate: 8,
      name: GATE_NAMES[7],
      status: "stop",
      reason: "outcome_unknown",
      detail: "The receipt records unknown, with the operation id. It is not reported as an outage to retry.",
    });
    return {
      steps,
      decision: "unknown",
      http: 504,
      retryAfter: retryAfterFor(504),
      reason: "outcome_unknown",
      rule,
      token,
      digest,
      receipt: receiptFor("unknown", 504, "outcome_unknown"),
      notes,
      tainted,
      spotlighted,
      holds,
      outcome,
    };
  }

  if (call.dispatch === "rejected") outcome = "rejected";
  if (call.dispatch === "committed") outcome = "committed";
  pass(7, token ? "Intent durable, token minted, stored request forwarded byte for byte." : "No mint was required. The stored request is what will be sent.");
  pass(8, "Response path closed the intent and sealed the receipt.");
  return {
    steps,
    decision: "allow",
    http: 200,
    retryAfter: retryAfterFor(200),
    reason: outcome ?? "forwarded",
    rule,
    token,
    digest,
    receipt: receiptFor("allow", 200, outcome ?? "forwarded"),
    notes,
    tainted,
    spotlighted,
    holds,
    outcome,
  };
}
