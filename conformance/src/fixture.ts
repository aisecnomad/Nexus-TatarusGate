/**
 * JSON form of a decision-contract call.
 *
 * A consumer parses this file, runs its own decision function, and compares
 * the verdict. The parser rejects unknown keys, non-finite numbers, and any
 * object whose prototype is not the ordinary one. Maps are JSON objects.
 * Sets are JSON arrays. Nothing in the file is executable.
 */

import type { Actor, ExchangeInput, Token, Tree } from "./delegation.ts";
import type { Call, DeepPath, FastPath, Mode, PresentedToken } from "./decide.ts";
import type { Rule } from "./policy.ts";
import type { Json } from "./canonical.ts";

export class FixtureError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "FixtureError";
  }
}

const MODES = ["gateway", "sidecar", "middleware"] as const;
const FAST = ["ok", "block", "unsure", "down"] as const;
const DEEP = ["ok", "not_aligned", "unsure", "down", "slow", "skipped"] as const;
const TIERS = [0, 1, 2, 3] as const;
const CALLEES = ["agent", "agentic_tool", "tool", "model"] as const;
const EFFECTS = ["read_only", "additive", "destructive"] as const;
const ACTION_CLASSES = [
  "code_execution",
  "financial_transaction",
  "production_filesystem",
  "production_database",
  "external_sink",
  "internal_record",
] as const;
const LAYERS = ["floor", "team"] as const;
const RULE_EFFECTS = ["forbid", "permit", "require_approval"] as const;
const ADVISOR_EFFECTS = ["allow", "deny", "require_approval", "other"] as const;
const WALS = ["ok", "down"] as const;
const DISPATCH = ["committed", "rejected", "unknown"] as const;

function fail(message: string): never {
  throw new FixtureError(message);
}

function plain(value: unknown, where: string): Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) fail(`${where} is not an object`);
  const proto = Object.getPrototypeOf(value);
  if (proto !== Object.prototype && proto !== null) fail(`${where} has an unexpected prototype`);
  return value as Record<string, unknown>;
}

function isPrototypeKey(key: string): boolean {
  return key === "__proto__" || key === "constructor" || key === "prototype";
}

function take(value: unknown, where: string, required: readonly string[], optional: readonly string[] = []): Record<string, unknown> {
  const record = plain(value, where);
  const allowed = new Set([...required, ...optional]);
  for (const key of Object.keys(record)) {
    if (isPrototypeKey(key)) fail(`${where} contains ${key}`);
    if (!allowed.has(key)) fail(`${where} has unknown key ${key}`);
  }
  for (const key of required) {
    if (!Object.hasOwn(record, key)) fail(`${where} is missing ${key}`);
  }
  return record;
}

function text(value: unknown, where: string): string {
  if (typeof value !== "string" || value.length > 4096 || !value.isWellFormed()) fail(where);
  return value;
}

function integer(value: unknown, where: string): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || Object.is(value, -0)) fail(where);
  return value;
}

function flag(value: unknown, where: string): boolean {
  if (typeof value !== "boolean") fail(where);
  return value;
}

function choice<T extends string>(value: unknown, allowed: readonly T[], where: string): T {
  if (typeof value !== "string" || !(allowed as readonly string[]).includes(value)) fail(where);
  return value as T;
}

function list(value: unknown, where: string, limit = 64): unknown[] {
  if (!Array.isArray(value) || value.length > limit) fail(where);
  return value;
}

function has(record: Record<string, unknown>, key: string): boolean {
  return Object.hasOwn(record, key);
}

function decodeActor(value: unknown, depth = 0): Actor {
  if (depth >= 8) fail("actor chain is too deep");
  const record = take(value, "actor", ["sub"], ["act"]);
  const actor: Actor = { sub: text(record.sub, "actor.sub") };
  if (has(record, "act")) actor.act = decodeActor(record.act, depth + 1);
  return actor;
}

function decodeStringList(value: unknown, where: string): string[] {
  return list(value, where, 32).map((item, index) => text(item, `${where}[${index}]`));
}

function decodeScopeMap(value: unknown, where: string): Record<string, string[]> {
  const record = plain(value, where);
  const keys = Object.keys(record);
  if (keys.length > 32) fail(where);
  const out: Record<string, string[]> = Object.create(null);
  for (const key of keys) {
    if (isPrototypeKey(key) || key.length > 512 || !key.isWellFormed()) fail(where);
    out[key] = decodeStringList(record[key], `${where}.${key}`);
  }
  return out;
}

function decodeToken(value: unknown): Token {
  const record = take(value, "token", [
    "iss", "sub", "client_id", "aud", "iat", "exp", "jti", "txn", "scope", "hops_left", "pod_uid", "cnf", "act",
  ], ["approval"]);
  const cnf = take(record.cnf, "token.cnf", ["x5t#S256"]);
  const token: Token = {
    iss: text(record.iss, "token.iss"),
    sub: text(record.sub, "token.sub"),
    client_id: text(record.client_id, "token.client_id"),
    aud: text(record.aud, "token.aud"),
    iat: integer(record.iat, "token.iat"),
    exp: integer(record.exp, "token.exp"),
    jti: text(record.jti, "token.jti"),
    txn: text(record.txn, "token.txn"),
    scope: text(record.scope, "token.scope"),
    hops_left: integer(record.hops_left, "token.hops_left"),
    pod_uid: text(record.pod_uid, "token.pod_uid"),
    cnf: { "x5t#S256": text(cnf["x5t#S256"], "token.cnf") },
    act: decodeActor(record.act),
  };
  if (has(record, "approval")) token.approval = text(record.approval, "token.approval");
  return token;
}

function decodeTree(value: unknown): Tree {
  const record = take(value, "tree", [
    "txn", "sub", "expiresAt", "revoked", "targets", "rootScopes", "policyMax", "taintRecordPresent", "tainted", "sensitive",
  ]);
  return {
    txn: text(record.txn, "tree.txn"),
    sub: text(record.sub, "tree.sub"),
    expiresAt: integer(record.expiresAt, "tree.expiresAt"),
    revoked: flag(record.revoked, "tree.revoked"),
    targets: decodeStringList(record.targets, "tree.targets"),
    rootScopes: decodeScopeMap(record.rootScopes, "tree.rootScopes"),
    policyMax: decodeScopeMap(record.policyMax, "tree.policyMax"),
    taintRecordPresent: flag(record.taintRecordPresent, "tree.taintRecordPresent"),
    tainted: flag(record.tainted, "tree.tainted"),
    sensitive: flag(record.sensitive, "tree.sensitive"),
  };
}

function decodeExchange(value: unknown): ExchangeInput {
  const record = take(value, "exchange", [
    "parent", "tree", "now", "ttlSeconds", "jti", "podUid", "presenterSpiffeId", "presenterThumbprint",
    "exchangerSpiffeId", "audienceIdentity", "childThumbprint", "newAudience", "requestedScopes",
    "calleeKind", "clientId", "effect", "actionClass",
  ], ["claimedActor", "claimedTenant", "approvalDigest"]);
  const input: ExchangeInput = {
    parent: decodeToken(record.parent),
    tree: decodeTree(record.tree),
    now: integer(record.now, "exchange.now"),
    ttlSeconds: integer(record.ttlSeconds, "exchange.ttlSeconds"),
    jti: text(record.jti, "exchange.jti"),
    podUid: text(record.podUid, "exchange.podUid"),
    presenterSpiffeId: text(record.presenterSpiffeId, "exchange.presenterSpiffeId"),
    presenterThumbprint: text(record.presenterThumbprint, "exchange.presenterThumbprint"),
    exchangerSpiffeId: text(record.exchangerSpiffeId, "exchange.exchangerSpiffeId"),
    audienceIdentity: text(record.audienceIdentity, "exchange.audienceIdentity"),
    childThumbprint: text(record.childThumbprint, "exchange.childThumbprint"),
    newAudience: text(record.newAudience, "exchange.newAudience"),
    requestedScopes: decodeStringList(record.requestedScopes, "exchange.requestedScopes"),
    calleeKind: choice(record.calleeKind, CALLEES, "exchange.calleeKind"),
    clientId: text(record.clientId, "exchange.clientId"),
    effect: choice(record.effect, EFFECTS, "exchange.effect"),
    actionClass: choice(record.actionClass, ACTION_CLASSES, "exchange.actionClass"),
  };
  if (has(record, "claimedActor")) input.claimedActor = text(record.claimedActor, "exchange.claimedActor");
  if (has(record, "claimedTenant")) input.claimedTenant = text(record.claimedTenant, "exchange.claimedTenant");
  if (has(record, "approvalDigest")) input.approvalDigest = text(record.approvalDigest, "exchange.approvalDigest");
  return input;
}

function decodeRule(value: unknown, index: number): Rule {
  const where = `rules[${index}]`;
  const record = take(value, where, ["id", "layer", "effect"], ["action_class", "tool", "when"]);
  const rule: Rule = {
    id: text(record.id, `${where}.id`),
    layer: choice(record.layer, LAYERS, `${where}.layer`),
    effect: choice(record.effect, RULE_EFFECTS, `${where}.effect`),
  };
  if (has(record, "action_class")) rule.action_class = text(record.action_class, `${where}.action_class`);
  if (has(record, "tool")) rule.tool = text(record.tool, `${where}.tool`);
  if (rule.effect === "permit" && !rule.action_class && !rule.tool) {
    fail(`${where} unscoped permit requires tool or action_class`);
  }
  if (has(record, "when")) {
    const when = plain(record.when, `${where}.when`);
    const whenKeys = Object.keys(when);
    if (whenKeys.length === 0 || whenKeys.length > 32) fail(`${where}.when`);
    const decoded: NonNullable<Rule["when"]> = Object.create(null);
    for (const key of whenKeys) {
      if (isPrototypeKey(key)) fail(`${where}.when contains ${key}`);
      if (key.length > 256 || !key.isWellFormed()) fail(`${where}.when.${key}`);
      const clause = take(when[key], `${where}.when.${key}`, [], ["gt", "lt", "eq"]);
      if (!has(clause, "gt") && !has(clause, "lt") && !has(clause, "eq")) fail(`${where}.when.${key} is empty`);
      decoded[key] = {};
      if (has(clause, "gt")) decoded[key].gt = integer(clause.gt, `${where}.when.${key}.gt`);
      if (has(clause, "lt")) decoded[key].lt = integer(clause.lt, `${where}.when.${key}.lt`);
      if (has(clause, "eq")) decoded[key].eq = integer(clause.eq, `${where}.when.${key}.eq`);
    }
    rule.when = decoded;
  }
  return rule;
}

function decodeArguments(value: unknown): Record<string, string | number | boolean | null> {
  const record = plain(value, "arguments");
  const out: Record<string, string | number | boolean | null> = Object.create(null);
  for (const key of Object.keys(record)) {
    if (isPrototypeKey(key) || key.length > 256 || !key.isWellFormed()) fail("arguments");
    const item = record[key];
    if (typeof item === "string") {
      if (item.length > 4096 || !item.isWellFormed()) fail("arguments");
      out[key] = item;
    } else if (typeof item === "boolean" || item === null) {
      out[key] = item;
    } else if (typeof item === "number" && Number.isSafeInteger(item) && !Object.is(item, -0)) {
      out[key] = item;
    } else {
      fail(`arguments.${key} is outside the digest domain`);
    }
  }
  return out;
}

function decodePresented(value: unknown): PresentedToken | null {
  if (value === null) return null;
  const record = take(value, "presented", ["header", "exp", "aud", "expectedAud", "cnfProof"]);
  const header = take(record.header, "presented.header", [], ["typ", "alg"]);
  const presented: PresentedToken = {
    header: {},
    exp: integer(record.exp, "presented.exp"),
    aud: text(record.aud, "presented.aud"),
    expectedAud: text(record.expectedAud, "presented.expectedAud"),
    cnfProof: flag(record.cnfProof, "presented.cnfProof"),
  };
  if (has(header, "typ")) presented.header.typ = text(header.typ, "presented.header.typ");
  if (has(header, "alg")) presented.header.alg = text(header.alg, "presented.header.alg");
  return presented;
}

function normalize(value: unknown): unknown {
  if (value === null || typeof value === "boolean") return value;
  if (typeof value === "string") {
    if (!value.isWellFormed()) fail("strings require paired Unicode surrogates");
    return value;
  }
  if (typeof value === "number") return integer(value, "number");
  if (Array.isArray(value)) return list(value, "array").map(normalize);
  if (typeof value === "object") {
    const record = plain(value, "value");
    const out: Record<string, unknown> = {};
    for (const key of Object.keys(record).sort()) {
      if (!key.isWellFormed()) fail("strings require paired Unicode surrogates");
      if (!Object.hasOwn(record, key)) continue;
      const desc = Object.getOwnPropertyDescriptor(record, key);
      if (desc && desc.value !== undefined) {
        Object.defineProperty(out, key, {
          value: normalize(desc.value),
          enumerable: true,
          writable: true,
          configurable: true,
        });
      }
    }
    return out;
  }
  fail("unsupported value");
}

/** Stable JSON value. Unknown keys and unsafe numbers are refused by decodeCall. */
export function encodeCall(call: Call): Json {
  return normalize(decodeCall(normalize(call))) as Json;
}

export function decodeCall(value: unknown): Call {
  const record = take(value, "call", [
    "now", "traceId", "txn", "sub", "actor", "tool", "actionClass", "authenticated", "treeRevoked",
    "presented", "rateLimited", "budgetOk", "bytes", "limit", "duplicateKeys", "headerAgrees",
    "schemaOk", "pinOk", "mode", "freshnessAgeSeconds", "highImpact", "newDelegation", "externalEgress",
    "memoryWrite", "modelRoute", "mnpi", "trustTier", "passTainted", "taintRecordPresent", "tainted",
    "sensitive", "zones", "spotlightSeed", "fastPath", "deepPath", "approvalQueueFull", "arguments",
    "rules", "wal",
  ], ["advisor", "exchange", "approval", "velocity", "dispatch", "prevHash", "seq"]);

  const tier = integer(record.trustTier, "trustTier");
  if (!(TIERS as readonly number[]).includes(tier)) fail("trustTier");

  const call: Call = {
    now: integer(record.now, "now"),
    traceId: text(record.traceId, "traceId"),
    txn: text(record.txn, "txn"),
    sub: text(record.sub, "sub"),
    actor: text(record.actor, "actor"),
    tool: text(record.tool, "tool"),
    actionClass: text(record.actionClass, "actionClass"),
    authenticated: flag(record.authenticated, "authenticated"),
    treeRevoked: flag(record.treeRevoked, "treeRevoked"),
    presented: decodePresented(record.presented),
    rateLimited: flag(record.rateLimited, "rateLimited"),
    budgetOk: flag(record.budgetOk, "budgetOk"),
    bytes: integer(record.bytes, "bytes"),
    limit: integer(record.limit, "limit"),
    duplicateKeys: flag(record.duplicateKeys, "duplicateKeys"),
    headerAgrees: flag(record.headerAgrees, "headerAgrees"),
    schemaOk: flag(record.schemaOk, "schemaOk"),
    pinOk: flag(record.pinOk, "pinOk"),
    mode: choice(record.mode, MODES, "mode") satisfies Mode,
    freshnessAgeSeconds: integer(record.freshnessAgeSeconds, "freshnessAgeSeconds"),
    highImpact: flag(record.highImpact, "highImpact"),
    newDelegation: flag(record.newDelegation, "newDelegation"),
    externalEgress: flag(record.externalEgress, "externalEgress"),
    memoryWrite: flag(record.memoryWrite, "memoryWrite"),
    modelRoute: flag(record.modelRoute, "modelRoute"),
    mnpi: flag(record.mnpi, "mnpi"),
    trustTier: tier as 0 | 1 | 2 | 3,
    passTainted: flag(record.passTainted, "passTainted"),
    taintRecordPresent: flag(record.taintRecordPresent, "taintRecordPresent"),
    tainted: flag(record.tainted, "tainted"),
    sensitive: flag(record.sensitive, "sensitive"),
    zones: list(record.zones, "zones").map((zone, index) => {
      const item = take(zone, `zones[${index}]`, ["zone", "text"]);
      const code = integer(item.zone, `zones[${index}].zone`);
      if (code !== 1 && code !== 2 && code !== 3) fail(`zones[${index}].zone`);
      return { zone: code, text: text(item.text, `zones[${index}].text`) };
    }),
    spotlightSeed: text(record.spotlightSeed, "spotlightSeed"),
    fastPath: choice(record.fastPath, FAST, "fastPath") satisfies FastPath,
    deepPath: choice(record.deepPath, DEEP, "deepPath") satisfies DeepPath,
    approvalQueueFull: flag(record.approvalQueueFull, "approvalQueueFull"),
    arguments: decodeArguments(record.arguments),
    rules: list(record.rules, "rules", 32).map(decodeRule),
    wal: choice(record.wal, WALS, "wal"),
  };

  if (has(record, "advisor")) {
    if (record.advisor === "down") call.advisor = "down";
    else {
      const advisor = take(record.advisor, "advisor", ["effect"], ["ruleId", "unusable"]);
      call.advisor = { effect: choice(advisor.effect, ADVISOR_EFFECTS, "advisor.effect") };
      if (has(advisor, "ruleId")) call.advisor.ruleId = text(advisor.ruleId, "advisor.ruleId");
      if (has(advisor, "unusable")) call.advisor.unusable = flag(advisor.unusable, "advisor.unusable");
    }
  }
  if (has(record, "exchange")) call.exchange = decodeExchange(record.exchange);
  if (has(record, "approval")) {
    const approval = take(record.approval, "approval", [
      "toolPin", "target", "policyVersion", "nonce", "expiry", "used", "challengeAgeSeconds", "actorChain",
    ], ["idempotencyKey", "previewDigest", "presentedDigest", "code"]);
    call.approval = {
      toolPin: text(approval.toolPin, "approval.toolPin"),
      target: text(approval.target, "approval.target"),
      policyVersion: text(approval.policyVersion, "approval.policyVersion"),
      nonce: text(approval.nonce, "approval.nonce"),
      expiry: integer(approval.expiry, "approval.expiry"),
      used: flag(approval.used, "approval.used"),
      challengeAgeSeconds: integer(approval.challengeAgeSeconds, "approval.challengeAgeSeconds"),
      actorChain: decodeActor(approval.actorChain),
    };
    if (has(approval, "idempotencyKey")) call.approval.idempotencyKey = text(approval.idempotencyKey, "approval.idempotencyKey");
    if (has(approval, "previewDigest")) call.approval.previewDigest = text(approval.previewDigest, "approval.previewDigest");
    if (has(approval, "presentedDigest")) call.approval.presentedDigest = text(approval.presentedDigest, "approval.presentedDigest");
    if (has(approval, "code")) {
      const code = take(approval.code, "approval.code", ["key", "presented"]);
      call.approval.code = { key: text(code.key, "approval.code.key"), presented: text(code.presented, "approval.code.presented") };
    }
  }
  if (has(record, "velocity")) {
    const velocity = take(record.velocity, "velocity", ["window", "amountMinor"]);
    const window = take(velocity.window, "velocity.window", ["spentMinor", "ceilingMinor"]);
    call.velocity = {
      window: {
        spentMinor: integer(window.spentMinor, "velocity.window.spentMinor"),
        ceilingMinor: integer(window.ceilingMinor, "velocity.window.ceilingMinor"),
      },
      amountMinor: integer(velocity.amountMinor, "velocity.amountMinor"),
    };
  }
  if (has(record, "dispatch")) call.dispatch = choice(record.dispatch, DISPATCH, "dispatch");
  if (has(record, "prevHash")) call.prevHash = text(record.prevHash, "prevHash");
  if (has(record, "seq")) call.seq = integer(record.seq, "seq");
  return call;
}
