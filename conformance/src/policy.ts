/** Policy composition. Cedar is the only permit. Advisors only restrict. An error is a deny. */

export class PolicyError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "PolicyError";
  }
}

export type RuleEffect = "forbid" | "permit" | "require_approval";

export interface Rule {
  id: string;
  layer: "floor" | "team";
  effect: RuleEffect;
  action_class?: string;
  tool?: string;
  /** Every clause must hold. A missing attribute fails closed: restricts, never permits. */
  when?: Record<string, { gt?: number; lt?: number; eq?: number }>;
}

export interface PolicyInput {
  tool: string;
  action_class: string;
  attributes: Record<string, unknown>;
  /** Optional separated gateway facts namespace so caller arguments can never shadow facts (TG-AUD-044). */
  facts?: Record<string, unknown>;
}

export interface Advisor {
  effect: "allow" | "deny" | "require_approval" | "other";
  ruleId?: string;
  unusable?: boolean;
}

export type PolicyResult =
  | { kind: "allow" }
  | { kind: "deny"; reason: "floor" | "team_forbid" | "no_permit" | "advisor" | "policy_error"; ruleId?: string; http: 403 }
  | { kind: "require_approval"; holds: string[] }
  | { kind: "unavailable"; http: 503; reason: "advisor_timeout" };

function lookup(input: PolicyInput, path: string): unknown {
  if (path.startsWith("facts.")) {
    const key = path.slice("facts.".length);
    const facts = input.facts;
    if (facts && Object.hasOwn(facts, key)) return Object.getOwnPropertyDescriptor(facts, key)?.value;
    return undefined;
  }
  if (path.startsWith("args.")) {
    const key = path.slice("args.".length);
    return Object.hasOwn(input.attributes, key) ? Object.getOwnPropertyDescriptor(input.attributes, key)?.value : undefined;
  }
  // When `facts` is supplied, gateway facts always take precedence over caller arguments (TG-AUD-044).
  if (input.facts && Object.hasOwn(input.facts, path)) {
    return Object.getOwnPropertyDescriptor(input.facts, path)?.value;
  }
  return Object.hasOwn(input.attributes, path) ? Object.getOwnPropertyDescriptor(input.attributes, path)?.value : undefined;
}

function matches(rule: Rule, input: PolicyInput): boolean {
  if (rule.tool !== undefined && rule.tool !== input.tool) return false;
  if (rule.action_class !== undefined && rule.action_class !== input.action_class) return false;
  if (!rule.when) return true;
  let allMatched = true;
  for (const path of Object.keys(rule.when)) {
    const clause = Object.getOwnPropertyDescriptor(rule.when, path)?.value as { gt?: number; lt?: number; eq?: number } | undefined;
    if (!clause) continue;
    const value = lookup(input, path);
    if (value === undefined) {
      if (rule.effect === "permit") allMatched = false;
      continue;
    }
    if (typeof value !== "number" || !Number.isFinite(value)) throw new PolicyError(`bad type at ${path}`);
    if (clause.gt !== undefined && !(value > clause.gt)) allMatched = false;
    if (clause.lt !== undefined && !(value < clause.lt)) allMatched = false;
    if (clause.eq !== undefined && value !== clause.eq) allMatched = false;
  }
  return allMatched;
}

function deny(reason: "floor" | "team_forbid" | "no_permit" | "advisor" | "policy_error", ruleId?: string): PolicyResult {
  return { kind: "deny", reason, ruleId, http: 403 };
}

/**
 * Floor forbids first. Team policy next. The advisor only if Cedar would
 * let the call through. Holds are the union. If the call would still be
 * denied once every hold is imagined satisfied, it is denied now.
 */
export function evaluatePolicy(input: PolicyInput, rules: Rule[], advisor?: Advisor | "down"): PolicyResult {
  try {
    for (const rule of rules) {
      if (rule.effect === "permit" && !rule.tool && !rule.action_class) {
        throw new PolicyError(`unscoped permit ${rule.id}`);
      }
    }
    const floor = rules.filter((rule) => rule.layer === "floor");
    const team = rules.filter((rule) => rule.layer === "team");

    for (const rule of floor) {
      if (rule.effect === "forbid" && matches(rule, input)) return deny("floor", rule.id);
    }

    const holds: string[] = [];
    for (const rule of floor) {
      if (rule.effect === "require_approval" && matches(rule, input)) holds.push(rule.id);
    }

    let permitted = false;
    for (const rule of team) {
      if (rule.effect === "forbid" && matches(rule, input)) return deny("team_forbid", rule.id);
      if (rule.effect === "permit" && matches(rule, input)) permitted = true;
      if (rule.effect === "require_approval" && matches(rule, input)) holds.push(rule.id);
    }
    if (!permitted) return deny("no_permit");

    const still = evaluateAssumingHolds(input, rules);
    if (still.kind === "deny") return still;

    if (advisor === "down") return { kind: "unavailable", http: 503, reason: "advisor_timeout" };
    if (advisor) {
      if (advisor.unusable || (advisor.effect !== "allow" && advisor.effect !== "deny" && advisor.effect !== "require_approval")) {
        return deny("policy_error", advisor.ruleId ?? "advisor");
      }
      if (advisor.effect === "deny") return deny("advisor", advisor.ruleId);
      if (advisor.effect === "require_approval") {
        if (!advisor.ruleId) return deny("policy_error", "advisor");
        holds.push(advisor.ruleId);
      }
    }

    if (holds.length > 0) return { kind: "require_approval", holds };
    return { kind: "allow" };
  } catch (error) {
    if (error instanceof PolicyError) return deny("policy_error");
    throw error;
  }
}

function evaluateAssumingHolds(input: PolicyInput, rules: Rule[]): PolicyResult {
  const floor = rules.filter((rule) => rule.layer === "floor" && rule.effect === "forbid");
  const team = rules.filter((rule) => rule.layer === "team" && rule.effect !== "require_approval");
  for (const rule of floor) {
    if (matches(rule, input)) return deny("floor", rule.id);
  }
  let permitted = false;
  for (const rule of team) {
    if (rule.effect === "forbid" && matches(rule, input)) return deny("team_forbid", rule.id);
    if (rule.effect === "permit" && matches(rule, input)) permitted = true;
  }
  if (!permitted) return deny("no_permit");
  return { kind: "allow" };
}
