import { boundedSnapshot, requestBounds } from "./bounds.js";
import { compareText, digest } from "./canonical.js";
import type { Catalog } from "./catalog.js";
import {
  limitsHold,
  scopeCovers,
  scopeTouches,
  whenApplies,
  type LimitResult,
  type Properties,
  type ScopeResult,
} from "./engine/conditions.js";
import { PermitkitError } from "./errors.js";
import { exemptingRole, ruleTarget, type RuleTarget, type TargetSlot } from "./exemptions.js";
import { internalsOf, type CompiledPolicy, type DenyRule, type PolicyInternals } from "./policy.js";
import { reasonHints, type ReasonCode } from "./reasons.js";
import {
  accessRequest,
  requestChecksOf,
  type AccessRequest,
  type Actor,
  type PropertyValue,
  type RequestWithoutAction,
  type Subject,
} from "./request.js";
import { instant } from "./time.js";
import {
  append,
  bareObject,
  contains,
  defineData,
  freeze,
  isArray,
  isoOf,
  newSet,
  objectKeys,
  ownDataValue,
  setAdd,
  setHas,
  sorted,
  weakMapGet,
  weakMapSet,
} from "./intrinsics.js";
import { invalid, joined, type Check, type Issue } from "./validate.js";

export type Outcome = "allow" | "deny" | "approval_required";

export type MatchedRule =
  | { readonly kind: "grant"; readonly role: string; readonly id: string }
  | { readonly kind: "deny"; readonly id: string };

export interface ApprovalRequirement {
  readonly ruleId: string;
  readonly approvers: number;
  readonly approverRoles: readonly string[] | null;
  readonly requireProof: boolean;
  /** End of the approval window, as ISO 8601 UTC. */
  readonly expiresAt: string;
}

export interface Decision {
  readonly outcome: Outcome;
  /** True only for `allow`. `approval_required` is not allowed yet. */
  readonly allowed: boolean;
  readonly reason: ReasonCode;
  /** The deny rule that matched, or the grant that covered the request. */
  readonly rule: MatchedRule | null;
  readonly approval: ApprovalRequirement | null;
  readonly policy: { readonly version: string; readonly digest: string };
  /** Digest of the request, see requestDigest(). Null if the request was not valid. */
  readonly requestDigest: string | null;
}

/**
 * A decision from `decide(policy, request, { requestDigest: false })`. It has every field of a
 * Decision except `requestDigest`, which is absent: the request digest was not computed. Call
 * requestDigest() if you need it later, for example to collect approvals.
 */
export type DecisionWithoutDigest = Omit<Decision, "requestDigest">;

/** The part of a decision that one permission decides: no policy, no request digest. */
export type Verdict = Omit<Decision, "policy" | "requestDigest">;

export type TraceStep =
  | { step: "validate"; ok: boolean; issues: { path: string; message: string }[] }
  | { step: "policy_version"; ok: boolean; pinned: string | null; loaded: string }
  | { step: "permission"; ok: boolean; permission: string }
  | { step: "agent_grant"; ok: boolean; reason: ReasonCode | null; grantId: string | null }
  | {
      step: "deny_rule";
      id: string;
      /** True if the rule denies the request. */
      matched: boolean;
      /**
       * Only for a rule with `exemptRoles`: the exempt role that lifted the rule, or null.
       * Absent for a rule without them.
       */
      exemptedBy?: string | null;
    }
  | { step: "role"; role: string; known: boolean }
  | {
      step: "grant";
      role: string;
      id: string;
      result: "matched" | "assignment_scope_mismatch" | "scope_mismatch" | "limit_exceeded";
      detail: ScopeResult | LimitResult;
    }
  | {
      step: "agent_grant_entry";
      index: number;
      result: "matched" | "no_permission" | "scope_mismatch" | "limit_exceeded";
    }
  | { step: "separation_of_duties"; ok: boolean; conflictingRoles: string[] }
  | { step: "approval_rule"; id: string; applies: boolean };

export interface Explanation {
  readonly decision: Decision;
  readonly hint: string;
  readonly steps: readonly TraceStep[];
}

/**
 * Decides without the request digest. The decision is the same as without the option, but the
 * result has no `requestDigest` field. The digest is about half the cost of a decision; skip
 * it if you do not record or approve the decision. toDecisionRecord() refuses such a result.
 */
export function decide(
  policy: CompiledPolicy,
  request: unknown,
  options: { readonly requestDigest: false },
): DecisionWithoutDigest;
/**
 * Decides a request against a compiled policy. The result depends only on the policy and the
 * request (including context.now), so the same inputs always give the same decision.
 * Deny by default: without a covering grant the outcome is `deny`.
 */
export function decide(policy: CompiledPolicy, request: unknown): Decision;
// The options are a rest parameter, so decide.length stays 2 as in 0.1.0.
export function decide(
  policy: CompiledPolicy,
  request: unknown,
  ...rest: [options?: { readonly requestDigest: false }]
): Decision | DecisionWithoutDigest {
  // Index 0 only if it exists: an empty array would read index 0 through Array.prototype.
  const withDigest = digestWanted(rest.length > 0 ? rest[0] : undefined);
  return guarded(policy, withDigest, () => run(policy, request, undefined, withDigest));
}

/** Like decide(), plus every evaluation step and a fix hint for the reason code. */
export function explain(policy: CompiledPolicy, request: unknown): Explanation {
  const steps: TraceStep[] = [];
  const decision = guarded(policy, true, () => run(policy, request, steps, true));
  return { decision, hint: reasonHints[decision.reason], steps };
}

/**
 * False only for an own data property `requestDigest` that is exactly `false`. Any other options
 * value, also one that cannot be read, keeps the default: the digest is computed. An inherited
 * key is not read, so a changed Object.prototype cannot turn the digest off.
 */
function digestWanted(options: unknown): boolean {
  if (typeof options !== "object" || options === null) return true;
  try {
    return ownDataValue(options, "requestDigest") !== false;
  } catch {
    // A revoked Proxy or a throwing getOwnPropertyDescriptor trap.
    return true;
  }
}

/** The permission name of a request: `<resource.type>:<action.name>`. */
export function permissionOf(request: Pick<AccessRequest, "action" | "resource">): string {
  return `${request.resource.type}:${request.action.name}`;
}

/**
 * SHA-256 that identifies one request instance under one policy: principal, every actor with
 * the content of its grant (without revokedAt, which may change later), action, resource and
 * request time. Role assignments are not part of it; evaluateApprovals checks the requester's
 * roles again at evaluation time. Approvals and approval proofs bind to this value.
 * Throws PermitkitError `request_invalid` if the request does not match the schema.
 */
export function requestDigest(policy: CompiledPolicy, request: unknown): string {
  if (internalsOf(policy) === undefined) {
    throw new PermitkitError(
      "policy_unknown",
      "requestDigest() needs a policy from compilePolicy().",
    );
  }
  const parsed = parseRequestFor(policy.catalog, request);
  if (!parsed.ok) {
    throw new PermitkitError("request_invalid", "requestDigest() needs a valid request.");
  }
  try {
    return digestOfRequest(policy, parsed.request);
  } catch {
    throw new PermitkitError("request_invalid", "requestDigest() could not hash the request.");
  }
}

export type ParsedRequest =
  { ok: true; request: AccessRequest } | { ok: false; issues: { path: string; message: string }[] };

/**
 * Size guard plus validation. Never throws, also not for hostile getters or proxies. Without a
 * catalogue, no resource property may hold a list.
 */
export function parseRequest(input: unknown): ParsedRequest {
  return parseWith(accessRequest, input);
}

/**
 * parseRequest() with the list properties of a catalogue: a property holds a list exactly where
 * the catalogue declares it in `listScopes` of the resource type. Every entry point with a policy
 * parses through this. Not part of the public API.
 */
export function parseRequestFor(catalog: Catalog, input: unknown): ParsedRequest {
  return parseWith(requestChecksOf(catalog).accessRequest, input);
}

/** Size guard plus a request validator. Never throws. Not part of the public API. */
export function parseWith(check: Check<AccessRequest>, input: unknown): ParsedRequest {
  try {
    return parseRequestUnguarded(check, input);
  } catch {
    // Polluted built-in prototypes can break array methods used below. Built without them.
    return { ok: false, issues: [{ path: "", message: "The input could not be validated." }] };
  }
}

function parseRequestUnguarded(check: Check<AccessRequest>, input: unknown): ParsedRequest {
  const snapshot = boundedSnapshot(input, requestBounds);
  if (snapshot === undefined) return { ok: false, issues: [{ path: "", message: oversized }] };
  const found: Issue[] = [];
  const request = check(snapshot, null, found);
  if (request !== invalid) return { ok: true, request };
  const issues: { path: string; message: string }[] = [];
  for (let index = 0; index < found.length; index += 1) {
    const item = found[index];
    if (item !== undefined) append(issues, { path: joined(item.path, "."), message: item.message });
  }
  return { ok: false, issues };
}

/** What one deny rule does to a request. */
export interface DenyVerdict {
  /** True if the rule denies the request. */
  readonly denies: boolean;
  /** The exempt role that lifted a rule that would otherwise deny, or null. */
  readonly exemptedBy: string | null;
}

const notApplied: DenyVerdict = freeze({ denies: false, exemptedBy: null });
const applied: DenyVerdict = freeze({ denies: true, exemptedBy: null });

/**
 * Whether a deny rule denies the subject this permission on a resource with these properties. The
 * rule denies if it matches and no exempt role of the rule covers the resource. decide(),
 * scopeFilter() and the approver check of evaluateApprovals() all decide deny rules here. The slot
 * belongs to this subject and these properties; the first matching rule with exempt roles fills it.
 */
export function denyRuleVerdict(
  rule: DenyRule,
  permission: string,
  subject: Subject,
  properties: Properties,
  slot: TargetSlot,
): DenyVerdict {
  if (!denyRuleMatches(rule, subject, permission, properties)) return notApplied;
  if (rule.exemptRoles === undefined) return applied;
  slot.ruleTarget ??= ruleTarget(subject, properties);
  const exemptedBy = exemptingRole(rule.exemptRoles, slot.ruleTarget);
  return exemptedBy === null ? applied : { denies: false, exemptedBy };
}

/**
 * True if a deny rule matches the subject for this permission and resource, before exempt roles.
 * Index loops and captured Set methods only: a replaced Array.prototype.some or includes, or a
 * replaced Set method, must not let a request pass a deny rule.
 */
function denyRuleMatches(
  rule: DenyRule,
  subject: Subject,
  permission: string,
  properties: Readonly<Record<string, PropertyValue>> | undefined,
): boolean {
  if (!contains(rule.permissions, permission) || !scopeTouches(rule.scope, properties)) {
    return false;
  }
  const facts = factsOf(subject);
  return (
    (rule.roles === undefined || holdsAny(facts.held, rule.roles)) &&
    (rule.subjectTypes === undefined || holdsAny(facts.types, rule.subjectTypes))
  );
}

/** True if the set holds one of the values. */
function holdsAny(set: Set<string>, values: readonly string[]): boolean {
  for (let index = 0; index < values.length; index += 1) {
    const value = values[index];
    if (value !== undefined && setHas(set, value)) return true;
  }
  return false;
}

/** The role names of a validated subject. */
function heldRolesOf(subject: Subject): Set<string> {
  const held = newSet<string>();
  for (let index = 0; index < subject.roles.length; index += 1) {
    const assignment = subject.roles[index];
    if (assignment !== undefined) setAdd(held, assignment.role);
  }
  return held;
}

const subjectFacts = new WeakMap<Subject, { types: Set<string>; held: Set<string> }>();

/** Subject types and held roles, computed once per validated subject object. */
function factsOf(subject: Subject): { types: Set<string>; held: Set<string> } {
  let facts = weakMapGet(subjectFacts, subject);
  if (facts === undefined) {
    const types = newSet<string>();
    setAdd(types, subject.type);
    if (subject.act !== null) setAdd(types, "agent");
    facts = { types, held: heldRolesOf(subject) };
    weakMapSet(subjectFacts, subject, facts);
  }
  return facts;
}

function digestOfRequest(policy: CompiledPolicy, request: AccessRequest): string {
  const actors: unknown[] = [];
  for (let actor = request.subject.act; actor !== null; actor = actor.act) {
    const grant = actor.grant;
    append(actors, {
      id: actor.id,
      grant:
        grant === null
          ? null
          : {
              id: grant.id,
              principalId: grant.principalId,
              principalType: grant.principalType,
              agentId: grant.agentId,
              entries: grant.entries,
              notBefore: grant.notBefore === null ? null : utc(grant.notBefore),
              expiresAt: utc(grant.expiresAt),
            },
    });
  }
  return digest({
    schema: "permitkit.request/2",
    policy: { version: policy.version, digest: policy.digest },
    principal: { type: request.subject.type, id: request.subject.id },
    actors,
    action: request.action,
    resource: {
      type: request.resource.type,
      id: request.resource.id ?? null,
      properties: digestProperties(request.resource.properties ?? {}),
    },
    requestedAt: utc(request.context.now),
  });
}

/**
 * The properties as the request digest reads them: each list sorted by code unit, without
 * repeats, because the order of a list has no meaning. An application that reads a list from a
 * join table without an order gets the same digest on every call. Properties without a list are
 * returned as they are, so their digest is unchanged.
 */
function digestProperties(
  properties: Readonly<Record<string, PropertyValue>>,
): Readonly<Record<string, PropertyValue>> {
  const names = objectKeys(properties);
  let result: Record<string, PropertyValue> | undefined;
  for (let index = 0; index < names.length; index += 1) {
    const name = names[index];
    if (name === undefined) continue;
    const value = properties[name];
    if (!isArray(value)) continue;
    result ??= copyOf(properties, names);
    defineData(result, name, distinctSorted(value));
  }
  return result ?? properties;
}

function copyOf(
  properties: Readonly<Record<string, PropertyValue>>,
  names: readonly string[],
): Record<string, PropertyValue> {
  const copy = bareObject<Record<string, PropertyValue>>();
  for (let index = 0; index < names.length; index += 1) {
    const name = names[index];
    if (name !== undefined) defineData(copy, name, properties[name]);
  }
  return copy;
}

/** The values sorted by code unit, each once. */
function distinctSorted(values: readonly string[]): string[] {
  const order = sorted(values, compareText);
  const result: string[] = [];
  for (let index = 0; index < order.length; index += 1) {
    const value = order[index];
    if (value !== undefined && (index === 0 || value !== order[index - 1])) append(result, value);
  }
  return result;
}

function utc(value: string): string {
  return isoOf(instant(value));
}

const oversized = "The input exceeds the size bounds (depth, nodes, array or string length).";

function run(
  policy: CompiledPolicy,
  input: unknown,
  trace: TraceStep[] | undefined,
  withDigest: true,
): Decision;
function run(
  policy: CompiledPolicy,
  input: unknown,
  trace: TraceStep[] | undefined,
  withDigest: boolean,
): Decision | DecisionWithoutDigest;
function run(
  policy: CompiledPolicy,
  input: unknown,
  trace: TraceStep[] | undefined,
  withDigest: boolean,
): Decision | DecisionWithoutDigest {
  const internal: PolicyInternals | undefined = internalsOf(policy);
  if (internal === undefined) {
    throw new PermitkitError("policy_unknown", "decide() needs a policy from compilePolicy().");
  }
  const policyRef = { version: policy.version, digest: policy.digest };
  // Null until the request is valid. Without the digest, the field is absent, not null: null
  // means an invalid request.
  let requestDigestValue: string | null = null;
  const decisionOf = ({
    outcome,
    allowed,
    reason,
    rule,
    approval,
  }: Verdict): Decision | DecisionWithoutDigest =>
    withDigest
      ? {
          outcome,
          allowed,
          reason,
          rule,
          approval,
          policy: policyRef,
          requestDigest: requestDigestValue,
        }
      : { outcome, allowed, reason, rule, approval, policy: policyRef };

  // Each trace step is appended, not pushed: see append in intrinsics.ts.
  const record = (step: TraceStep): void => {
    if (trace !== undefined) append(trace, step);
  };

  const parsed = parseRequestFor(policy.catalog, input);
  const first = checkBeforeResource(internal, policy, parsed, record, withDigest);
  requestDigestValue = first.requestDigest;
  if (!first.ok) return decisionOf(first.verdict);
  return decisionOf(resourceDecision(first.evaluation, first.permission, record));
}

/** The result of the checks that decide() runs before it reads a resource property. */
export type BeforeResource =
  | { readonly ok: false; readonly verdict: Verdict; readonly requestDigest: string | null }
  | {
      readonly ok: true;
      readonly request: AccessRequest;
      readonly evaluation: Evaluation;
      readonly permission: string;
      readonly requestDigest: string | null;
    };

/**
 * The checks of decide() that read no resource property: the validation result, the pinned
 * policy, the catalogue and the agent grant chain. A failed check gives its deny, which holds for
 * every resource of the type. decide() runs these checks through this function, and scopeFilter()
 * runs them through it too, so the two cannot differ. Not part of the public API.
 * The request digest is computed only if withDigest is true; otherwise requestDigest is null.
 * scopeFilter() needs no digest, and decide() skips it for the opt-out.
 */
export function checkBeforeResource(
  internal: PolicyInternals,
  policy: CompiledPolicy,
  parsed: ParsedRequest,
  record: (step: TraceStep) => void,
  withDigest: boolean,
): BeforeResource {
  record({ step: "validate", ok: parsed.ok, issues: parsed.ok ? [] : parsed.issues });
  if (!parsed.ok) return { ok: false, verdict: denial("invalid_request"), requestDigest: null };
  const request = parsed.request;
  const requestDigestValue = withDigest ? digestOfRequest(policy, request) : null;
  const evaluation = evaluationOf(internal, policy, request);

  record({
    step: "policy_version",
    ok: evaluation.versionOk,
    pinned: evaluation.pinned,
    loaded: policy.version,
  });
  if (!evaluation.versionOk) {
    return {
      ok: false,
      verdict: denial("policy_version_mismatch"),
      requestDigest: requestDigestValue,
    };
  }
  const permission = permissionOf(request);
  const failed = permissionChecks(evaluation, permission, record);
  if (failed !== null) return { ok: false, verdict: failed, requestDigest: requestDigestValue };
  return { ok: true, request, evaluation, permission, requestDigest: requestDigestValue };
}

/**
 * The part of a decision that does not depend on the permission: the validated request, the
 * request time and the policy pin. decide() makes one per call, decideActions() one per call
 * for all its actions. The agent grant checks run on first use and are kept.
 */
export interface Evaluation {
  readonly internal: PolicyInternals;
  readonly policy: CompiledPolicy;
  readonly request: RequestWithoutAction;
  readonly now: number;
  readonly pinned: string | null;
  readonly versionOk: boolean;
  /** The reasons of the agent grant checks: the current actor, then the prior actors. */
  agentReasons: { readonly current: ReasonCode | null; readonly prior: ReasonCode | null } | null;
  heldRoles: Set<string> | null;
  /**
   * The target of the deny rules, built at the first matching rule with exempt roles and kept for
   * every permission.
   */
  ruleTarget: RuleTarget | null;
}

/** Builds the evaluation for a validated request. */
export function evaluationOf(
  internal: PolicyInternals,
  policy: CompiledPolicy,
  request: RequestWithoutAction,
): Evaluation {
  const pinned = request.context.policyVersion ?? null;
  const pinnedDigest = request.context.policyDigest ?? null;
  return {
    internal,
    policy,
    request,
    now: instant(request.context.now),
    pinned,
    versionOk:
      (pinned === null || pinned === policy.version) &&
      (pinnedDigest === null || pinnedDigest === policy.digest),
    agentReasons: null,
    heldRoles: null,
    ruleTarget: null,
  };
}

/** A deny for a reason, without an approval. */
function denial(reason: ReasonCode, rule: MatchedRule | null = null): Verdict {
  return { outcome: "deny", allowed: false, reason, rule, approval: null };
}

/** The agent grant checks of the request, computed once per evaluation. */
function agentReasonsOf(
  evaluation: Evaluation,
  actor: Actor,
): NonNullable<Evaluation["agentReasons"]> {
  if (evaluation.agentReasons !== null) return evaluation.agentReasons;
  const subject = evaluation.request.subject;
  const current = agentGrantValidity(actor, subject, evaluation.now);
  let prior: ReasonCode | null = null;
  // A chain acts for one principal. A prior actor's grant from someone else would hide that
  // person behind the request, where the requester exclusion of dual approval cannot see them.
  // A revoked or expired grant upstream also ends the chain. Prior grants grant nothing, so
  // their coverage is not checked.
  if (current === null) {
    for (let item = actor.act; item !== null; item = item.act) {
      if (item.grant === null) continue;
      const priorReason = agentGrantValidity(item, subject, evaluation.now);
      if (priorReason !== null) {
        prior =
          priorReason === "agent_grant_actor_mismatch"
            ? "agent_grant_principal_mismatch"
            : priorReason;
        break;
      }
    }
  }
  const reasons = { current, prior };
  evaluation.agentReasons = reasons;
  return reasons;
}

/**
 * Decides one permission for an evaluation whose request is valid and whose policy pin holds.
 * The checks run in the documented order from the catalogue check on.
 */
export function permissionDecision(
  evaluation: Evaluation,
  permission: string,
  record: (step: TraceStep) => void,
): Verdict {
  return (
    permissionChecks(evaluation, permission, record) ??
    resourceDecision(evaluation, permission, record)
  );
}

/**
 * The checks of one permission that read no resource property: the catalogue and the agent grant
 * chain. Null if both hold.
 */
function permissionChecks(
  evaluation: Evaluation,
  permission: string,
  record: (step: TraceStep) => void,
): Verdict | null {
  const known = evaluation.policy.catalog.isPermission(permission);
  record({ step: "permission", ok: known, permission });
  if (!known) return denial("unknown_permission");

  const actor = evaluation.request.subject.act;
  if (actor !== null) {
    const reasons = agentReasonsOf(evaluation, actor);
    record({
      step: "agent_grant",
      ok: reasons.current === null,
      reason: reasons.current,
      grantId: actor.grant?.id ?? null,
    });
    if (reasons.current !== null) return denial(reasons.current);
    if (reasons.prior !== null) return denial(reasons.prior);
  }
  return null;
}

/**
 * Decides one permission from the deny rules on, after permissionChecks() held for it. These
 * checks read the resource properties.
 */
function resourceDecision(
  evaluation: Evaluation,
  permission: string,
  record: (step: TraceStep) => void,
): Verdict {
  const { internal, request } = evaluation;
  const actor = request.subject.act;
  const properties = request.resource.properties;
  evaluation.heldRoles ??= heldRolesOf(request.subject);
  const heldRoles = evaluation.heldRoles;
  // Index loops, no for-of: an early exit closes an iterator, and closing reads `return`
  // through the prototype chain, which a polluted Object.prototype supplies.
  for (let index = 0; index < internal.denies.length; index += 1) {
    const rule = internal.denies[index];
    // An unreadable deny rule is an internal failure: guarded() turns it into the documented
    // deny with reason invalid_request. It is never skipped.
    if (rule === undefined) throw new Error("A deny rule could not be read.");
    const verdict = denyRuleVerdict(rule, permission, request.subject, properties, evaluation);
    record(
      rule.exemptRoles === undefined
        ? { step: "deny_rule", id: rule.id, matched: verdict.denies }
        : {
            step: "deny_rule",
            id: rule.id,
            matched: verdict.denies,
            exemptedBy: verdict.exemptedBy,
          },
    );
    if (verdict.denies) return denial("denied_by_rule", { kind: "deny", id: rule.id });
  }

  let matchedGrant: MatchedRule | null = null;
  let closestFailure: "scope_mismatch" | "limit_exceeded" | null = null;
  search: for (let index = 0; index < request.subject.roles.length; index += 1) {
    const assignment = request.subject.roles[index];
    if (assignment === undefined) continue;
    const role = internal.roles.get(assignment.role);
    record({ step: "role", role: assignment.role, known: role !== undefined });
    if (role === undefined) continue;
    for (let grantIndex = 0; grantIndex < role.grants.length; grantIndex += 1) {
      const grant = role.grants[grantIndex];
      if (grant === undefined || !contains(grant.permissions, permission)) continue;
      const assignmentScope = scopeCovers(assignment.scope, properties);
      if (!assignmentScope.ok) {
        record({
          step: "grant",
          role: role.name,
          id: grant.id,
          result: "assignment_scope_mismatch",
          detail: assignmentScope,
        });
        closestFailure ??= "scope_mismatch";
        continue;
      }
      const grantScope = scopeCovers(grant.scope, properties);
      if (!grantScope.ok) {
        record({
          step: "grant",
          role: role.name,
          id: grant.id,
          result: "scope_mismatch",
          detail: grantScope,
        });
        closestFailure ??= "scope_mismatch";
        continue;
      }
      const limits = limitsHold(grant.limits, properties);
      if (!limits.ok) {
        record({
          step: "grant",
          role: role.name,
          id: grant.id,
          result: "limit_exceeded",
          detail: limits,
        });
        closestFailure = "limit_exceeded";
        continue;
      }
      record({
        step: "grant",
        role: role.name,
        id: grant.id,
        result: "matched",
        detail: limits,
      });
      matchedGrant = { kind: "grant", role: role.name, id: grant.id };
      break search;
    }
  }
  if (matchedGrant === null) return denial(closestFailure ?? "no_grant");

  if (actor !== null && actor.grant !== null) {
    let covered = false;
    const entries = actor.grant.entries;
    for (let index = 0; index < entries.length && !covered; index += 1) {
      const entry = entries[index];
      if (entry === undefined) continue;
      let result: "matched" | "no_permission" | "scope_mismatch" | "limit_exceeded";
      if (!contains(entry.permissions, permission)) result = "no_permission";
      else if (!scopeCovers(entry.scope, properties).ok) result = "scope_mismatch";
      else if (!limitsHold(entry.limits, properties).ok) result = "limit_exceeded";
      else result = "matched";
      record({ step: "agent_grant_entry", index, result });
      covered = result === "matched";
    }
    if (!covered) return denial("agent_grant_insufficient");
  }

  const approvalRule = internal.approvalRules.get(permission);
  const approverRoles =
    approvalRule?.eligibleApprovers.kind === "roles" ? approvalRule.eligibleApprovers.roles : null;
  if (internal.separationOfDuties.exclusiveRequestAndApproveRoles && approvalRule !== undefined) {
    const conflicting: string[] = [];
    const candidates = approverRoles ?? [];
    for (let index = 0; index < candidates.length; index += 1) {
      const role = candidates[index];
      if (role !== undefined && setHas(heldRoles, role)) append(conflicting, role);
    }
    record({
      step: "separation_of_duties",
      ok: conflicting.length === 0,
      conflictingRoles: conflicting,
    });
    if (conflicting.length > 0) return denial("sod_role_conflict");
  }

  if (approvalRule !== undefined) {
    const applies = whenApplies(approvalRule.when, properties);
    record({ step: "approval_rule", id: approvalRule.id, applies });
    if (applies) {
      return {
        outcome: "approval_required",
        allowed: false,
        reason: "approval_required",
        rule: matchedGrant,
        approval: {
          ruleId: approvalRule.id,
          approvers: approvalRule.approvers,
          approverRoles,
          requireProof: approvalRule.requireProof,
          expiresAt: isoOf(evaluation.now + approvalRule.expiresInSeconds * 1000),
        },
      };
    }
  }

  return { outcome: "allow", allowed: true, reason: "granted", rule: matchedGrant, approval: null };
}

/** Every time check is written so that an unreadable time counts as a failed check. */
function agentGrantValidity(actor: Actor, principal: Subject, now: number): ReasonCode | null {
  const grant = actor.grant;
  if (grant === null) return "agent_grant_missing";
  if (grant.principalId !== principal.id || grant.principalType !== principal.type) {
    return "agent_grant_principal_mismatch";
  }
  if (grant.agentId !== actor.id) return "agent_grant_actor_mismatch";
  if (grant.revokedAt !== null && !(instant(grant.revokedAt) > now)) {
    return "agent_grant_revoked";
  }
  if (grant.notBefore !== null && !(instant(grant.notBefore) <= now)) {
    return "agent_grant_not_yet_valid";
  }
  if (!(instant(grant.expiresAt) > now)) return "agent_grant_expired";
  return null;
}

/**
 * Runs a decision and turns any failure into a deny. Pollution of built-in prototypes can make
 * library internals throw; the result must still be a deny, built here without array methods
 * that such pollution can break.
 */
function guarded(policy: CompiledPolicy, withDigest: true, evaluate: () => Decision): Decision;
function guarded(
  policy: CompiledPolicy,
  withDigest: boolean,
  evaluate: () => Decision | DecisionWithoutDigest,
): Decision | DecisionWithoutDigest;
function guarded(
  policy: CompiledPolicy,
  withDigest: boolean,
  evaluate: () => Decision | DecisionWithoutDigest,
): Decision | DecisionWithoutDigest {
  // The documented error of decide() and explain(), decided before the try from the registry
  // alone. Inside the try, no error can become a throw.
  if (internalsOf(policy) === undefined) {
    throw new PermitkitError("policy_unknown", "decide() needs a policy from compilePolicy().");
  }
  try {
    return evaluate();
  } catch {
    // Every error denies, also a PermitkitError, and no property of it is read. Under accessor
    // pollution, internals can throw a caller-made error whose code getter lies or throws.
    const policyRef = { version: policy.version, digest: policy.digest };
    return withDigest
      ? {
          outcome: "deny",
          allowed: false,
          reason: "invalid_request",
          rule: null,
          approval: null,
          policy: policyRef,
          requestDigest: null,
        }
      : {
          outcome: "deny",
          allowed: false,
          reason: "invalid_request",
          rule: null,
          approval: null,
          policy: policyRef,
        };
  }
}
