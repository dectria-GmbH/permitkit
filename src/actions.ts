/**
 * decideActions(): the decisions for many actions on one resource, from one read of the
 * request. It runs the checks of decide() for each action, from the same validated copy of the
 * request. The request is copied and validated once per call, not once per action, and no
 * request digest is computed. Each entry equals the decision that decide() gives for the request
 * with that action, except for the fields that the entry does not have (see ActionDecision).
 */

import { boundedSnapshot, plainItems, requestBounds, type InputBounds } from "./bounds.js";
import {
  evaluationOf,
  permissionDecision,
  type ApprovalRequirement,
  type Evaluation,
  type MatchedRule,
  type Outcome,
  type Verdict,
} from "./decide.js";
import { PermitkitError } from "./errors.js";
import { append, bareObject, defineData, freeze, mapGet, mapSet, newMap } from "./intrinsics.js";
import { internalsOf, type CompiledPolicy, type PolicyInternals } from "./policy.js";
import type { ReasonCode } from "./reasons.js";
import { action, requestWithoutAction, type RequestWithoutAction } from "./request.js";
import { invalid, type Issue } from "./validate.js";

/** The most actions that one decideActions() call reads. The request array limit. */
export const maxActions = requestBounds.maxArrayLength;

/**
 * The decision for one action. It has no `policy` and no `requestDigest`, so it is not a
 * Decision: it cannot be logged with toDecisionRecord() or replayed. Call decide() for the
 * action that runs.
 */
export interface ActionDecision {
  /** The action name as given, or null if the item is not a string. */
  readonly action: string | null;
  /** `<resource.type>:<action>`, or null if the request or the action name is not valid. */
  readonly permission: string | null;
  readonly outcome: Outcome;
  /** True only for `allow`. */
  readonly allowed: boolean;
  readonly reason: ReasonCode;
  readonly rule: MatchedRule | null;
  readonly approval: ApprovalRequirement | null;
}

export interface ActionDecisions {
  /**
   * False if the request without its action is not valid (every listed action is then a deny
   * with `invalid_request`, and without a list there are no entries), or if the list of actions
   * cannot be read (`actions` is then empty).
   */
  readonly valid: boolean;
  readonly policy: { readonly version: string; readonly digest: string };
  /** One entry per listed action, in the order of the list, duplicates included. */
  readonly actions: readonly ActionDecision[];
}

/**
 * The size bounds for a request without its action. decide() copies the action too: an object
 * and its name, two values. With two values less here, a request passes these bounds exactly if
 * it passes the request bounds with an action whose name is valid.
 */
const withoutActionBounds: InputBounds = freeze({
  maxDepth: requestBounds.maxDepth,
  maxNodes: requestBounds.maxNodes - 2,
  maxArrayLength: requestBounds.maxArrayLength,
  maxStringLength: requestBounds.maxStringLength,
});

/**
 * Decides each action for one request without its action. Entry `i` has the outcome, reason,
 * rule and approval of `decide(policy, { ...request, action: { name: actions[i] } })`.
 * Without a list, it decides every action that the catalogue lists for `resource.type`, in
 * catalogue order. The request is copied and validated once, and no request digest is computed.
 * The list must be a plain array of at most 1,000 items; an item that is not a valid action name
 * gives a deny with `invalid_request` for that item. Throws only `policy_unknown`.
 */
export function decideActions(
  policy: CompiledPolicy,
  request: unknown,
  actions?: readonly string[],
): ActionDecisions {
  const internal = internalsOf(policy);
  if (internal === undefined) {
    throw new PermitkitError(
      "policy_unknown",
      "decideActions() needs a policy from compilePolicy().",
    );
  }
  const policyRef = { version: policy.version, digest: policy.digest };
  try {
    return run(internal, policy, policyRef, request, actions);
  } catch {
    // An internal failure, for example from a built-in that was changed before permitkit
    // loaded. Nothing is allowed; built without array methods.
    return { valid: false, policy: policyRef, actions: [] };
  }
}

function run(
  internal: PolicyInternals,
  policy: CompiledPolicy,
  policyRef: ActionDecisions["policy"],
  input: unknown,
  list: unknown,
): ActionDecisions {
  const items = list === undefined ? null : plainItems(list, maxActions);
  if (items === undefined) return { valid: false, policy: policyRef, actions: [] };
  const request = parseWithoutAction(input);
  let evaluation: Evaluation | undefined;
  if (request !== undefined) {
    try {
      evaluation = evaluationOf(internal, policy, request);
    } catch {
      evaluation = undefined;
    }
  }
  const results: ActionDecision[] = [];
  if (evaluation === undefined) {
    // As decide(): an invalid request denies every action with invalid_request.
    if (items !== null) {
      for (let index = 0; index < items.length; index += 1) {
        append(results, refused(nameOf(items[index]), null));
      }
    }
    return { valid: false, policy: policyRef, actions: results };
  }
  const names: readonly unknown[] = items ?? catalogActions(policy, evaluation.request);
  // The evaluation is pure, so each distinct name is decided once per call. A Map keyed by the
  // string itself: the names are untrusted. Each position gets its own copy of the entry.
  const decided = newMap<string, ActionDecision>();
  for (let index = 0; index < names.length; index += 1) {
    const name = nameOf(names[index]);
    if (name === null) {
      append(results, decideOne(evaluation, names[index]));
      continue;
    }
    let first = mapGet(decided, name);
    if (first === undefined) {
      first = decideOne(evaluation, name);
      mapSet(decided, name, first);
    }
    append(results, copyOf(first));
  }
  return { valid: true, policy: policyRef, actions: results };
}

/** Size guard plus validation, as parseRequest() does for a whole request. Never throws. */
function parseWithoutAction(input: unknown): RequestWithoutAction | undefined {
  try {
    const snapshot = boundedSnapshot(input, withoutActionBounds);
    if (snapshot === undefined) return undefined;
    const issues: Issue[] = [];
    const request = requestWithoutAction(snapshot, null, issues);
    return request === invalid ? undefined : request;
  } catch {
    return undefined;
  }
}

/** The actions that the catalogue lists for the resource type, or none for an unknown type. */
function catalogActions(policy: CompiledPolicy, request: RequestWithoutAction): readonly string[] {
  const resources = policy.catalog.resources;
  for (let index = 0; index < resources.length; index += 1) {
    const resource = resources[index];
    if (resource !== undefined && resource.type === request.resource.type) return resource.actions;
  }
  return [];
}

function nameOf(item: unknown): string | null {
  return typeof item === "string" ? item : null;
}

/** True if decide() accepts `{ name }` as the action, through the same validator. */
function validName(name: string): boolean {
  const value = bareObject();
  defineData(value, "name", name);
  const issues: Issue[] = [];
  return action(value, null, issues) !== invalid;
}

function decideOne(evaluation: Evaluation, item: unknown): ActionDecision {
  const name = nameOf(item);
  if (name === null || !validName(name)) return refused(name, null);
  const permission = `${evaluation.request.resource.type}:${name}`;
  if (!evaluation.versionOk) return entry(name, permission, "deny", "policy_version_mismatch");
  try {
    const decision = permissionDecision(evaluation, permission, ignoreStep);
    return entryOf(name, permission, decision);
  } catch {
    // As guarded() in decide(): any internal failure denies with invalid_request.
    return refused(name, permission);
  }
}

function ignoreStep(): void {}

/** A copy that shares no object with the entry, so that changing one entry changes no other. */
function copyOf(source: ActionDecision): ActionDecision {
  const rule = source.rule;
  const approval = source.approval;
  let ruleCopy: MatchedRule | null = null;
  if (rule !== null) {
    ruleCopy =
      rule.kind === "deny"
        ? { kind: "deny", id: rule.id }
        : { kind: "grant", role: rule.role, id: rule.id };
  }
  let approvalCopy: ApprovalRequirement | null = null;
  if (approval !== null) {
    let roles: string[] | null = null;
    if (approval.approverRoles !== null) {
      roles = [];
      for (let index = 0; index < approval.approverRoles.length; index += 1) {
        const role = approval.approverRoles[index];
        if (role !== undefined) append(roles, role);
      }
    }
    approvalCopy = {
      ruleId: approval.ruleId,
      approvers: approval.approvers,
      approverRoles: roles,
      requireProof: approval.requireProof,
      expiresAt: approval.expiresAt,
    };
  }
  return {
    action: source.action,
    permission: source.permission,
    outcome: source.outcome,
    allowed: source.allowed,
    reason: source.reason,
    rule: ruleCopy,
    approval: approvalCopy,
  };
}

function refused(name: string | null, permission: string | null): ActionDecision {
  return entry(name, permission, "deny", "invalid_request");
}

function entry(
  name: string | null,
  permission: string | null,
  outcome: "deny",
  reason: ReasonCode,
): ActionDecision {
  return {
    action: name,
    permission,
    outcome,
    allowed: false,
    reason,
    rule: null,
    approval: null,
  };
}

function entryOf(name: string, permission: string, decision: Verdict): ActionDecision {
  return {
    action: name,
    permission,
    outcome: decision.outcome,
    allowed: decision.allowed,
    reason: decision.reason,
    rule: decision.rule,
    approval: decision.approval,
  };
}
