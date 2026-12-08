/**
 * Scope filters: which resources of one type a subject may act on, as data that an application
 * can turn into a query condition. For every resource whose request is valid, a filter admits
 * exactly the resources for which decide() gives `allow`. Where the filter would get too large,
 * the result says so, and the application calls decide() per resource instead.
 */

import { compareText } from "./canonical.js";
import { resourceEntryOf } from "./catalog.js";
import { checkBeforeResource, denyRuleVerdict, parseRequest } from "./decide.js";
import {
  coverConditions,
  escapeConditions,
  exemptConditions,
  limitConditions,
  type FilterCondition,
} from "./engine/conditions.js";
import { PermitkitError } from "./errors.js";
import { assignmentsOf, ruleTarget, type RuleTarget, type TargetSlot } from "./exemptions.js";
import {
  append,
  contains,
  freeze,
  hasOwn,
  isFiniteNumber,
  mapGet,
  mapSet,
  newMap,
  newSet,
  setAdd,
  setHas,
  sliceText,
  sorted,
} from "./intrinsics.js";
import { internalsOf, type CompiledPolicy, type DenyRule, type PolicyInternals } from "./policy.js";
import type { ReasonCode } from "./reasons.js";
import type { AccessRequest } from "./request.js";

export type { FilterCondition } from "./engine/conditions.js";

/**
 * The input of scopeFilter(): an access request without a resource instance. `resource` names
 * only the type; `id` and `properties` are refused.
 */
export type ScopeFilterQuery = {
  subject: AccessRequest["subject"];
  action: AccessRequest["action"];
  resource: { type: string };
  context: AccessRequest["context"];
};

/** The policy that produced a filter, as in a decision. */
export interface FilterPolicy {
  readonly version: string;
  readonly digest: string;
}

/**
 * Which resources of the queried type the subject may act on. For every resource whose request
 * is valid (its properties within the request bounds; decide() refuses any other resource), every
 * kind except `per_row` admits exactly the resources for which decide() gives `allow`:
 * - `all`: every resource.
 * - `any`: a resource that meets every condition of at least one entry of `matches`.
 * - `none`: no resource. `reason` is `invalid_request` if the query was refused or scopeFilter()
 *   failed inside; otherwise the reason code that decide() gives for every resource, or null if
 *   the reasons differ or scopeFilter() did not work out one reason.
 * - `per_row`: no filter, because it would exceed a bound. Call decide() for each resource.
 */
export type ScopeFilter =
  | { readonly kind: "all"; readonly policy: FilterPolicy }
  | {
      readonly kind: "any";
      readonly matches: readonly (readonly FilterCondition[])[];
      readonly policy: FilterPolicy;
    }
  | { readonly kind: "none"; readonly reason: ReasonCode | null; readonly policy: FilterPolicy }
  | { readonly kind: "per_row"; readonly reason: "too_complex"; readonly policy: FilterPolicy };

/** Most entries in `matches`, also while the filter is built. */
export const maxFilterMatches = 256;
/** Most conditions over all entries of `matches`, also while the filter is built. */
export const maxFilterConditions = 4096;
/** Most pairs that one step of the build combines, before entries are merged. */
const maxPairs = 65_536;
/**
 * Most work units that one call spends, summed over every step: one per grant or agent grant entry
 * visited and one per permission compared, conjunctionWork per conjunction, one per condition and
 * per value, one more per 64 characters of a property name, a value or an entry key, one per four
 * comparisons to sort the property names of a conjunction (nameSortWork), and
 * (1 + 2 log2(n)) times the units of a scope condition on a list of n values to build and sort it
 * once, and the units of the values that a subset test of two `overlaps` conditions reads. The
 * steps that decide() also runs on every call are not charged: the checks before the deny rules,
 * the deny rule pass and the separation of duties check.
 */
const maxWork = 500_000;

/** The work a call may still do. Each call has its own. */
interface Work {
  left: number;
}

/** Thrown when the work bound is used up; scopeFilter() turns it into `per_row`. */
const overBudget: object = freeze({});

/** Charges work, and stops the build when the bound is used up. */
function charge(work: Work, amount: number): void {
  work.left -= amount;
  if (work.left < 0) throw overBudget;
}

/**
 * The work units of one string: one, and one more for each full 64 characters. Comparing,
 * hashing and copying a string cost time in proportion to its length.
 */
function textWork(text: string): number {
  return 1 + (text.length >>> 6);
}

/**
 * The work units of one conjunction before its conditions: it builds the merge state and keys the
 * term, also if the term has no conditions. Sized so that a grant that gives no entry costs about
 * as much CPU per unit as the other steps.
 */
const conjunctionWork = 16;

/**
 * The work units of sorting the property names of a conjunction of `count` conditions: one per
 * four comparisons, about n log2 n of them, times the units of the longest name, because a
 * comparison reads both names up to twice. A sort of 990 shuffled names costs about as much CPU as
 * building the merge state of the same conditions, which the units per condition cover.
 */
function nameSortWork(count: number, nameUnits: number): number {
  return (count * log2Ceiling(count) * nameUnits) >>> 2;
}

/** A condition with a list of string values. */
type ValueCondition = Extract<FilterCondition, { readonly values: readonly string[] }>;

/** True for the kinds with a value list: `in`, `not_in`, `overlaps` and `not_overlaps`. */
function hasValues(condition: FilterCondition): condition is ValueCondition {
  const kind = condition.kind;
  return kind === "in" || kind === "not_in" || kind === "overlaps" || kind === "not_overlaps";
}

/** The work units of a list of values. */
function valuesWork(values: readonly string[]): number {
  let amount = 0;
  for (let item = 0; item < values.length; item += 1) amount += textWork(values[item] ?? "");
  return amount;
}

/** The work units of one condition: its property name and each of its values. */
function conditionWork(condition: FilterCondition): number {
  const amount = textWork(condition.property);
  return hasValues(condition) ? amount + valuesWork(condition.values) : amount;
}

/**
 * Works out which resources of the queried type the subject may act on, as a filter. Reads the
 * query once, through the same size guard and validator as decide(). Never throws for a bad
 * query: an invalid query gives `none` with reason `invalid_request`, and so does any internal
 * failure. Throws PermitkitError `policy_unknown` if the policy did not come from compilePolicy().
 */
export function scopeFilter(policy: CompiledPolicy, query: unknown): ScopeFilter {
  const internal = internalsOf(policy);
  if (internal === undefined) {
    throw new PermitkitError(
      "policy_unknown",
      "scopeFilter() needs a policy from compilePolicy().",
    );
  }
  try {
    return build(policy, internal, query);
  } catch (error) {
    const ref = freeze({ version: policy.version, digest: policy.digest });
    // An identity comparison only: no property of the error is read (see guarded() in decide.ts).
    if (error === overBudget) return freeze({ kind: "per_row", reason: tooComplex, policy: ref });
    // Every other error gives no access.
    return freeze({ kind: "none", reason: "invalid_request", policy: ref });
  }
}

const tooComplex = "too_complex";

/** scopeFilter() keeps no trace. */
function ignoreStep(): void {}

function build(policy: CompiledPolicy, internal: PolicyInternals, query: unknown): ScopeFilter {
  const ref: FilterPolicy = freeze({ version: policy.version, digest: policy.digest });
  const none = (reason: ReasonCode | null): ScopeFilter =>
    freeze({ kind: "none", reason, policy: ref });
  const perRow = (): ScopeFilter => freeze({ kind: "per_row", reason: tooComplex, policy: ref });
  const work: Work = { left: maxWork };

  const parsed = parseRequest(query);
  if (!parsed.ok) return none("invalid_request");
  if (hasOwn(parsed.request.resource, "id") || hasOwn(parsed.request.resource, "properties")) {
    return none("invalid_request");
  }
  // The checks of decide() before deny rules read no resource property, so their reason holds
  // for every resource of the type. They read only the request and visit no grant or deny rule.
  // A filter has no request digest, so it is not computed.
  const first = checkBeforeResource(internal, policy, parsed, ignoreStep, false);
  if (!first.ok) return none(first.verdict.reason);
  const request = first.request;
  // The list properties of the queried type: a scope on one gives an overlap condition.
  const lists = resourceEntryOf(policy.catalog, request.resource.type)?.listScopes ?? [];

  const permission = first.permission;
  const subject = request.subject;
  // A grant repeats in every assignment of its role; its conditions are worked out once.
  const grantParts: Map<object, GrantParts> = newMap();
  // True while every resource reaches the next check of decide(): no check so far depended on a
  // resource property. Only then is a reason for `none` the reason of every resource.
  let uniform = true;

  // Deny rules. The subject part is resource-independent: with no properties, the scope part of
  // a deny rule holds for every scope, and only an exempt assignment with scope `all` covers, which
  // lifts the rule for every resource.
  const target = ruleTarget(subject, undefined);
  const slot: TargetSlot = { ruleTarget: target };
  const exemptCovers: Map<object, FilterCondition[] | null> = newMap();
  const denied: FilterCondition[][][] = [];
  for (let index = 0; index < internal.denies.length; index += 1) {
    const rule = internal.denies[index];
    if (rule === undefined) throw new Error("A deny rule could not be read.");
    if (!denyRuleVerdict(rule, permission, subject, undefined, slot).denies) continue;
    const ways = waysOut(work, rule, lists, target, exemptCovers);
    if (ways.length === 0) return none("denied_by_rule");
    append(denied, ways);
    uniform = false;
  }

  // Grants of the principal: one entry per assignment and grant that includes the permission.
  let terms = termSet(work);
  let granted = false;
  for (let index = 0; index < subject.roles.length; index += 1) {
    const assignment = subject.roles[index];
    if (assignment === undefined) continue;
    const role = internal.roles.get(assignment.role);
    if (role === undefined) continue;
    // Worked out at the first grant that includes the permission.
    let scope: FilterCondition[] | null | undefined;
    for (let grantIndex = 0; grantIndex < role.grants.length; grantIndex += 1) {
      const grant = role.grants[grantIndex];
      if (grant === undefined) continue;
      // One unit for the visit and one for each permission compared, also if the grant does not
      // apply: a role can hold thousands of grants that never produce an entry.
      charge(work, 1 + grant.permissions.length);
      if (!contains(grant.permissions, permission)) continue;
      granted = true;
      if (scope === undefined) scope = presorted(work, coverConditions(assignment.scope, lists));
      let parts = mapGet(grantParts, grant);
      if (parts === undefined) {
        parts = {
          scope: presorted(work, coverConditions(grant.scope, lists)),
          limits: limitConditions(grant.limits),
        };
        mapSet(grantParts, grant, parts);
      }
      const term = conjunction(work, [scope, parts.scope, parts.limits]);
      if (term !== null && !add(terms, term)) return perRow();
    }
  }
  if (!granted) return none(uniform ? "no_grant" : null);
  if (terms.list.length === 0) return none(null);
  uniform = uniform && hasEmpty(terms);

  // The agent grant narrows the principal's grants.
  const actor = subject.act;
  if (actor !== null) {
    const agentGrant = actor.grant;
    // decide() refused a missing grant above (agent_grant_missing).
    if (agentGrant === null) throw new Error("The agent grant could not be read.");
    const entries = termSet(work);
    for (let index = 0; index < agentGrant.entries.length; index += 1) {
      const entry = agentGrant.entries[index];
      if (entry === undefined) continue;
      charge(work, 1 + entry.permissions.length);
      if (!contains(entry.permissions, permission)) continue;
      const term = conjunction(work, [
        presorted(work, coverConditions(entry.scope, lists)),
        limitConditions(entry.limits),
      ]);
      if (term !== null && !add(entries, term)) return perRow();
    }
    if (entries.list.length === 0) return none(uniform ? "agent_grant_insufficient" : null);
    uniform = uniform && hasEmpty(entries);
    const narrowed = product(terms, entries.list);
    if (narrowed === tooComplex) return perRow();
    terms = narrowed;
  }

  // Separation of duties: resource-independent, checked after the grants as in decide().
  const approvalRule = internal.approvalRules.get(permission);
  if (internal.separationOfDuties.exclusiveRequestAndApproveRoles && approvalRule !== undefined) {
    const approverRoles =
      approvalRule.eligibleApprovers.kind === "roles" ? approvalRule.eligibleApprovers.roles : [];
    const held = newSet<string>();
    for (let index = 0; index < subject.roles.length; index += 1) {
      const assignment = subject.roles[index];
      if (assignment !== undefined) setAdd(held, assignment.role);
    }
    for (let index = 0; index < approverRoles.length; index += 1) {
      const name = approverRoles[index];
      if (name !== undefined && setHas(held, name)) {
        return none(uniform ? "sod_role_conflict" : null);
      }
    }
  }

  // An approval rule that applies turns `allow` into `approval_required`.
  if (approvalRule !== undefined) {
    const exempt = exemptConditions(approvalRule.when);
    if (exempt === null) return none(uniform ? "approval_required" : null);
    const exempted = product(terms, [exempt]);
    if (exempted === tooComplex) return perRow();
    terms = exempted;
  }

  // Each matching deny rule: the resource must escape its scope through one of its properties, or
  // be covered by an exempt assignment.
  for (let index = 0; index < denied.length; index += 1) {
    const ways = denied[index];
    if (ways === undefined) throw new Error("A deny rule could not be read.");
    const escaped = product(terms, ways);
    if (escaped === tooComplex) return perRow();
    terms = escaped;
  }

  const list = terms.list;
  if (list.length === 0) return none(null);
  let count = 0;
  const matches: (readonly FilterCondition[])[] = [];
  for (let index = 0; index < list.length; index += 1) {
    const term = list[index];
    if (term === undefined) throw new Error("A filter entry could not be read.");
    if (term.length === 0) return freeze({ kind: "all", policy: ref });
    count += term.length;
    append(matches, freezeTerm(term));
  }
  if (count > maxFilterConditions) return perRow();
  return freeze({ kind: "any", matches: freeze(matches), policy: ref });
}

/**
 * The ways out of a deny rule that matches the subject: one condition per scope property that
 * escapes the rule's scope, and the cover conditions of each assignment of an exempt role. A
 * resource passes the rule exactly where one way holds. Empty if no resource passes it. The cover
 * conditions of an assignment are built and charged once per call, also if several rules name
 * its role; each assignment visit costs one unit.
 */
function waysOut(
  work: Work,
  rule: DenyRule,
  lists: readonly string[],
  target: RuleTarget,
  exemptCovers: Map<object, FilterCondition[] | null>,
): FilterCondition[][] {
  const ways: FilterCondition[][] = [];
  const escape = presorted(work, escapeConditions(rule.scope, lists));
  if (escape !== null) {
    for (let index = 0; index < escape.length; index += 1) {
      const condition = escape[index];
      if (condition === undefined) throw new Error("A deny rule could not be read.");
      append(ways, [condition]);
    }
  }
  const exempt = rule.exemptRoles ?? [];
  const seen = newSet<string>();
  for (let index = 0; index < exempt.length; index += 1) {
    const role = exempt[index];
    if (role === undefined) throw new Error("A deny rule could not be read.");
    charge(work, 1);
    if (setHas(seen, role)) continue;
    setAdd(seen, role);
    const assignments = assignmentsOf(target, role);
    for (let item = 0; item < assignments.length; item += 1) {
      const assignment = assignments[item];
      if (assignment === undefined) throw new Error("A role assignment could not be read.");
      charge(work, 1);
      let cover = mapGet(exemptCovers, assignment);
      if (cover === undefined) {
        cover = presorted(work, coverConditions(assignment.scope, lists));
        mapSet(exemptCovers, assignment, cover);
      }
      // A cover of no condition is scope `all`, which lifted the rule before it got here.
      if (cover !== null && cover.length > 0) append(ways, cover);
    }
  }
  return ways;
}

/** The conditions of the scope and of the limits of one role grant. */
interface GrantParts {
  readonly scope: FilterCondition[] | null;
  readonly limits: FilterCondition[] | null;
}

/**
 * The conditions with the values of each condition with a value list sorted. Every condition is
 * charged once for building it, also a list of one value, and a list is charged for the
 * comparisons of its sort: about n log2 n of them, each of which reads two values up to twice
 * (compareText tests `<` and then `>`). Every later conjunction gets the lists sorted, and the
 * sorts in canonical() and add() pass sorted runs with about one comparison per value.
 */
function presorted(work: Work, conditions: FilterCondition[] | null): FilterCondition[] | null {
  if (conditions === null) return null;
  const result: FilterCondition[] = [];
  for (let index = 0; index < conditions.length; index += 1) {
    const condition = conditions[index];
    if (condition === undefined) throw new Error("A condition could not be read.");
    if (!hasValues(condition)) {
      charge(work, conditionWork(condition));
      append(result, condition);
      continue;
    }
    charge(work, conditionWork(condition) * (1 + 2 * log2Ceiling(condition.values.length)));
    if (condition.values.length < 2) {
      append(result, condition);
      continue;
    }
    const values = sorted(condition.values, compareText);
    append(result, withValues(condition, values));
  }
  return result;
}

/**
 * The values sorted by code unit. Every list that reaches a conjunction is sorted, so a merged
 * list is often in order already: one `<` per pair finds that, where the sort would compare each
 * pair with compareText, which can read both values twice.
 */
function inOrder(values: string[]): string[] {
  for (let index = 1; index < values.length; index += 1) {
    const previous = values[index - 1];
    const value = values[index];
    if (previous === undefined || value === undefined || !(previous < value)) {
      return sorted(values, compareText);
    }
  }
  return values;
}

/** The smallest whole k with 2 ** k >= count: 0 for a list of zero or one item. */
function log2Ceiling(count: number): number {
  let steps = 0;
  for (let size = 1; size < count; size *= 2) steps += 1;
  return steps;
}

/** The conjunction of condition lists in canonical form; null if one of them is null. */
function conjunction(
  work: Work,
  parts: readonly (readonly FilterCondition[] | null)[],
): FilterCondition[] | null {
  charge(work, conjunctionWork);
  const all: FilterCondition[] = [];
  let nameUnits = 1;
  for (let index = 0; index < parts.length; index += 1) {
    const part = parts[index];
    if (part === undefined || part === null) return null;
    for (let item = 0; item < part.length; item += 1) {
      const condition = part[item];
      if (condition === undefined) throw new Error("A condition could not be read.");
      charge(work, conditionWork(condition));
      const units = textWork(condition.property);
      if (units > nameUnits) nameUnits = units;
      append(all, condition);
    }
  }
  charge(work, nameSortWork(all.length, nameUnits));
  return canonical(work, all);
}

/** The condition with other values, of the same kind and on the same property. */
function withValues(condition: ValueCondition, values: readonly string[]): ValueCondition {
  return { property: condition.property, kind: condition.kind, values };
}

/** What one property must meet, merged from every condition on it. */
interface PropertyState {
  text: boolean;
  number: boolean;
  list: boolean;
  /** The `in`, `not_in` and `not_overlaps` conditions on this property, in input order. */
  strings: FilterCondition[];
  /** The values of each `overlaps` condition on this property, in input order. */
  overlaps: (readonly string[])[];
  /** Allowed strings, or null for any string. */
  allowed: Set<string> | null;
  /** The values of the `not_in` or the `not_overlaps` conditions. */
  excluded: Set<string>;
  min: number | null;
  max: number | null;
  below: number | null;
}

/**
 * The conjunction of the conditions, merged per property and sorted: per property one string
 * condition (`in` or `not_in`), or `range` and `below`, or list conditions (see listConditions).
 * Null if no value can meet them all, for example a string condition and a number condition on
 * one property, or disjoint lists.
 */
function canonical(work: Work, conditions: readonly FilterCondition[]): FilterCondition[] | null {
  const states = newMap<string, PropertyState>();
  const names: string[] = [];
  for (let index = 0; index < conditions.length; index += 1) {
    const condition = conditions[index];
    if (condition === undefined) throw new Error("A condition could not be read.");
    let state = mapGet(states, condition.property);
    if (state === undefined) {
      state = {
        text: false,
        number: false,
        list: false,
        strings: [],
        overlaps: [],
        allowed: null,
        excluded: newSet<string>(),
        min: null,
        max: null,
        below: null,
      };
      mapSet(states, condition.property, state);
      append(names, condition.property);
    }
    if (condition.kind === "in") {
      state.text = true;
      append(state.strings, condition);
      const next = newSet<string>();
      for (let item = 0; item < condition.values.length; item += 1) {
        const value = condition.values[item];
        if (value === undefined) throw new Error("A condition could not be read.");
        if (state.allowed === null || setHas(state.allowed, value)) setAdd(next, value);
      }
      state.allowed = next;
    } else if (condition.kind === "not_in") {
      state.text = true;
      append(state.strings, condition);
      for (let item = 0; item < condition.values.length; item += 1) {
        const value = condition.values[item];
        if (value === undefined) throw new Error("A condition could not be read.");
        setAdd(state.excluded, value);
      }
    } else if (condition.kind === "overlaps") {
      state.list = true;
      append(state.overlaps, condition.values);
    } else if (condition.kind === "not_overlaps") {
      state.list = true;
      append(state.strings, condition);
      for (let item = 0; item < condition.values.length; item += 1) {
        const value = condition.values[item];
        if (value === undefined) throw new Error("A condition could not be read.");
        setAdd(state.excluded, value);
      }
    } else if (condition.kind === "range") {
      // A bound that is not a finite number would drop out of the comparisons below.
      if (!finiteOrNull(condition.min) || !finiteOrNull(condition.max)) {
        throw new Error("A range bound is not a finite number.");
      }
      state.number = true;
      if (condition.min !== null && (state.min === null || condition.min > state.min)) {
        state.min = condition.min;
      }
      if (condition.max !== null && (state.max === null || condition.max < state.max)) {
        state.max = condition.max;
      }
    } else if (condition.kind === "below") {
      if (!finiteOrNull(condition.value) || condition.value === null) {
        throw new Error("A threshold is not a finite number.");
      }
      state.number = true;
      if (state.below === null || condition.value < state.below) state.below = condition.value;
    } else {
      throw new Error("A condition has an unknown kind.");
    }
  }

  const result: FilterCondition[] = [];
  const order = sorted(names, compareText);
  for (let index = 0; index < order.length; index += 1) {
    const property = order[index];
    const state = property === undefined ? undefined : mapGet(states, property);
    if (property === undefined || state === undefined) {
      throw new Error("A condition could not be read.");
    }
    // A string, a number and a list are three types: no value meets conditions of two.
    if (state.list ? state.text || state.number : state.text && state.number) return null;
    if (state.list) {
      const listed = listConditions(work, property, state);
      if (listed === null) return null;
      for (let item = 0; item < listed.length; item += 1) {
        const condition = listed[item];
        if (condition === undefined) throw new Error("A condition could not be read.");
        append(result, condition);
      }
    } else if (state.text) {
      if (state.allowed !== null) {
        const values: string[] = [];
        // A Set keeps insertion order; read it through the conditions of the property instead
        // of an iterator, which a replaced Set.prototype method could answer.
        collect(state, values);
        if (values.length === 0) return null;
        append(result, { property, kind: "in", values: inOrder(values) });
      } else {
        const values: string[] = [];
        collect(state, values);
        if (values.length === 0) throw new Error("A not_in condition has no values.");
        append(result, { property, kind: "not_in", values: inOrder(values) });
      }
    } else {
      const { min, max } = state;
      let below = state.below;
      if (min !== null && max !== null && min > max) return null;
      if (below !== null && min !== null && !(min < below)) return null;
      // x <= max < below already gives x < below.
      if (below !== null && max !== null && max < below) below = null;
      if (min === null && max === null && below === null) {
        throw new Error("A number condition has no bound.");
      }
      if (min !== null || max !== null) append(result, { property, kind: "range", min, max });
      if (below !== null) append(result, { property, kind: "below", value: below });
    }
  }
  return result;
}

/**
 * The list conditions of one property: its `overlaps` conditions, each of which must hold, then
 * one `not_overlaps` with the union of the excluded values. Two lists that each overlap the list
 * do not make an overlap with their intersection, so the `overlaps` conditions stay apart. Sound
 * reductions only:
 * - An `overlaps` loses the excluded values: with no excluded value in the list, a shared value
 *   is one of the others. If none is left, no list meets the conditions: null.
 * - An `overlaps` whose values contain all values of another is dropped: an overlap with the
 *   smaller list is an overlap with the larger one.
 * The subset tests read the values of both lists; they are charged.
 */
function listConditions(
  work: Work,
  property: string,
  state: PropertyState,
): FilterCondition[] | null {
  const reduced: string[][] = [];
  for (let index = 0; index < state.overlaps.length; index += 1) {
    const values = state.overlaps[index];
    if (values === undefined) throw new Error("A condition could not be read.");
    const kept: string[] = [];
    const seen = newSet<string>();
    for (let item = 0; item < values.length; item += 1) {
      const value = values[item];
      if (value === undefined) throw new Error("A condition could not be read.");
      if (setHas(seen, value) || setHas(state.excluded, value)) continue;
      setAdd(seen, value);
      append(kept, value);
    }
    if (kept.length === 0) return null;
    append(reduced, kept);
  }
  // Shorter lists first, so a list is tested only against lists that can be its subset.
  const bySize = sorted(reduced, (left, right) => left.length - right.length);
  const result: FilterCondition[] = [];
  const smaller: string[][] = [];
  for (let index = 0; index < bySize.length; index += 1) {
    const values = bySize[index];
    if (values === undefined) throw new Error("A condition could not be read.");
    if (smaller.length > 0 && containsOneOf(work, values, smaller)) continue;
    append(smaller, values);
    append(result, { property, kind: "overlaps", values: inOrder(values) });
  }
  const excluded: string[] = [];
  collectKind(state.strings, "not_overlaps", excluded);
  if (excluded.length > 0) {
    append(result, { property, kind: "not_overlaps", values: inOrder(excluded) });
  }
  return result;
}

/** True if `values` holds every value of one of the lists. Charges the values it reads. */
function containsOneOf(work: Work, values: readonly string[], lists: readonly string[][]): boolean {
  charge(work, valuesWork(values));
  const present = newSet<string>();
  for (let index = 0; index < values.length; index += 1) {
    const value = values[index];
    if (value !== undefined) setAdd(present, value);
  }
  for (let index = 0; index < lists.length; index += 1) {
    const list = lists[index];
    if (list === undefined) throw new Error("A condition could not be read.");
    charge(work, valuesWork(list));
    let subset = true;
    for (let item = 0; item < list.length && subset; item += 1) {
      const value = list[item];
      subset = value !== undefined && setHas(present, value);
    }
    if (subset) return true;
  }
  return false;
}

/** The values of the conditions of one kind, each once, in input order. */
function collectKind(
  conditions: readonly FilterCondition[],
  kind: ValueCondition["kind"],
  values: string[],
): void {
  const seen = newSet<string>();
  for (let index = 0; index < conditions.length; index += 1) {
    const condition = conditions[index];
    if (condition === undefined || condition.kind !== kind) continue;
    for (let item = 0; item < condition.values.length; item += 1) {
      const value = condition.values[item];
      if (value === undefined || setHas(seen, value)) continue;
      setAdd(seen, value);
      append(values, value);
    }
  }
}

function finiteOrNull(value: number | null): boolean {
  return value === null || (typeof value === "number" && isFiniteNumber(value));
}

/**
 * The string values of one merged property, each once: for `in`, the allowed values that are
 * not excluded; for `not_in`, the excluded values. Walks the conditions of the property by index.
 */
function collect(state: PropertyState, values: string[]): void {
  const conditions = state.strings;
  const seen = newSet<string>();
  const allowed = state.allowed;
  for (let index = 0; index < conditions.length; index += 1) {
    const condition = conditions[index];
    if (condition === undefined) continue;
    const wanted = allowed === null ? "not_in" : "in";
    if (condition.kind !== wanted) continue;
    for (let item = 0; item < condition.values.length; item += 1) {
      const value = condition.values[item];
      if (value === undefined || setHas(seen, value)) continue;
      setAdd(seen, value);
      const keep =
        allowed === null ? true : setHas(allowed, value) && !setHas(state.excluded, value);
      if (keep) append(values, value);
    }
  }
}

/** Entries of a filter in canonical form, OR-combined, without repeats. */
interface TermSet {
  readonly work: Work;
  readonly list: FilterCondition[][];
  /** The conditions over all entries of the list. */
  conditions: number;
  /** Full key of each entry, to drop repeats. */
  readonly keys: KeyNode;
  /** Entries with exactly one `in` or `overlaps` condition, by the key of everything else. */
  readonly merges: KeyNode;
}

function termSet(work: Work): TermSet {
  return { work, list: [], conditions: 0, keys: keyRoot(), merges: keyRoot() };
}

/**
 * Entry keys, looked up in pieces of at most keyPiece characters. V8 hashes a string of more than
 * 16,383 characters by its length only, so a Map with such keys compares a new key with every key
 * of the same length, character by character: 256 entries with long values took seconds.
 */
interface KeyNode {
  /** The index in the list of the entry whose key ends here, or -1. */
  at: number;
  next: Map<string, KeyNode> | null;
}

const keyPiece = 8192;

function keyRoot(): KeyNode {
  return { at: -1, next: null };
}

/** The node of a key; creates the nodes that are missing. */
function keyNode(root: KeyNode, key: string): KeyNode {
  let node = root;
  for (let start = 0; start < key.length; start += keyPiece) {
    const piece = sliceText(key, start, start + keyPiece);
    let next = node.next;
    if (next === null) {
      next = newMap<string, KeyNode>();
      node.next = next;
    }
    let child = mapGet(next, piece);
    if (child === undefined) {
      child = keyRoot();
      mapSet(next, piece, child);
    }
    node = child;
  }
  return node;
}

function hasEmpty(set: TermSet): boolean {
  for (let index = 0; index < set.list.length; index += 1) {
    if (set.list[index]?.length === 0) return true;
  }
  return false;
}

/**
 * Adds an entry. Two entries that each have exactly one `in` or `overlaps` condition and differ
 * only in its values become one entry with the union of the values: (R and x in A) or (R and x in
 * B) is R and x in A or B, and (R and L overlaps A) or (R and L overlaps B) is R and L overlaps A or
 * B. Entries with two or more such conditions are only deduplicated.
 * Returns false if the set would hold more than maxFilterMatches entries or more than
 * maxFilterConditions conditions. A later step can still drop entries, so this can give
 * `per_row` where the finished filter would be within the bounds; it never gives a broader one.
 */
function add(set: TermSet, term: FilterCondition[]): boolean {
  // An entry over the bound can never be returned: stop before the work of merging it.
  if (term.length > maxFilterConditions) return false;
  charge(set.work, term.length);
  let inAt = -1;
  let inCount = 0;
  for (let index = 0; index < term.length; index += 1) {
    const kind = term[index]?.kind;
    if (kind === "in" || kind === "overlaps") {
      inAt = index;
      inCount += 1;
    }
  }
  if (inCount === 1) {
    const merge = keyOf(term, inAt);
    charge(set.work, merge.length >>> 6);
    const node = keyNode(set.merges, merge);
    const target = node.at < 0 ? undefined : set.list[node.at];
    const existing = target?.[inAt];
    const incoming = term[inAt];
    if (
      target !== undefined &&
      existing !== undefined &&
      incoming !== undefined &&
      (existing.kind === "in" || existing.kind === "overlaps") &&
      existing.kind === incoming.kind
    ) {
      charge(set.work, conditionWork(existing) + conditionWork(incoming));
      const values: string[] = [];
      const seen = newSet<string>();
      const lists = [existing.values, incoming.values];
      for (let which = 0; which < lists.length; which += 1) {
        const list = lists[which] ?? [];
        for (let item = 0; item < list.length; item += 1) {
          const value = list[item];
          if (value === undefined || setHas(seen, value)) continue;
          setAdd(seen, value);
          append(values, value);
        }
      }
      target[inAt] = withValues(existing, inOrder(values));
      return true;
    }
    if (!room(set, term)) return false;
    node.at = set.list.length;
    append(set.list, term);
    return true;
  }
  const key = keyOf(term, -1);
  charge(set.work, key.length >>> 6);
  const node = keyNode(set.keys, key);
  if (node.at >= 0) return true;
  if (!room(set, term)) return false;
  node.at = set.list.length;
  append(set.list, term);
  return true;
}

/** True if the set can take one more entry; counts its conditions. */
function room(set: TermSet, term: readonly FilterCondition[]): boolean {
  if (set.list.length >= maxFilterMatches) return false;
  set.conditions += term.length;
  return set.conditions <= maxFilterConditions;
}

/**
 * The AND of each entry with each alternative, as a new set. Gives "too_complex" if the step
 * would combine more than maxPairs pairs, or keep more than maxFilterMatches entries or more than
 * maxFilterConditions conditions.
 */
function product(
  set: TermSet,
  alternatives: readonly (readonly FilterCondition[])[],
): TermSet | typeof tooComplex {
  if (set.list.length * alternatives.length > maxPairs) return tooComplex;
  const next = termSet(set.work);
  for (let index = 0; index < set.list.length; index += 1) {
    const term = set.list[index];
    if (term === undefined) throw new Error("A filter entry could not be read.");
    for (let item = 0; item < alternatives.length; item += 1) {
      const alternative = alternatives[item];
      if (alternative === undefined) throw new Error("A filter entry could not be read.");
      const combined = conjunction(set.work, [term, alternative]);
      if (combined !== null && !add(next, combined)) return tooComplex;
    }
  }
  return next;
}

/**
 * A text key of an entry, leaving out the values of the condition at `skip` (-1: none). Each
 * string is prefixed with its length, so no two entries share a key. No JSON.stringify: it would
 * look up toJSON through the prototype chain.
 */
function keyOf(term: readonly FilterCondition[], skip: number): string {
  let key = "";
  if (skip >= 0) {
    // The skipped condition's place, kind and property stay in the key; only its values are left
    // out. An `in` key keeps the text of release 0.2.0, because add() charges the key length and
    // a longer key would move the work bound for inputs without lists. An `overlaps` key has the
    // marker `o|` after the place, where an `in` key has a digit, so the two never share a key.
    const skipped = term[skip];
    if (skipped === undefined) throw new Error("A condition could not be read.");
    const marker = skipped.kind === "overlaps" ? "o|" : "";
    key = `${skip}|${marker}${skipped.property.length}:${skipped.property}|`;
  }
  for (let index = 0; index < term.length; index += 1) {
    if (index === skip) continue;
    const condition = term[index];
    if (condition === undefined) throw new Error("A condition could not be read.");
    key += `${condition.property.length}:${condition.property}${condition.kind}`;
    if (hasValues(condition)) {
      key += `[${condition.values.length}`;
      for (let item = 0; item < condition.values.length; item += 1) {
        const value = condition.values[item] ?? "";
        key += `,${value.length}:${value}`;
      }
      key += "]";
    } else if (condition.kind === "range") {
      key += `(${condition.min ?? "n"},${condition.max ?? "n"})`;
    } else {
      key += `(${condition.value})`;
    }
  }
  return key;
}

function freezeTerm(term: readonly FilterCondition[]): readonly FilterCondition[] {
  const copy: FilterCondition[] = [];
  for (let index = 0; index < term.length; index += 1) {
    const condition = term[index];
    if (condition === undefined) throw new Error("A condition could not be read.");
    if (hasValues(condition)) {
      append(copy, freeze(withValues(condition, freeze(condition.values))));
    } else {
      append(copy, freeze(condition));
    }
  }
  return freeze(copy);
}
