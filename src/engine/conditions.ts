/**
 * Condition matching. This module is the only place that interprets scopes, limits and
 * thresholds. It is permitkit's own small engine; no third-party rule engine is used.
 * Every lookup uses own properties only, so names such as `constructor` cannot match
 * inherited values. Every function fails toward less access for a value whose `kind` it does
 * not know, so a schema gap cannot turn into a wide match. Every built-in is called through a
 * copy captured at load (see intrinsics.ts), and lists are read by index.
 */

import {
  append,
  contains,
  freeze,
  hasOwn,
  isArray,
  isFiniteNumber,
  newSet,
  objectKeys,
  setAdd,
  setHas,
  weakMapGet,
  weakMapSet,
} from "../intrinsics.js";
import type { PropertyValue } from "../request.js";

export type Properties = Readonly<Record<string, PropertyValue>> | undefined;

type ScopeLike =
  | { readonly kind: "all" }
  | { readonly kind: "match"; readonly properties: Readonly<Record<string, readonly string[]>> };
type LimitsLike =
  | { readonly kind: "unlimited" }
  | {
      readonly kind: "range";
      readonly properties: Readonly<
        Record<string, { readonly min: number | null; readonly max: number | null }>
      >;
    };
type WhenLike =
  | { readonly kind: "always" }
  | {
      readonly kind: "threshold";
      readonly properties: Readonly<Record<string, { readonly gte: number }>>;
    };

export type ScopeResult =
  | { ok: true }
  | {
      ok: false;
      property: string | null;
      allowed: readonly string[];
      actual: PropertyValue | undefined;
    };

export type LimitResult =
  | { ok: true }
  | {
      ok: false;
      property: string | null;
      min: number | null;
      max: number | null;
      actual: PropertyValue | undefined;
    };

export function ownValue(properties: Properties, name: string): PropertyValue | undefined {
  if (properties === undefined || !hasOwn(properties, name)) return undefined;
  return properties[name];
}

// Shared sentinels, frozen, so a caller that changes one result cannot change later ones.
const unknownScope: ScopeResult = freeze({
  ok: false,
  property: null,
  allowed: freeze([]),
  actual: undefined,
});

/**
 * The values of a validated list as a Set, built once per list. The validators copy every list,
 * so one list belongs to one validated request: the deny rules, every grant and every approver
 * of that request share its Set. Without it, each scope check would compare two lists of up to
 * 1,000 values pair by pair.
 */
const listSets = new WeakMap<readonly string[], Set<string>>();

/** True if the two lists share a value. Walks `allowed` against the Set of `actual`. */
function overlaps(allowed: readonly string[], actual: readonly string[]): boolean {
  if (actual.length === 0) return false;
  let values = weakMapGet(listSets, actual);
  if (values === undefined) {
    values = newSet<string>();
    for (let index = 0; index < actual.length; index += 1) {
      const value = actual[index];
      if (value !== undefined) setAdd(values, value);
    }
    weakMapSet(listSets, actual, values);
  }
  for (let index = 0; index < allowed.length; index += 1) {
    const value = allowed[index];
    if (value !== undefined && setHas(values, value)) return true;
  }
  return false;
}

/**
 * True if a resource value meets the allowed values of a match scope: a string that is one of
 * them, or a list of strings that shares at least one of them.
 */
function inside(allowed: readonly string[], actual: PropertyValue | undefined): boolean {
  if (typeof actual === "string") return contains(allowed, actual);
  return isArray(actual) && overlaps(allowed, actual);
}

/**
 * A scope covers a resource if it is `all`, or if it is `match` and every listed property is
 * present on the resource as a string that is one of the allowed values, or as a list of
 * strings that shares at least one of them. A missing property, null or an empty list does not
 * match. Any other value covers nothing.
 */
export function scopeCovers(scope: ScopeLike, properties: Properties): ScopeResult {
  const kind = ownKind(scope);
  if (kind === "all") return { ok: true };
  if (kind !== "match" || scope.kind !== "match") return unknownScope;
  const listed = scope.properties;
  const names = objectKeys(listed);
  if (names.length === 0) return unknownScope;
  // Index loops, no for-of: an early return closes an iterator, and closing reads `return`
  // through the prototype chain, which a polluted Object.prototype supplies.
  for (let index = 0; index < names.length; index += 1) {
    const name = names[index];
    if (name === undefined) return unknownScope;
    const allowed = listed[name] ?? [];
    const actual = ownValue(properties, name);
    if (!inside(allowed, actual)) return { ok: false, property: name, allowed, actual };
  }
  return { ok: true };
}

/**
 * A deny scope touches a resource if it is `all`, or if it is `match` and no listed property
 * is present as a string outside its listed values or as a non-empty list that shares none of
 * them. A missing property, null, an empty list or a value of another type counts as inside, so
 * leaving out a property never escapes a deny rule. Any other value touches every resource, so a
 * broken deny scope denies more, never less.
 */
export function scopeTouches(scope: ScopeLike, properties: Properties): boolean {
  if (ownKind(scope) !== "match" || scope.kind !== "match") return true;
  const listed = scope.properties;
  const names = objectKeys(listed);
  for (let index = 0; index < names.length; index += 1) {
    const name = names[index];
    if (name === undefined) return true;
    const allowed = listed[name] ?? [];
    const actual = ownValue(properties, name);
    const outside =
      typeof actual === "string" || (isArray(actual) && actual.length > 0)
        ? !inside(allowed, actual)
        : false;
    if (outside) return false;
  }
  return true;
}

const unknownLimits: LimitResult = freeze({
  ok: false,
  property: null,
  min: null,
  max: null,
  actual: undefined,
});

/**
 * Limits hold if they are `unlimited`, or if they are `range` and every listed property is a
 * finite number inside its inclusive range. A missing property exceeds the limit. Any other
 * value holds for nothing.
 */
export function limitsHold(limits: LimitsLike, properties: Properties): LimitResult {
  const kind = ownKind(limits);
  if (kind === "unlimited") return { ok: true };
  if (kind !== "range" || limits.kind !== "range") return unknownLimits;
  const listed = limits.properties;
  const names = objectKeys(listed);
  if (names.length === 0) return unknownLimits;
  for (let index = 0; index < names.length; index += 1) {
    const name = names[index];
    if (name === undefined) return unknownLimits;
    const limit = listed[name];
    if (limit === undefined) return unknownLimits;
    const actual = ownValue(properties, name);
    const min: unknown = limit.min;
    const max: unknown = limit.max;
    // Each bound is a number or null, and one of them is a number. Anything else holds for
    // nothing, so a lost bound never reads as open.
    const minOk = min === null || typeof min === "number";
    const maxOk = max === null || typeof max === "number";
    if (!minOk || !maxOk || (min === null && max === null)) return unknownLimits;
    const within =
      typeof actual === "number" &&
      isFiniteNumber(actual) &&
      (min === null || actual >= min) &&
      (max === null || actual <= max);
    if (!within) {
      return { ok: false, property: name, min, max, actual };
    }
  }
  return { ok: true };
}

/**
 * A `when` condition applies if it is `always`, or if it is `threshold` and any listed
 * property is missing, not a finite number, or at least its `gte` value. Any other value
 * applies. This errs toward more approvals.
 */
export function whenApplies(when: WhenLike, properties: Properties): boolean {
  if (ownKind(when) !== "threshold" || when.kind !== "threshold") return true;
  const listed = when.properties;
  const names = objectKeys(listed);
  if (names.length === 0) return true;
  for (let index = 0; index < names.length; index += 1) {
    const name = names[index];
    if (name === undefined) return true;
    const condition = listed[name];
    if (condition === undefined) return true;
    const actual = ownValue(properties, name);
    if (typeof actual !== "number" || !isFiniteNumber(actual) || actual >= condition.gte) {
      return true;
    }
  }
  return false;
}

/** The own `kind` of a value, or undefined. Never an inherited one. */
export function ownKind(value: { readonly kind: string }): unknown {
  if (typeof value !== "object" || value === null || !hasOwn(value, "kind")) {
    return undefined;
  }
  const kind: unknown = (value as { readonly kind: unknown }).kind;
  return kind;
}

/**
 * One condition of a scope filter on one resource property. Each kind includes a type test, so a
 * missing property, `null` or a value of the other type never meets it:
 * - `in`: the property is a string and one of `values`.
 * - `not_in`: the property is a string and none of `values`.
 * - `range`: the property is a finite number from `min` to `max`, both inclusive. `null` is an
 *   open side; at least one side is a number.
 * - `below`: the property is a finite number less than `value`.
 * - `overlaps`: the property is a list of strings that shares at least one value with `values`.
 * - `not_overlaps`: the property is a non-empty list of strings that shares no value with
 *   `values`.
 */
export type FilterCondition =
  | { readonly property: string; readonly kind: "in"; readonly values: readonly string[] }
  | { readonly property: string; readonly kind: "not_in"; readonly values: readonly string[] }
  | { readonly property: string; readonly kind: "overlaps"; readonly values: readonly string[] }
  | {
      readonly property: string;
      readonly kind: "not_overlaps";
      readonly values: readonly string[];
    }
  | {
      readonly property: string;
      readonly kind: "range";
      readonly min: number | null;
      readonly max: number | null;
    }
  | { readonly property: string; readonly kind: "below"; readonly value: number };

// The four functions below translate a scope, a limit or a condition into filter conditions.
// Each one mirrors one of the functions above, branch for branch: a change to scopeCovers,
// scopeTouches, limitsHold or whenApplies needs the same change here. A shape that the
// validators refuse gets the answer of the function it mirrors, or an error where no filter
// condition can state that answer; scopeFilter() turns an error into a deny.
// `lists` names the list properties of the queried resource type. The validators allow a list
// exactly on these properties and a scalar on every other, so a scope on a list property becomes
// an overlap condition and a scope on any other property a string condition.

/**
 * Conditions that all hold exactly where scopeCovers(scope, properties) is ok, or null where it
 * covers no resource.
 */
export function coverConditions(
  scope: ScopeLike,
  lists: readonly string[],
): FilterCondition[] | null {
  const kind = ownKind(scope);
  if (kind === "all") return [];
  if (kind !== "match" || scope.kind !== "match") return null;
  const listed = scope.properties;
  const names = objectKeys(listed);
  if (names.length === 0) return null;
  const conditions: FilterCondition[] = [];
  for (let index = 0; index < names.length; index += 1) {
    const name = names[index];
    if (name === undefined) return null;
    const allowed = listed[name] ?? [];
    // No string is in an empty list, and no list overlaps it.
    if (allowed.length === 0) return null;
    const cover = contains(lists, name) ? "overlaps" : "in";
    append(conditions, { property: name, kind: cover, values: allowed });
  }
  return conditions;
}

/**
 * The ways out of a deny scope: a resource escapes the scope exactly where one of these
 * conditions holds, that is where scopeTouches(scope, properties) is false. Null if no resource
 * escapes it.
 */
export function escapeConditions(
  scope: ScopeLike,
  lists: readonly string[],
): FilterCondition[] | null {
  if (ownKind(scope) !== "match" || scope.kind !== "match") return null;
  const listed = scope.properties;
  const names = objectKeys(listed);
  const conditions: FilterCondition[] = [];
  for (let index = 0; index < names.length; index += 1) {
    const name = names[index];
    if (name === undefined) return null;
    const allowed = listed[name] ?? [];
    // Every string is outside an empty list; no filter condition says "is a string".
    if (allowed.length === 0) throw new Error("A deny scope has an empty value list.");
    const escape = contains(lists, name) ? "not_overlaps" : "not_in";
    append(conditions, { property: name, kind: escape, values: allowed });
  }
  return conditions.length === 0 ? null : conditions;
}

/**
 * Conditions that all hold exactly where limitsHold(limits, properties) is ok, or null where the
 * limits hold for no resource.
 */
export function limitConditions(limits: LimitsLike): FilterCondition[] | null {
  const kind = ownKind(limits);
  if (kind === "unlimited") return [];
  if (kind !== "range" || limits.kind !== "range") return null;
  const listed = limits.properties;
  const names = objectKeys(listed);
  if (names.length === 0) return null;
  const conditions: FilterCondition[] = [];
  for (let index = 0; index < names.length; index += 1) {
    const name = names[index];
    if (name === undefined) return null;
    const limit = listed[name];
    if (limit === undefined) return null;
    const min = boundOf(limit.min);
    const max = boundOf(limit.max);
    if (min === undefined || max === undefined || (min === null && max === null)) return null;
    append(conditions, { property: name, kind: "range", min, max });
  }
  return conditions;
}

/**
 * Conditions that all hold exactly where whenApplies(when, properties) is false, or null where
 * the condition applies to every resource. A `gte` that is not a finite number gives null, so
 * a broken threshold exempts nothing.
 */
export function exemptConditions(when: WhenLike): FilterCondition[] | null {
  if (ownKind(when) !== "threshold" || when.kind !== "threshold") return null;
  const listed = when.properties;
  const names = objectKeys(listed);
  if (names.length === 0) return null;
  const conditions: FilterCondition[] = [];
  for (let index = 0; index < names.length; index += 1) {
    const name = names[index];
    if (name === undefined) return null;
    const condition = listed[name];
    if (condition === undefined) return null;
    const gte: unknown = condition.gte;
    if (typeof gte !== "number" || !isFiniteNumber(gte)) return null;
    append(conditions, { property: name, kind: "below", value: gte });
  }
  return conditions;
}

/** A range bound as limitsHold reads it: a number or null, otherwise undefined. */
function boundOf(value: unknown): number | null | undefined {
  return value === null || typeof value === "number" ? value : undefined;
}
