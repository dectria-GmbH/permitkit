/**
 * Exempt roles of deny rules. A deny rule with `exemptRoles` does not apply to a subject that
 * holds one of these roles with an assignment whose scope covers the resource. A role name alone
 * is not enough: an assignment for one part of the resources lifts the rule only there.
 */

import { scopeCovers, type Properties } from "./engine/conditions.js";
import { append, mapGet, mapSet, newMap } from "./intrinsics.js";
import type { RoleAssignment, Subject } from "./request.js";

/**
 * The subject and the resource that deny rules are checked against. It caches, per role name,
 * whether an assignment of that role covers the resource, so that each assignment scope is read
 * at most once for any number of deny rules and exempt roles. One target holds one subject and
 * one set of resource properties; `properties` undefined stands for a resource whose properties
 * are not known yet, which only an assignment with scope `all` covers.
 */
export interface RuleTarget {
  readonly subject: Subject;
  readonly properties: Properties;
  /** The subject's role assignments by role name, built on first use. */
  byRole: Map<string, RoleAssignment[]> | null;
  /** Per role name: true if one of its assignments covers the resource. */
  readonly covered: Map<string, boolean>;
}

/**
 * Holds the rule target of one subject and one resource. It stays null until a matching deny rule
 * has exempt roles, so a policy without `exemptRoles` builds no target.
 */
export interface TargetSlot {
  ruleTarget: RuleTarget | null;
}

export function ruleTarget(subject: Subject, properties: Properties): RuleTarget {
  return { subject, properties, byRole: null, covered: newMap() };
}

const noAssignments: readonly RoleAssignment[] = [];

/** The subject's assignments of one role, in request order. */
export function assignmentsOf(target: RuleTarget, role: string): readonly RoleAssignment[] {
  let byRole = target.byRole;
  if (byRole === null) {
    byRole = newMap();
    const roles = target.subject.roles;
    for (let index = 0; index < roles.length; index += 1) {
      const assignment = roles[index];
      if (assignment === undefined) continue;
      const list = mapGet(byRole, assignment.role);
      if (list === undefined) mapSet(byRole, assignment.role, [assignment]);
      else append(list, assignment);
    }
    target.byRole = byRole;
  }
  return mapGet(byRole, role) ?? noAssignments;
}

/** The first of the roles that the subject holds with a covering assignment, or null. */
export function exemptingRole(roles: readonly string[], target: RuleTarget): string | null {
  for (let index = 0; index < roles.length; index += 1) {
    const role = roles[index];
    if (role !== undefined && covers(target, role)) return role;
  }
  return null;
}

function covers(target: RuleTarget, role: string): boolean {
  const known = mapGet(target.covered, role);
  if (known !== undefined) return known;
  const assignments = assignmentsOf(target, role);
  let result = false;
  for (let index = 0; index < assignments.length && !result; index += 1) {
    const assignment = assignments[index];
    result = assignment !== undefined && scopeCovers(assignment.scope, target.properties).ok;
  }
  mapSet(target.covered, role, result);
  return result;
}
