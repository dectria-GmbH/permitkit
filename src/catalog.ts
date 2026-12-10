import { compareText, digest } from "./canonical.js";
import { PermitkitError, type PolicyIssue } from "./errors.js";
import {
  indexOfText,
  mapGet,
  setHas,
  sliceText,
  sorted,
  weakSetAdd,
  weakSetHas,
} from "./intrinsics.js";

const namePattern = /^[a-z][a-z0-9_-]*$/;

export interface ResourceDefinition {
  /** Actions on this resource type. Permission names are `<resource>:<action>`. */
  readonly actions: readonly string[];
  /** Names of string properties that grants and role assignments may restrict. */
  readonly scopes?: readonly string[];
  /**
   * Names of properties whose value is a list of strings. Grants, role assignments, agent grant
   * entries and deny rules may restrict them like `scopes`; a scope on one matches by overlap.
   */
  readonly listScopes?: readonly string[];
  /** Names of numeric properties that grants may cap and approval rules may test. */
  readonly limits?: readonly string[];
}

interface NormalizedResource {
  actions: string[];
  scopes: string[];
  listScopes?: string[];
  limits: string[];
}

export type CatalogDefinition = Readonly<Record<string, ResourceDefinition>>;

export interface ResourceEntry {
  readonly type: string;
  readonly actions: readonly string[];
  readonly scopes: readonly string[];
  readonly listScopes: readonly string[];
  readonly limits: readonly string[];
}

/**
 * The fixed permission catalogue. It lives in code, so a new permission needs a release.
 * Policies (roles, scopes, limits) are data and may only refer to catalogued names.
 */
export interface Catalog {
  /** All permission names, sorted. */
  readonly permissions: readonly string[];
  /** All resource entries, sorted by type. */
  readonly resources: readonly ResourceEntry[];
  /** SHA-256 over the canonical catalogue. Part of every policy digest. */
  readonly digest: string;
  isPermission(permission: string): boolean;
  /** The resource entry of a permission, or undefined if the permission is unknown. */
  resourceOf(permission: string): ResourceEntry | undefined;
}

const catalogs = new WeakSet<object>();

/** True only for objects that defineCatalog returned in this process. */
export function isCatalog(value: unknown): value is Catalog {
  return typeof value === "object" && value !== null && weakSetHas(catalogs, value);
}

export function defineCatalog(definition: CatalogDefinition): Catalog {
  const issues: PolicyIssue[] = [];
  const resources = new Map<string, ResourceEntry>();
  const permissions = new Set<string>();
  const normalized: Record<string, NormalizedResource> = {};

  for (const type of Object.keys(definition)) {
    const entry = definition[type];
    if (!namePattern.test(type)) {
      issues.push(issue(type, "Resource type name is not valid."));
      continue;
    }
    if (typeof entry !== "object" || entry === null) {
      issues.push(issue(type, "A resource type needs a definition object."));
      continue;
    }
    const actions: unknown = Object.hasOwn(entry, "actions") ? entry.actions : undefined;
    if (!Array.isArray(actions) || actions.length === 0) {
      issues.push(issue(`${type}.actions`, "A resource type needs at least one action."));
      continue;
    }
    const actionNames = actions.filter((name): name is string => typeof name === "string");
    if (actionNames.length !== actions.length) {
      issues.push(issue(`${type}.actions`, "Every action name must be a string."));
      continue;
    }
    // A string would spread into one-letter names. scopes and limits keep the 0.2.0 reading.
    const listScopes: unknown = Object.hasOwn(entry, "listScopes") ? entry.listScopes : undefined;
    if (listScopes !== undefined && listScopes !== null && !Array.isArray(listScopes)) {
      issues.push(issue(`${type}.listScopes`, "List scopes must be a list of property names."));
    }
    const lists = {
      actions: actionNames,
      scopes: [...((Object.hasOwn(entry, "scopes") ? entry.scopes : undefined) ?? [])],
      listScopes: Array.isArray(listScopes) ? [...(listScopes as readonly string[])] : [],
      limits: [...((Object.hasOwn(entry, "limits") ? entry.limits : undefined) ?? [])],
    };
    for (const key of ["actions", "scopes", "listScopes", "limits"] as const) {
      const list = lists[key];
      const seen = new Set<string>();
      for (const name of list) {
        if (typeof name !== "string" || !namePattern.test(name)) {
          issues.push(issue(`${type}.${key}`, `Name ${JSON.stringify(name)} is not valid.`));
        } else if (seen.has(name)) {
          issues.push(issue(`${type}.${key}`, `Name ${name} appears twice.`));
        }
        seen.add(name);
      }
    }
    for (const name of lists.scopes) {
      if (lists.limits.includes(name)) {
        issues.push(issue(type, `Property ${name} cannot be both a scope and a limit.`));
      }
      if (lists.listScopes.includes(name)) {
        issues.push(issue(type, `Property ${name} cannot be both a scope and a list scope.`));
      }
    }
    for (const name of lists.listScopes) {
      if (lists.limits.includes(name)) {
        issues.push(issue(type, `Property ${name} cannot be both a list scope and a limit.`));
      }
    }
    resources.set(
      type,
      Object.freeze({
        type,
        actions: Object.freeze(sorted([...lists.actions], compareText)),
        scopes: Object.freeze(sorted([...lists.scopes], compareText)),
        listScopes: Object.freeze(sorted([...lists.listScopes], compareText)),
        limits: Object.freeze(sorted([...lists.limits], compareText)),
      }),
    );
    for (const action of lists.actions) permissions.add(`${type}:${action}`);
    // listScopes is in the digest only where declared, so existing catalogues keep their digest.
    normalized[type] = {
      actions: sorted([...lists.actions], compareText),
      scopes: sorted([...lists.scopes], compareText),
      ...(lists.listScopes.length > 0
        ? { listScopes: sorted([...lists.listScopes], compareText) }
        : {}),
      limits: sorted([...lists.limits], compareText),
    };
  }

  if (resources.size === 0 && issues.length === 0) {
    issues.push(issue("", "The catalogue needs at least one resource type."));
  }
  if (issues.length > 0) {
    throw new PermitkitError("catalog_invalid", "The catalogue definition is not valid.", issues);
  }

  const catalog: Catalog = Object.freeze({
    permissions: Object.freeze(sorted([...permissions], compareText)),
    resources: Object.freeze(
      sorted([...resources.keys()], compareText).map((type) => resources.get(type)!),
    ),
    digest: digest(normalized),
    // Both run on the decision path, so they call the methods captured at load.
    isPermission(permission: string): boolean {
      return setHas(permissions, permission);
    },
    resourceOf(permission: string): ResourceEntry | undefined {
      if (!setHas(permissions, permission)) return undefined;
      const separator = indexOfText(permission, ":");
      return mapGet(resources, sliceText(permission, 0, separator));
    },
  });
  weakSetAdd(catalogs, catalog);
  return catalog;
}

/**
 * The entry of a resource type, or undefined for a type that the catalogue does not list. Runs on
 * the decision path, so it reads the entries by index.
 */
export function resourceEntryOf(catalog: Catalog, type: string): ResourceEntry | undefined {
  const resources = catalog.resources;
  for (let index = 0; index < resources.length; index += 1) {
    const resource = resources[index];
    if (resource !== undefined && resource.type === type) return resource;
  }
  return undefined;
}

function issue(path: string, message: string): PolicyIssue {
  return { path, message, hint: "Fix the catalogue definition in code." };
}
