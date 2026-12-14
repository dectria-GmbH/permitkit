/**
 * The access request: its types and its validator. Every rule here has a named test in
 * `test/request-validator.test.ts` and is compared with the verdicts of the earlier Zod schema in
 * `test/zod-verdicts.test.ts`.
 */

import { resourceEntryOf, type Catalog } from "./catalog.js";
import { contains, isArray, weakMapGet, weakMapSet } from "./intrinsics.js";
import { limits, scope, type Limits, type Scope } from "./policy-document.js";
import { requestTime, timestamp } from "./time.js";
import {
  at,
  bare,
  dictionary,
  fail,
  finiteNumber,
  invalid,
  isObject,
  knownKeys,
  list,
  nullable,
  oneOf,
  optional,
  required,
  text,
  type Check,
} from "./validate.js";

/** Maximum nesting of `act`. RFC 8693 chains in practice are short. */
export const maxActorDepth = 4;

export type RoleAssignment = {
  role: string;
  /** Where the role applies. `{ kind: "all" }` is the only way to say everywhere. */
  scope: Scope;
};

export type AgentGrantEntry = {
  permissions: string[];
  /** Required: a missing scope is refused, never read as the principal's full scope. */
  scope: Scope;
  /** Required: a missing limit is refused, never read as no limit. */
  limits: Limits;
};

/**
 * A grant that a principal gave to an agent. It can only narrow the principal's rights:
 * the effective right is the intersection of the principal's roles and this grant.
 */
export type AgentGrant = {
  id: string;
  principalId: string;
  /** The type of the issuing principal. Ids of humans and services may overlap. */
  principalType: "human" | "service";
  /** The agent this grant is for. Only an actor with this id can use it. */
  agentId: string;
  entries: AgentGrantEntry[];
  /** Start of validity, inclusive. Required; `null` means no start bound. */
  notBefore: string | null;
  expiresAt: string;
  /** Revocation time, exclusive. Required; `null` means not revoked. */
  revokedAt: string | null;
};

export interface Actor {
  type: "agent";
  id: string;
  /** The grant this actor holds, or `null`. The current actor needs one. */
  grant: AgentGrant | null;
  /** Prior actor in the chain, RFC 8693 `act` shape, or `null`. Logged, not decided on. */
  act: Actor | null;
}

export type Subject = {
  type: "human" | "service";
  /** One identity per human. Roles are listed here, never split over accounts. */
  id: string;
  roles: RoleAssignment[];
  /**
   * The current actor if an agent acts on behalf of this principal, or `null` if the principal
   * acts directly. Required: a failed actor lookup must not read as "acts directly".
   */
  act: Actor | null;
};

export type Scalar = string | number | boolean | null;

/**
 * A resource property value: a scalar, or a list of strings on a property that the catalogue
 * declares in `listScopes` of the resource type.
 */
export type PropertyValue = Scalar | readonly string[];

export type AccessRequest = {
  subject: Subject;
  action: { name: string };
  resource: {
    type: string;
    id?: string | undefined;
    properties?: Record<string, PropertyValue> | undefined;
  };
  context: {
    /** Evaluation time. permitkit never reads the clock, so decisions are reproducible. */
    now: string;
    /** If set, the decision denies unless the loaded policy has this version label. */
    policyVersion?: string | undefined;
    /** If set, the decision denies unless the loaded policy has this digest. */
    policyDigest?: string | undefined;
  };
};

const id = text({ min: 1, max: 256 });
const name = text({ min: 1, max: 128 });
const principalType = oneOf(["human", "service"]);

const scalarText = text({ max: 4096 });
const scalarNumber = finiteNumber({});

const scalar: Check<Scalar> = (value, path, issues) => {
  if (value === null || typeof value === "boolean") return value;
  if (typeof value === "string") return scalarText(value, path, issues);
  if (typeof value === "number") return scalarNumber(value, path, issues);
  return fail(issues, path, "Use a string, a finite number, true, false or null.");
};

const roleAssignment: Check<RoleAssignment> = (value, path, issues) => {
  if (!isObject(value)) return fail(issues, path, "Expected a role assignment object.");
  const role = required(value, "role", path, issues, name);
  const where = required(value, "scope", path, issues, scope);
  const known = knownKeys(value, ["role", "scope"], path, issues);
  return role === invalid || where === invalid || !known ? invalid : bare({ role, scope: where });
};

const grantPermissions = list(text({ min: 1 }), { min: 1 });

const agentGrantEntry: Check<AgentGrantEntry> = (value, path, issues) => {
  if (!isObject(value)) return fail(issues, path, "Expected an agent grant entry object.");
  const permissions = required(value, "permissions", path, issues, grantPermissions);
  const where = required(value, "scope", path, issues, scope);
  const bounds = required(value, "limits", path, issues, limits);
  const known = knownKeys(value, ["permissions", "scope", "limits"], path, issues);
  if (permissions === invalid || where === invalid || bounds === invalid || !known) return invalid;
  return bare({ permissions, scope: where, limits: bounds });
};

const agentGrantEntries = list(agentGrantEntry, { min: 1 });

const agentGrant: Check<AgentGrant> = (value, path, issues) => {
  if (!isObject(value)) return fail(issues, path, "Expected an agent grant object.");
  const grantId = required(value, "id", path, issues, id);
  const principalId = required(value, "principalId", path, issues, id);
  const type = required(value, "principalType", path, issues, principalType);
  const agentId = required(value, "agentId", path, issues, id);
  const entries = required(value, "entries", path, issues, agentGrantEntries);
  const notBefore = required(value, "notBefore", path, issues, nullable(timestamp));
  const expiresAt = required(value, "expiresAt", path, issues, timestamp);
  const revokedAt = required(value, "revokedAt", path, issues, nullable(timestamp));
  const known = knownKeys(
    value,
    [
      "id",
      "principalId",
      "principalType",
      "agentId",
      "entries",
      "notBefore",
      "expiresAt",
      "revokedAt",
    ],
    path,
    issues,
  );
  if (
    grantId === invalid ||
    principalId === invalid ||
    type === invalid ||
    agentId === invalid ||
    entries === invalid ||
    notBefore === invalid ||
    expiresAt === invalid ||
    revokedAt === invalid ||
    !known
  ) {
    return invalid;
  }
  return bare({
    id: grantId,
    principalId,
    principalType: type,
    agentId,
    entries,
    notBefore,
    expiresAt,
    revokedAt,
  });
};

const agentType = oneOf(["agent"]);

/**
 * An actor and its prior actors. The chain is checked as deep as the input goes (the size guard
 * bounds the depth); the depth limit runs on the whole request afterwards, as before.
 */
const actor: Check<Actor> = (value, path, issues) => {
  if (!isObject(value)) return fail(issues, path, "Expected an actor object.");
  const type = required(value, "type", path, issues, agentType);
  const actorId = required(value, "id", path, issues, id);
  const grant = required(value, "grant", path, issues, nullable(agentGrant));
  const prior = required(value, "act", path, issues, nullable(actor));
  const known = knownKeys(value, ["type", "id", "grant", "act"], path, issues);
  if (type === invalid || actorId === invalid || grant === invalid || prior === invalid || !known) {
    return invalid;
  }
  return bare({ type, id: actorId, grant, act: prior });
};

const roleAssignments = list(roleAssignment, { max: 256 });

export const subject: Check<Subject> = (value, path, issues) => {
  if (!isObject(value)) return fail(issues, path, "Expected a subject object.");
  const type = required(value, "type", path, issues, principalType);
  const subjectId = required(value, "id", path, issues, id);
  const roles = required(value, "roles", path, issues, roleAssignments);
  const act = required(value, "act", path, issues, nullable(actor));
  const known = knownKeys(value, ["type", "id", "roles", "act"], path, issues);
  if (type === invalid || subjectId === invalid || roles === invalid || act === invalid || !known) {
    return invalid;
  }
  return bare({ type, id: subjectId, roles, act });
};

export const action: Check<AccessRequest["action"]> = (value, path, issues) => {
  if (!isObject(value)) return fail(issues, path, "Expected an action object.");
  const actionName = required(value, "name", path, issues, name);
  const known = knownKeys(value, ["name"], path, issues);
  return actionName === invalid || !known ? invalid : bare({ name: actionName });
};

/**
 * The properties of a resource type that may hold a list of strings: the names, or `any` for
 * every property. A validator that knows no catalogue allows no list.
 */
type ListProperties = (type: string) => readonly string[] | "any";

const noLists: ListProperties = () => [];

/** A list value: 0 to 1,000 strings within the scalar length bound. Repeats are allowed. */
const stringList = list(scalarText, { max: 1000 });

/**
 * A property value where some properties hold lists. A list property holds a list or null;
 * every other property holds a scalar. With `any`, every property may hold either.
 */
function propertyValue(lists: readonly string[] | "any"): Check<PropertyValue> {
  return (value, path, issues) => {
    // The dictionary checks each value at the path of its key.
    const key = path === null ? undefined : path.key;
    if (lists === "any")
      return isArray(value) ? stringList(value, path, issues) : scalar(value, path, issues);
    if (typeof key !== "string" || !contains(lists, key)) return scalar(value, path, issues);
    if (value === null) return null;
    if (isArray(value)) return stringList(value, path, issues);
    return fail(issues, path, "Use a list of strings or null: the catalogue declares a list.");
  };
}

/** A `__proto__` key is checked and then left out, as before. See the input rules in README. */
const scalarProperties = dictionary(scalar, { dropProtoKey: true });

function propertiesOf(lists: readonly string[] | "any"): Check<Record<string, PropertyValue>> {
  // A type without list properties keeps the scalar check unchanged.
  if (lists !== "any" && lists.length === 0) return scalarProperties;
  return dictionary(propertyValue(lists), { dropProtoKey: true });
}

function resourceWith(listsOf: ListProperties): Check<AccessRequest["resource"]> {
  return (value, path, issues) => {
    if (!isObject(value)) return fail(issues, path, "Expected a resource object.");
    const type = required(value, "type", path, issues, name);
    const resourceId = optional(value, "id", path, issues, id);
    // The list properties depend on the type; an invalid type allows no list.
    const properties = propertiesOf(type === invalid ? [] : listsOf(type));
    const props = optional(value, "properties", path, issues, properties);
    const known = knownKeys(value, ["type", "id", "properties"], path, issues);
    if (type === invalid || resourceId.value === invalid || props.value === invalid || !known) {
      return invalid;
    }
    return bare({
      type,
      ...(resourceId.present ? { id: resourceId.value } : {}),
      ...(props.present ? { properties: props.value } : {}),
    });
  };
}

const digestPin = text({
  pattern: /^[0-9a-f]{64}$/,
  patternMessage: "Use a lowercase hex SHA-256 digest.",
});

const context: Check<AccessRequest["context"]> = (value, path, issues) => {
  if (!isObject(value)) return fail(issues, path, "Expected a context object.");
  const now = required(value, "now", path, issues, requestTime);
  const version = optional(value, "policyVersion", path, issues, name);
  const pin = optional(value, "policyDigest", path, issues, digestPin);
  const known = knownKeys(value, ["now", "policyVersion", "policyDigest"], path, issues);
  if (now === invalid || version.value === invalid || pin.value === invalid || !known) {
    return invalid;
  }
  return bare({
    now,
    ...(version.present ? { policyVersion: version.value } : {}),
    ...(pin.present ? { policyDigest: pin.value } : {}),
  });
};

/** The number of actors in the chain of a validated subject. */
function actorDepth(request: Pick<AccessRequest, "subject">): number {
  let depth = 0;
  for (let item = request.subject.act; item !== null; item = item.act) depth += 1;
  return depth;
}

/**
 * Validates an access request as the size guard copied it. The actor depth limit runs last, and
 * only on an otherwise valid request.
 */
function accessRequestWith(listsOf: ListProperties): Check<AccessRequest> {
  const resource = resourceWith(listsOf);
  return (value, path, issues) => {
    if (!isObject(value)) return fail(issues, path, "Expected a request object.");
    const who = required(value, "subject", path, issues, subject);
    const what = required(value, "action", path, issues, action);
    const on = required(value, "resource", path, issues, resource);
    const when = required(value, "context", path, issues, context);
    const known = knownKeys(value, ["subject", "action", "resource", "context"], path, issues);
    if (who === invalid || what === invalid || on === invalid || when === invalid || !known) {
      return invalid;
    }
    const request = bare({ subject: who, action: what, resource: on, context: when });
    if (actorDepth(request) > maxActorDepth) {
      return fail(
        issues,
        at(at(path, "subject"), "act"),
        `The actor chain is deeper than ${maxActorDepth}.`,
      );
    }
    return request;
  };
}

/** An access request without its action, as decideActions() reads it. */
export type RequestWithoutAction = Omit<AccessRequest, "action">;

/**
 * Validates a request without its action, as the size guard copied it. The rules are those of
 * accessRequest, field by field, so a request is valid here exactly if it is valid with any
 * valid action. An `action` key is unknown here and refused.
 */
function requestWithoutActionWith(listsOf: ListProperties): Check<RequestWithoutAction> {
  const resource = resourceWith(listsOf);
  return (value, path, issues) => {
    if (!isObject(value)) return fail(issues, path, "Expected a request object.");
    const who = required(value, "subject", path, issues, subject);
    const on = required(value, "resource", path, issues, resource);
    const when = required(value, "context", path, issues, context);
    const known = knownKeys(value, ["subject", "resource", "context"], path, issues);
    if (who === invalid || on === invalid || when === invalid || !known) return invalid;
    const request = bare({ subject: who, resource: on, context: when });
    if (actorDepth(request) > maxActorDepth) {
      return fail(
        issues,
        at(at(path, "subject"), "act"),
        `The actor chain is deeper than ${maxActorDepth}.`,
      );
    }
    return request;
  };
}

/** An access request in which no property holds a list. parseRequest() uses it. */
export const accessRequest: Check<AccessRequest> = accessRequestWith(noLists);

/** A request without its action in which no property holds a list. */
export const requestWithoutAction: Check<RequestWithoutAction> = requestWithoutActionWith(noLists);

/**
 * An access request whose list properties are those of the record shape: a list of strings on any
 * property. It has no catalogue, so it cannot tell a list property from a scalar one;
 * toDecisionRecord() uses it, and reevaluate() checks the lists against its policy.
 */
export const recordedRequest: Check<AccessRequest> = accessRequestWith(() => "any");

export interface CatalogRequestChecks {
  readonly accessRequest: Check<AccessRequest>;
  readonly requestWithoutAction: Check<RequestWithoutAction>;
}

const catalogChecks = new WeakMap<Catalog, CatalogRequestChecks>();

/**
 * The request validators of a catalogue: a property holds a list exactly where the catalogue
 * declares it in `listScopes` of the resource type. Made once per catalogue.
 */
export function requestChecksOf(catalog: Catalog): CatalogRequestChecks {
  let checks = weakMapGet(catalogChecks, catalog);
  if (checks === undefined) {
    const listsOf: ListProperties = (type) => resourceEntryOf(catalog, type)?.listScopes ?? [];
    checks = {
      accessRequest: accessRequestWith(listsOf),
      requestWithoutAction: requestWithoutActionWith(listsOf),
    };
    weakMapSet(catalogChecks, catalog, checks);
  }
  return checks;
}
