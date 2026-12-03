import * as fc from "fast-check";
import { describe, expect, it } from "vitest";

import {
  compilePolicy,
  decide,
  decideActions,
  defineCatalog,
  parseRequest,
  PermitkitError,
  toDecisionRecord,
  type ActionDecision,
  type CompiledPolicy,
  type Decision,
  type Limits,
  type PolicyInput,
  type Scope,
} from "../src/index.js";
import { requestArb } from "./request-arbitraries.js";
import { expectedRuntime } from "./runtime.js";

const catalog = defineCatalog({
  ticket: {
    actions: ["read", "close", "refund", "assign"],
    scopes: ["queue"],
    limits: ["amount"],
  },
  invoice: { actions: ["read", "pay"], scopes: ["queue"], limits: ["amount"] },
});
const permissions = [
  "ticket:read",
  "ticket:close",
  "ticket:refund",
  "ticket:assign",
  "invoice:read",
  "invoice:pay",
];
const roleNames = ["r0", "r1", "r2"];
const queues = ["a", "b"];
const now = "2026-01-15T10:00:00.000Z";

/** Every kind of list item: catalogue actions, unknown and invalid names, and non-strings. */
const candidatePool: unknown[] = [
  "read",
  "close",
  "refund",
  "assign",
  "pay",
  "archive",
  "",
  "a".repeat(128),
  "a".repeat(129),
  "a".repeat(5000),
  "read:x",
  "constructor",
  "__proto__",
  7,
  null,
  undefined,
  true,
  { name: "read" },
  ["read"],
];

const subsetOf = <T>(values: readonly T[]) => fc.subarray([...values], { minLength: 1 });
const scopeArb: fc.Arbitrary<Scope> = fc.oneof(
  fc.constant<Scope>({ kind: "all" }),
  fc
    .record({ queue: subsetOf(queues) })
    .map((properties): Scope => ({ kind: "match", properties })),
);
const limitsArb: fc.Arbitrary<Limits> = fc.oneof(
  fc.constant<Limits>({ kind: "unlimited" }),
  fc
    .record({
      amount: fc.record({ min: fc.constant(null), max: fc.integer({ min: 0, max: 100 }) }),
    })
    .map((properties): Limits => ({ kind: "range", properties })),
);
const grantArb = fc.record({
  permissions: subsetOf(permissions),
  scope: scopeArb,
  limits: limitsArb,
});
const optional = <T>(arb: fc.Arbitrary<T>) => fc.option(arb, { nil: undefined });

const policyInputArb: fc.Arbitrary<PolicyInput> = fc
  .record({
    roles: fc.tuple(...roleNames.map(() => fc.array(grantArb, { maxLength: 3 }))),
    denies: fc.array(
      fc.record({
        permissions: subsetOf(permissions),
        roles: optional(subsetOf(roleNames)),
        subjectTypes: optional(subsetOf(["human", "service", "agent"] as const)),
        scope: scopeArb,
      }),
      { maxLength: 2 },
    ),
    approvals: fc.array(
      fc.record({
        permissions: subsetOf(permissions),
        gte: optional(fc.integer({ min: 0, max: 100 })),
        approvers: fc.integer({ min: 1, max: 3 }),
        approverRoles: optional(subsetOf(roleNames)),
        expiresInSeconds: fc.constantFrom(60, 3600),
      }),
      { maxLength: 2 },
    ),
    exclusive: fc.boolean(),
    sameType: fc.boolean(),
  })
  .map(({ roles, denies, approvals, exclusive, sameType }) => ({
    schema: 2,
    version: "p",
    roles: Object.fromEntries(
      roleNames.map((name, roleIndex) => [
        name,
        {
          grants: (roles[roleIndex] ?? []).map((grant, index) => ({
            ...grant,
            id: `${name}-g${index}`,
          })),
        },
      ]),
    ),
    denies: denies.map((deny, index) => ({
      id: `d${index}`,
      permissions: deny.permissions,
      scope: deny.scope,
      ...(deny.roles === undefined ? {} : { roles: deny.roles }),
      ...(deny.subjectTypes === undefined ? {} : { subjectTypes: deny.subjectTypes }),
    })),
    approvalRules: approvals.map((rule, index) => ({
      id: `ap${index}`,
      permissions: rule.permissions,
      approvers: rule.approvers,
      expiresInSeconds: rule.expiresInSeconds,
      when:
        rule.gte === undefined
          ? { kind: "always" as const }
          : { kind: "threshold" as const, properties: { amount: { gte: rule.gte } } },
      eligibleApprovers:
        rule.approverRoles === undefined
          ? { kind: "permission" as const }
          : { kind: "roles" as const, roles: rule.approverRoles },
      requireProof: false,
    })),
    separationOfDuties: {
      requesterNeverApprovesSameType: sameType,
      exclusiveRequestAndApproveRoles: exclusive,
    },
  }));

/** A compiled policy, or null if the generated document is not valid (two rules on one permission). */
function compiled(input: PolicyInput): CompiledPolicy | null {
  try {
    return compilePolicy(catalog, input);
  } catch {
    return null;
  }
}

const instantArb = fc.constantFrom(
  "2026-01-15T09:00:00.000Z",
  "2026-01-15T10:00:00.000Z",
  "2026-02-01T00:00:00.000Z",
);
/** Mostly true, so that many agent grants are valid and the later checks run. */
const mostly = fc.constantFrom(true, true, true, false);
const agentGrantArb = fc.record({
  entries: fc.array(grantArb, { minLength: 1, maxLength: 2 }),
  samePrincipal: mostly,
  sameAgent: mostly,
  notBefore: fc.option(instantArb, { nil: null, freq: 2 }),
  expiresAt: fc.constantFrom(
    "2026-01-15T10:00:00.000Z",
    "2026-02-01T00:00:00.000Z",
    "2026-02-01T00:00:00.000Z",
  ),
  revokedAt: fc.option(instantArb, { nil: null, freq: 2 }),
});

type GrantChoice = typeof agentGrantArb extends fc.Arbitrary<infer T> ? T : never;

/** The parts of a request without action. Most are valid, so most entries reach the policy. */
const baseRequestArb = fc.record({
  type: fc.constantFrom("human", "service"),
  id: fc.constantFrom("u1", "u2"),
  roles: fc.array(
    fc.record({
      role: fc.constantFrom(...roleNames, "ghost"),
      scope: fc.oneof({ weight: 3, arbitrary: fc.constant<Scope>({ kind: "all" }) }, scopeArb),
    }),
    { minLength: 1, maxLength: 3 },
  ),
  actors: fc.oneof(
    { weight: 4, arbitrary: fc.constant([]) },
    {
      weight: 3,
      arbitrary: fc.array(fc.option(agentGrantArb, { nil: null, freq: 4 }), {
        minLength: 1,
        maxLength: 2,
      }),
    },
  ),
  resourceType: fc.constantFrom("ticket", "ticket", "invoice", "ghost"),
  properties: optional(
    fc.record(
      {
        queue: fc.oneof(
          { weight: 4, arbitrary: fc.constantFrom(...queues) },
          { weight: 1, arbitrary: fc.oneof(fc.constant("c"), fc.integer()) },
        ),
        amount: fc.oneof(fc.integer({ min: -10, max: 200 }), fc.constant("5")),
      },
      { requiredKeys: [] },
    ),
  ),
  resourceId: optional(fc.constant("r-1")),
  policyVersion: optional(fc.constantFrom("p", "p", "p", "other")),
  policyDigest: optional(fc.constantFrom("right", "right", "right", "0".repeat(64))),
  broken: fc.oneof(
    { weight: 25, arbitrary: fc.constant("none") },
    {
      weight: 5,
      arbitrary: fc.constantFrom("extra-key", "action-key", "bad-now", "no-context", "deep-chain"),
    },
  ),
});

/** List items: mostly catalogue actions, then every other kind of item. */
const itemArb = fc.oneof(
  { weight: 4, arbitrary: fc.constantFrom("read", "close", "refund", "assign", "pay") },
  { weight: 1, arbitrary: fc.constantFrom(...candidatePool) },
);

type RequestParts = typeof baseRequestArb extends fc.Arbitrary<infer T> ? T : never;

/** The request without action that the generated parts describe, for this policy. */
function baseRequest(parts: RequestParts, policy: CompiledPolicy): Record<string, unknown> {
  const actorCount = parts.broken === "deep-chain" ? 5 : parts.actors.length;
  let act: unknown = null;
  for (let index = actorCount - 1; index >= 0; index -= 1) {
    const choice: GrantChoice | null | undefined = parts.actors[index];
    const agentId = `agent-${index}`;
    act = {
      type: "agent",
      id: agentId,
      grant:
        choice === null || choice === undefined
          ? null
          : {
              id: `g${index}`,
              principalId: choice.samePrincipal ? parts.id : "someone-else",
              principalType: parts.type,
              agentId: choice.sameAgent ? agentId : "agent-x",
              entries: choice.entries,
              notBefore: choice.notBefore,
              expiresAt: choice.expiresAt,
              revokedAt: choice.revokedAt,
            },
      act,
    };
  }
  const request: Record<string, unknown> = {
    subject: { type: parts.type, id: parts.id, roles: parts.roles, act },
    resource: {
      type: parts.resourceType,
      ...(parts.resourceId === undefined ? {} : { id: parts.resourceId }),
      ...(parts.properties === undefined ? {} : { properties: parts.properties }),
    },
    context: {
      now,
      ...(parts.policyVersion === undefined ? {} : { policyVersion: parts.policyVersion }),
      ...(parts.policyDigest === undefined
        ? {}
        : { policyDigest: parts.policyDigest === "right" ? policy.digest : parts.policyDigest }),
    },
  };
  if (parts.broken === "extra-key") request["extra"] = 1;
  if (parts.broken === "action-key") request["action"] = { name: "read" };
  if (parts.broken === "bad-now") request["context"] = { now: "yesterday" };
  if (parts.broken === "no-context") delete request["context"];
  return request;
}

/** The fields that an ActionDecision shares with a Decision. */
function shared(decision: Decision | ActionDecision) {
  return {
    outcome: decision.outcome,
    allowed: decision.allowed,
    reason: decision.reason,
    rule: decision.rule,
    approval: decision.approval,
  };
}

/** True if decide() accepts the action name. */
function validName(item: unknown): item is string {
  return typeof item === "string" && item.length >= 1 && item.length <= 128;
}

const refusedEntry = {
  outcome: "deny",
  allowed: false,
  reason: "invalid_request",
  rule: null,
  approval: null,
};

/**
 * The result that decide() predicts for the list: per item, decide() for the same request with
 * that action. A request with an `action` key has no such decide() call (the spread would replace
 * the key), so it is refused.
 */
function predicted(policy: CompiledPolicy, base: Record<string, unknown>, list: unknown[]) {
  const valid = !("action" in base) && parseRequest({ ...base, action: { name: "read" } }).ok;
  const type = (base["resource"] as { type?: unknown } | undefined)?.type;
  return {
    valid,
    policy: { version: policy.version, digest: policy.digest },
    actions: list.map((item) => ({
      action: typeof item === "string" ? item : null,
      permission: valid && validName(item) ? `${String(type)}:${item}` : null,
      ...(valid ? shared(decide(policy, { ...base, action: { name: item } })) : refusedEntry),
    })),
  };
}

// Property runs take several seconds on a slow CI runner; the default 5 s timeout is too short.
const propertyTimeout = { timeout: 120_000 };
const SEED = 1;

describe("decideActions equals decide() per action", propertyTimeout, () => {
  it("for generated policies, requests and action lists", () => {
    let compared = 0;
    const reasons = new Set<string>();
    fc.assert(
      fc.property(
        policyInputArb,
        baseRequestArb,
        fc.array(itemArb, { maxLength: 8 }),
        (input, parts, list) => {
          const policy = compiled(input);
          fc.pre(policy !== null);
          const base = baseRequest(parts, policy);
          const result = decideActions(policy, base, list as string[]);
          expect(result).toEqual(predicted(policy, base, list));
          for (const entry of result.actions) reasons.add(entry.reason);
          compared += list.length;
          // Without a list: every catalogue action of the resource type, in catalogue order.
          const resource = catalog.resources.find((entry) => entry.type === parts.resourceType);
          const actions = result.valid ? [...(resource?.actions ?? [])] : [];
          expect(decideActions(policy, base)).toEqual(predicted(policy, base, actions));
        },
      ),
      // A fixed seed: the control below must not depend on the luck of a random run. The seed
      // was chosen because its 2000 runs reach every reason; a change to a generator may need a
      // new seed, and the control then names the reason that is missing.
      { numRuns: 2000, seed: SEED },
    );
    // Control: the comparison reached every reason that these policies can give.
    expect([...reasons].toSorted()).toEqual(
      [
        "agent_grant_actor_mismatch",
        "agent_grant_expired",
        "agent_grant_insufficient",
        "agent_grant_missing",
        "agent_grant_not_yet_valid",
        "agent_grant_principal_mismatch",
        "agent_grant_revoked",
        "approval_required",
        "denied_by_rule",
        "granted",
        "invalid_request",
        "limit_exceeded",
        "no_grant",
        "policy_version_mismatch",
        "scope_mismatch",
        "sod_role_conflict",
        "unknown_permission",
      ].toSorted(),
    );
    expect(compared).toBeGreaterThan(3000);
  });

  it("for the request shapes of the validator corpus", () => {
    const policy = compilePolicy(catalog, {
      schema: 2,
      version: "p",
      roles: {},
      denies: [],
      approvalRules: [],
      separationOfDuties: {
        requesterNeverApprovesSameType: false,
        exclusiveRequestAndApproveRoles: false,
      },
    });
    let valid = 0;
    fc.assert(
      fc.property(
        requestArb,
        fc.array(fc.constantFrom(...candidatePool), { maxLength: 4 }),
        (request, list) => {
          const base: Record<string, unknown> = { ...request };
          delete base["action"];
          const result = decideActions(policy, base, list as string[]);
          expect(result).toEqual(predicted(policy, base, list));
          if (result.valid) valid += 1;
        },
      ),
      { numRuns: 500 },
    );
    // Control: some requests of the corpus are valid, so not every entry is invalid_request.
    expect(valid).toBeGreaterThan(10);
  });
});

/** Counts the values that the size guard counts: every value, no key set to undefined. */
function nodesOf(value: unknown): number {
  if (typeof value !== "object" || value === null) return 1;
  let count = 1;
  for (const item of Object.values(value)) if (item !== undefined) count += nodesOf(item);
  return count;
}

/** An agent grant entry with this many copies of ticket:read. */
function grantEntry(permissionsCount: number) {
  return {
    permissions: Array.from({ length: permissionsCount }, () => "ticket:read"),
    scope: { kind: "all" },
    limits: { kind: "unlimited" },
  };
}

/** A request without action whose agent holds a grant with these entries. */
function requestWithEntries(entries: unknown[]) {
  return {
    subject: {
      type: "human",
      id: "u1",
      roles: [{ role: "r0", scope: { kind: "all" } }],
      act: {
        type: "agent",
        id: "a1",
        grant: {
          id: "g1",
          principalId: "u1",
          principalType: "human",
          agentId: "a1",
          entries,
          notBefore: null,
          expiresAt: "2027-01-01T00:00:00.000Z",
          revokedAt: null,
        },
        act: null,
      },
    },
    resource: { type: "ticket" },
    context: { now },
  };
}

/** A valid request without action with exactly `nodes` values, padded by agent grant entries. */
function requestWith(nodes: number): Record<string, unknown> {
  // 19 entries of 1,000 permissions, then one entry whose list fills the rest exactly.
  const full = Array.from({ length: 19 }, () => grantEntry(1000));
  const rest = nodes - nodesOf(requestWithEntries([...full, grantEntry(0)]));
  const padded = requestWithEntries([...full, grantEntry(rest)]);
  expect(nodesOf(padded)).toBe(nodes);
  return padded;
}

describe("decideActions at the size bounds", () => {
  const policy = compilePolicy(catalog, {
    schema: 2,
    version: "p",
    roles: {
      r0: {
        grants: [
          {
            id: "g",
            permissions: ["ticket:read"],
            scope: { kind: "all" },
            limits: { kind: "unlimited" },
          },
        ],
      },
    },
    denies: [],
    approvalRules: [],
    separationOfDuties: {
      requesterNeverApprovesSameType: false,
      exclusiveRequestAndApproveRoles: false,
    },
  });

  it("accept a request exactly when decide() accepts it with the action", () => {
    for (const nodes of [19_997, 19_998, 19_999, 20_000]) {
      const base = requestWith(nodes);
      const single = decide(policy, { ...base, action: { name: "read" } });
      const bulk = decideActions(policy, base, ["read"]);
      expect({ nodes, bulk: bulk.actions[0]?.reason, single: single.reason }).toEqual({
        nodes,
        bulk: nodes <= 19_998 ? "granted" : "invalid_request",
        single: nodes <= 19_998 ? "granted" : "invalid_request",
      });
    }
  });
});

/** A valid request without action for role r0. */
function plainRequest() {
  return {
    subject: {
      type: "human",
      id: "u1",
      roles: [{ role: "r0", scope: { kind: "all" } }],
      act: null,
    },
    resource: { type: "ticket" },
    context: { now },
  };
}

function codeOf(run: () => unknown): unknown {
  try {
    run();
    return "ok";
  } catch (error) {
    return error instanceof PermitkitError ? error.code : "raw error";
  }
}

describe("decideActions reads untrusted input once and as plain data", () => {
  const policy = compilePolicy(catalog, {
    schema: 2,
    version: "p",
    roles: {
      r0: {
        grants: [
          {
            id: "g",
            permissions: ["ticket:read", "ticket:close"],
            scope: { kind: "all" },
            limits: { kind: "unlimited" },
          },
        ],
      },
    },
    denies: [],
    approvalRules: [],
    separationOfDuties: {
      requesterNeverApprovesSameType: false,
      exclusiveRequestAndApproveRoles: false,
    },
  });
  const empty = { valid: false, policy: { version: "p", digest: policy.digest }, actions: [] };

  it("throws policy_unknown for a policy that compilePolicy did not return", () => {
    const fake = { ...policy } as CompiledPolicy;
    expect(codeOf(() => decideActions(fake, plainRequest(), ["read"]))).toBe("policy_unknown");
  });

  it("decides a list of actions in order, with duplicates", () => {
    const result = decideActions(policy, plainRequest(), [
      "close",
      "read",
      "refund",
      "close",
      "nope",
    ]);
    expect(result.valid).toBe(true);
    expect(result.actions.map((entry) => [entry.permission, entry.reason])).toEqual([
      ["ticket:close", "granted"],
      ["ticket:read", "granted"],
      ["ticket:refund", "no_grant"],
      ["ticket:close", "granted"],
      ["ticket:nope", "unknown_permission"],
    ]);
  });

  it("lists every catalogue action of the resource type without a list, and none for an unknown type", () => {
    expect(
      decideActions(policy, plainRequest()).actions.map((entry) => [
        entry.permission,
        entry.allowed,
      ]),
    ).toEqual([
      ["ticket:assign", false],
      ["ticket:close", true],
      ["ticket:read", true],
      ["ticket:refund", false],
    ]);
    const other = { ...plainRequest(), resource: { type: "ghost" } };
    expect(decideActions(policy, other)).toEqual({ ...empty, valid: true });
  });

  it("refuses a list that is not a plain array of at most 1,000 items", () => {
    const getter = ["read"];
    let getterCalls = 0;
    Object.defineProperty(getter, "1", {
      enumerable: true,
      get: () => {
        getterCalls += 1;
        return "close";
      },
    });
    const named = Object.assign(["read"], { extra: "close" });
    const holes: string[] = [];
    holes[0] = "read";
    holes[2] = "close";
    const { proxy: revoked, revoke } = Proxy.revocable(["read"], {});
    revoke();
    const lists: unknown[] = [
      null,
      "read",
      { 0: "read", length: 1 },
      getter,
      named,
      holes,
      revoked,
      Array.from({ length: 1001 }, () => "read"),
      Object.setPrototypeOf(["read"], null),
    ];
    for (const list of lists) {
      expect(decideActions(policy, plainRequest(), list as string[])).toEqual(empty);
    }
    expect(getterCalls).toBe(0);
    expect(
      decideActions(
        policy,
        plainRequest(),
        Array.from({ length: 1000 }, () => "read"),
      ).valid,
    ).toBe(true);
  });

  it("refuses a proxy around the list where the runtime detects proxies", () => {
    const result = decideActions(policy, plainRequest(), new Proxy(["read"], {}));
    expect(result.actions.map((entry) => entry.reason)).toEqual(
      expectedRuntime === "node" ? [] : ["granted"],
    );
    expect(result.valid).toBe(expectedRuntime !== "node");
  });

  it("never runs a getter of the request, and refuses it", () => {
    let calls = 0;
    const request = plainRequest();
    Object.defineProperty(request.subject, "id", {
      enumerable: true,
      get: () => {
        calls += 1;
        return "u1";
      },
    });
    const result = decideActions(policy, request, ["read", "close"]);
    expect(result.valid).toBe(false);
    expect(result.actions.map((entry) => entry.reason)).toEqual([
      "invalid_request",
      "invalid_request",
    ]);
    expect(calls).toBe(0);
  });

  it("refuses a request that has an action key", () => {
    const result = decideActions(policy, { ...plainRequest(), action: { name: "read" } }, ["read"]);
    expect(result.valid).toBe(false);
    expect(result.actions.map((entry) => entry.reason)).toEqual(["invalid_request"]);
  });

  it("reads the request once per call, not once per action", () => {
    // A proxy that counts the reads of subject.roles. Node refuses a proxy before it reads it;
    // elsewhere the size guard reads it, and the count must not grow with the list.
    let reads = 0;
    const request = plainRequest();
    const proxy = new Proxy(request.subject, {
      getOwnPropertyDescriptor(target, key) {
        if (key === "roles") reads += 1;
        return Reflect.getOwnPropertyDescriptor(target, key);
      },
    });
    const readsFor = (actions: string[]) => {
      reads = 0;
      const result = decideActions(policy, { ...request, subject: proxy }, actions);
      return { reads, reasons: result.actions.map((entry) => entry.reason) };
    };
    const one = readsFor(["read"]);
    const many = readsFor(["read", "close", "read", "close", "read", "close"]);
    expect({ one: one.reads, many: many.reads }).toEqual(
      expectedRuntime === "node" ? { one: 0, many: 0 } : { one: many.reads, many: one.reads },
    );
    expect(many.reasons).toEqual(
      Array.from({ length: 6 }, () => (expectedRuntime === "node" ? "invalid_request" : "granted")),
    );
    // Control: the proxy is read at all on the portable path.
    expect(expectedRuntime === "node" || one.reads > 0).toBe(true);
  });

  it("gives entries that a decision record cannot hold", () => {
    const request = { ...plainRequest(), action: { name: "read" } };
    const entry = decideActions(policy, plainRequest(), ["read"]).actions[0]!;
    expect(entry).not.toHaveProperty("requestDigest");
    expect(entry).not.toHaveProperty("policy");
    // Plain JavaScript can still pass it; toDecisionRecord() refuses it for the missing digest.
    expect(codeOf(() => toDecisionRecord(request, entry as unknown as Decision))).toBe(
      "digest_missing",
    );
  });
});
