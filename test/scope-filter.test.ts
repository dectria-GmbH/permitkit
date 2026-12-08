// scopeFilter() against decide(). The core property: for every generated policy, subject and
// context, a filter of kind `all`, `any` or `none` admits a resource exactly when decide() gives
// `allow` for it. Admitting a resource that decide() does not allow would be a filter broader
// than the policy. The filter is read with the semantics that docs/reference.md states for each
// condition kind, which is also how the SQL translation in docs/database-enforcement.md reads.
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";

import * as fc from "fast-check";
import { describe, expect, it } from "vitest";

import {
  compilePolicy,
  decide,
  decideActions,
  defineCatalog,
  explain,
  maxFilterMatches,
  PermitkitError,
  scopeFilter,
  type AccessRequest,
  type Decision,
  type FilterCondition,
  type Limits,
  type PolicyInput,
  type Scalar,
  type Scope,
  type ScopeFilter,
  type ScopeFilterQuery,
  type Subject,
} from "../src/index.js";

const catalog = defineCatalog({
  doc: { actions: ["read", "edit"], scopes: ["team", "owner"], limits: ["size"] },
});
const permissions = ["doc:read", "doc:edit"];
const roleNames = ["r0", "r1", "r2"];
const now = "2026-01-15T10:00:00.000Z";
const separation = {
  requesterNeverApprovesSameType: false,
  exclusiveRequestAndApproveRoles: false,
};

// The resources that every case is decided on: each property missing, a listed value, an
// unlisted value, or a value of the wrong type or null.
const teams: (Scalar | undefined)[] = [undefined, "a", "b", "c", "d", 1, null];
const owners: (Scalar | undefined)[] = [undefined, "u1", "u2", "u3"];
const sizes: (Scalar | undefined)[] = [undefined, -1, 0, 4.5, 5, 10, 100, 101, "5"];
const resources: Record<string, Scalar>[] = [];
for (const team of teams) {
  for (const owner of owners) {
    for (const size of sizes) {
      const properties: Record<string, Scalar> = {};
      if (team !== undefined) properties["team"] = team;
      if (owner !== undefined) properties["owner"] = owner;
      if (size !== undefined) properties["size"] = size;
      resources.push(properties);
    }
  }
}

/** The documented meaning of one condition, on the properties of one resource. */
function meets(condition: FilterCondition, properties: Record<string, Scalar>): boolean {
  const value = Object.hasOwn(properties, condition.property)
    ? properties[condition.property]
    : undefined;
  if (condition.kind === "in") {
    return typeof value === "string" && condition.values.includes(value);
  }
  if (condition.kind === "not_in") {
    return typeof value === "string" && !condition.values.includes(value);
  }
  if (condition.kind === "overlaps" || condition.kind === "not_overlaps") {
    // The catalogue of these cases has no list property.
    throw new Error(`unexpected ${condition.kind}`);
  }
  if (typeof value !== "number" || !Number.isFinite(value)) return false;
  if (condition.kind === "range") {
    return (
      (condition.min === null || value >= condition.min) &&
      (condition.max === null || value <= condition.max)
    );
  }
  return value < condition.value;
}

function admits(filter: ScopeFilter, properties: Record<string, Scalar>): boolean {
  if (filter.kind === "all") return true;
  if (filter.kind !== "any") return false;
  return filter.matches.some((match) => match.every((condition) => meets(condition, properties)));
}

/**
 * Breaches of the shape rules of a filter: non-empty entries and sorted, unique, non-empty lists,
 * a bound on every range, properties sorted, at most maxFilterMatches entries.
 */
function shapeProblems(filter: ScopeFilter): string[] {
  const problems: string[] = [];
  if (filter.kind !== "any") return problems;
  const count = filter.matches.length;
  if (count === 0 || count > maxFilterMatches) problems.push(`${count} entries`);
  for (const match of filter.matches) {
    if (match.length === 0) problems.push("empty entry");
    const names = match.map((condition) => condition.property);
    if (names.join("|") !== names.toSorted().join("|")) problems.push("properties not sorted");
    for (const condition of match) {
      if (condition.kind === "in" || condition.kind === "not_in") {
        const canonical = [...new Set(condition.values)].toSorted();
        if (condition.values.length === 0) problems.push("empty list");
        if (condition.values.join("|") !== canonical.join("|")) problems.push("list not sorted");
      }
      if (condition.kind === "range" && condition.min === null && condition.max === null) {
        problems.push("range without bound");
      }
    }
  }
  return problems;
}

const subsetOf = <T>(values: T[]) => fc.subarray(values, { minLength: 1 });
const withoutUndefined = <T extends object>(value: T): T =>
  Object.fromEntries(Object.entries(value).filter(([, item]) => item !== undefined)) as T;

const matchScopeArb: fc.Arbitrary<Scope> = fc
  .record({ team: subsetOf(["a", "b", "c"]), owner: subsetOf(["u1", "u2"]) }, { requiredKeys: [] })
  .filter((properties) => Object.keys(properties).length > 0)
  .map((properties): Scope => ({ kind: "match", properties }));
const scopeArb: fc.Arbitrary<Scope> = fc.oneof(
  { weight: 1, arbitrary: fc.constant<Scope>({ kind: "all" }) },
  { weight: 3, arbitrary: matchScopeArb },
);
/** Request scopes are not checked against the catalogue, so they can name the limit property. */
const assignmentScopeArb: fc.Arbitrary<Scope> = fc.oneof(
  { weight: 6, arbitrary: scopeArb },
  { weight: 1, arbitrary: fc.constant<Scope>({ kind: "match", properties: { size: ["5"] } }) },
);
const boundArb = fc.constantFrom(0, 5, 10, 100);
const limitsArb: fc.Arbitrary<Limits> = fc.oneof(
  fc.constant<Limits>({ kind: "unlimited" }),
  fc
    .record({ min: fc.option(boundArb, { nil: null }), max: fc.option(boundArb, { nil: null }) })
    .filter(({ min, max }) => (min !== null || max !== null) && (min ?? 0) <= (max ?? 1000))
    .map((size): Limits => ({ kind: "range", properties: { size } })),
);

const grantArb = fc.record({
  permissions: subsetOf(permissions),
  scope: scopeArb,
  limits: limitsArb,
});

const denyArb = fc
  .record({
    permissions: subsetOf(permissions),
    roles: fc.option(subsetOf(roleNames), { nil: undefined }),
    subjectTypes: fc.option(subsetOf(["human", "service", "agent"] as const), { nil: undefined }),
    scope: fc.oneof(
      { weight: 1, arbitrary: fc.constant<Scope>({ kind: "all" }) },
      { weight: 5, arbitrary: matchScopeArb },
    ),
  })
  .map(withoutUndefined);

const policyArb: fc.Arbitrary<PolicyInput> = fc
  .record({
    roles: fc.tuple(...roleNames.map(() => fc.array(grantArb, { maxLength: 3 }))),
    denies: fc.array(denyArb, { maxLength: 3 }),
    approval: fc.option(
      fc.record({
        permissions: subsetOf(permissions),
        gte: fc.option(boundArb, { nil: undefined }),
        approverRole: fc.option(fc.constantFrom(...roleNames), { nil: undefined }),
      }),
      { nil: undefined },
    ),
    exclusive: fc.boolean(),
  })
  .map(({ roles, denies, approval, exclusive }): PolicyInput => {
    const approverRole = approval?.approverRole ?? (exclusive ? "r2" : undefined);
    return {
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
      denies: denies.map((deny, index) => ({ ...deny, id: `d${index}` })),
      approvalRules: approval
        ? [
            {
              id: "ap",
              permissions: approval.permissions,
              approvers: 1,
              expiresInSeconds: 3600,
              when:
                approval.gte === undefined
                  ? { kind: "always" as const }
                  : { kind: "threshold" as const, properties: { size: { gte: approval.gte } } },
              eligibleApprovers:
                approverRole === undefined
                  ? { kind: "permission" as const }
                  : { kind: "roles" as const, roles: [approverRole] },
              requireProof: false,
            },
          ]
        : [],
      separationOfDuties: { ...separation, exclusiveRequestAndApproveRoles: exclusive },
    };
  });

const entryArb = fc.record({
  permissions: subsetOf(permissions),
  scope: assignmentScopeArb,
  limits: limitsArb,
});

const actorArb = fc
  .record({
    entries: fc.array(entryArb, { minLength: 1, maxLength: 2 }),
    window: fc.oneof(
      { weight: 9, arbitrary: fc.constant("valid") },
      { weight: 1, arbitrary: fc.constantFrom("expired", "revoked", "future") },
    ),
    samePrincipal: fc.oneof(
      { weight: 12, arbitrary: fc.constant(true) },
      { weight: 1, arbitrary: fc.constant(false) },
    ),
  })
  .map(({ entries, window, samePrincipal }) => ({ entries, window, samePrincipal }));

const subjectArb: fc.Arbitrary<Subject> = fc
  .record({
    type: fc.constantFrom("human" as const, "service" as const),
    roles: fc.array(
      fc.record({ role: fc.constantFrom(...roleNames, "ghost"), scope: assignmentScopeArb }),
      { minLength: 1, maxLength: 4 },
    ),
    actor: fc.option(actorArb, { nil: null, freq: 3 }),
  })
  .map(({ type, roles, actor }): Subject => ({
    type,
    id: "u1",
    roles,
    act:
      actor === null
        ? null
        : {
            type: "agent",
            id: "agent-1",
            grant: {
              id: "grant-1",
              principalId: actor.samePrincipal ? "u1" : "u2",
              principalType: type,
              agentId: "agent-1",
              entries: actor.entries,
              notBefore: actor.window === "future" ? "2026-02-01T00:00:00Z" : null,
              expiresAt:
                actor.window === "expired" ? "2026-01-01T00:00:00Z" : "2027-01-01T00:00:00Z",
              revokedAt: actor.window === "revoked" ? "2026-01-10T00:00:00Z" : null,
            },
            act: null,
          },
  }));

const queryArb: fc.Arbitrary<ScopeFilterQuery> = fc
  .record({
    subject: subjectArb,
    action: fc.oneof(
      { weight: 16, arbitrary: fc.constantFrom("read", "edit") },
      { weight: 1, arbitrary: fc.constant("archive") },
    ),
    pin: fc.oneof(
      { weight: 24, arbitrary: fc.constant(undefined) },
      { weight: 1, arbitrary: fc.constant("p") },
      { weight: 1, arbitrary: fc.constant("other") },
    ),
  })
  .map(({ subject, action, pin }) => ({
    subject,
    action: { name: action },
    resource: { type: "doc" },
    context: pin === undefined ? { now } : { now, policyVersion: pin },
  }));

function requestFor(query: ScopeFilterQuery, properties: Record<string, Scalar>): AccessRequest {
  return { ...query, resource: { type: "doc", id: "r-1", properties } };
}

/**
 * Throws if the filter admits the resource and decide() does not allow it, or the other way
 * round, or if `none` names a reason that decide() does not give. True if the filter admits it.
 */
function expectSame(
  filter: ScopeFilter,
  decision: Decision,
  properties: Record<string, Scalar>,
): boolean {
  const inFilter = admits(filter, properties);
  if (inFilter !== decision.allowed) {
    throw new Error(
      `filter ${inFilter ? "admits" : "rejects"} ${JSON.stringify(properties)}, decide gives ${decision.outcome} (${decision.reason}); filter ${JSON.stringify(filter)}`,
    );
  }
  if (filter.kind === "none" && filter.reason !== null && decision.reason !== filter.reason) {
    throw new Error(`none gives ${filter.reason}, decide gives ${decision.reason}`);
  }
  return inFilter;
}

/** The policies of policyArb with exempt roles on some deny rules, and a role `x` without grants. */
const exemptPolicyArb: fc.Arbitrary<PolicyInput> = fc
  .tuple(
    policyArb,
    fc.array(fc.option(subsetOf([...roleNames, "x"]), { nil: undefined, freq: 3 }), {
      minLength: 3,
      maxLength: 3,
    }),
  )
  .map(([input, exempt]) => ({
    ...input,
    roles: { ...input.roles, x: { grants: [] } },
    denies: input.denies.map((deny, index) => {
      const exemptRoles = exempt[index];
      return exemptRoles === undefined ? deny : { ...deny, exemptRoles };
    }),
  }));

/** The queries of queryArb with up to two assignments of the role `x`. */
const exemptQueryArb: fc.Arbitrary<ScopeFilterQuery> = fc
  .tuple(
    queryArb,
    fc.array(fc.record({ role: fc.constant("x"), scope: assignmentScopeArb }), { maxLength: 2 }),
  )
  .map(([query, extra]) => ({
    ...query,
    subject: { ...query.subject, roles: [...query.subject.roles, ...extra] },
  }));

/** The policy without the exemptRoles of its deny rules. */
function withoutExemptions(input: PolicyInput): PolicyInput {
  return {
    ...input,
    denies: input.denies.map((deny) => {
      const copy = { ...deny };
      delete copy.exemptRoles;
      return copy;
    }),
  };
}

// Property runs take several seconds on a slow CI runner; the default 5 s timeout is too short.
// Under heavy load on a shared machine one run took about 150 s, so the bound is generous.
const propertyTimeout = { timeout: 600_000 };

describe("scopeFilter() against decide()", propertyTimeout, () => {
  it("admits exactly the resources that decide() allows", () => {
    const kinds: Record<string, number> = {};
    const noneReasons: Record<string, number> = {};
    let admitted = 0;
    let decided = 0;
    fc.assert(
      fc.property(policyArb, queryArb, (input, query) => {
        const policy = compilePolicy(catalog, input);
        const filter = scopeFilter(policy, query);
        kinds[filter.kind] = (kinds[filter.kind] ?? 0) + 1;
        if (filter.kind === "none") {
          const key = String(filter.reason);
          noneReasons[key] = (noneReasons[key] ?? 0) + 1;
        }
        expect(filter.policy).toEqual({ version: policy.version, digest: policy.digest });
        expect(shapeProblems(filter)).toEqual([]);
        if (filter.kind === "per_row") return;
        for (const properties of resources) {
          const decision = decide(policy, requestFor(query, properties));
          decided += 1;
          if (expectSame(filter, decision, properties)) admitted += 1;
        }
      }),
      { numRuns: 300 },
    );
    // Controls, set well below what two runs gave (any 63 and 81, none 216 and 236, admitted
    // 2,063 and 2,230 of 75,600 decisions): the cases reach `any` and `none` with several reasons,
    // and the filters admit resources. `all` came up 1 to 3 times per run; a named test covers it.
    expect(kinds["any"]).toBeGreaterThan(20);
    expect(kinds["none"]).toBeGreaterThan(50);
    expect(admitted).toBeGreaterThan(500);
    const agentWindow =
      (noneReasons["agent_grant_expired"] ?? 0) +
      (noneReasons["agent_grant_revoked"] ?? 0) +
      (noneReasons["agent_grant_not_yet_valid"] ?? 0);
    expect(agentWindow).toBeGreaterThan(0);
    const expectedReasons = ["no_grant", "denied_by_rule", "unknown_permission", "null"];
    expect(expectedReasons.filter((reason) => (noneReasons[reason] ?? 0) === 0)).toEqual([]);
  });
});

describe("scopeFilter() against decide() with exempt roles", propertyTimeout, () => {
  it("admits exactly the resources that decide() allows", () => {
    const kinds: Record<string, number> = {};
    let admitted = 0;
    let lifted = 0;
    fc.assert(
      fc.property(exemptPolicyArb, exemptQueryArb, (input, query) => {
        const policy = compilePolicy(catalog, input);
        const strict = compilePolicy(catalog, withoutExemptions(input));
        const filter = scopeFilter(policy, query);
        kinds[filter.kind] = (kinds[filter.kind] ?? 0) + 1;
        expect(shapeProblems(filter)).toEqual([]);
        if (filter.kind === "per_row") return;
        for (const properties of resources) {
          const request = requestFor(query, properties);
          const decision = decide(policy, request);
          if (expectSame(filter, decision, properties)) admitted += 1;
          if (decision.allowed && !decide(strict, request).allowed) lifted += 1;
        }
      }),
      { numRuns: 300 },
    );
    // Controls, set well below what two runs gave (any 87 and 68, admitted 1,838 and 2,084, and
    // lifted 435 and 189 of 75,600 decisions): the filters reach `any` and admit resources, and an
    // exemption is what allows some of them.
    expect(kinds["any"]).toBeGreaterThan(20);
    expect(admitted).toBeGreaterThan(500);
    expect(lifted).toBeGreaterThan(50);
  });
});

describe("policies without exemptRoles", propertyTimeout, () => {
  // The 80 cases are frozen in scope-filter-golden.json: they are the output of
  // fc.sample(fc.tuple(policyArb, queryArb), { seed: 20_261_207, numRuns: 80 }) with fast-check
  // 4.11.0, so an upgrade of fast-check or an edit of the arbitraries does not change them.
  // SHA-256 over the JSON of every output below, computed with these cases on 418d6fa (0.2.0),
  // before deny rules had exemptRoles. A policy that does not use them must give the same bytes.
  // The hash also depends on `catalog` and `resources` in this file. To re-record after a change
  // of those or of the output on purpose: check out src from the release that defines the
  // expected bytes, run this test, and copy the hash from the failure message.
  const recorded = "7da29fcb37d94ca40af58976cc1396749adf437955839eca7553b26c9b106482";
  const golden = JSON.parse(
    readFileSync(new URL("./scope-filter-golden.json", import.meta.url), "utf8"),
  ) as { cases: [PolicyInput, ScopeFilterQuery][] };

  it("give the decisions, explanations, filters and digests of 0.2.0", () => {
    const hash = createHash("sha256");
    const cases = golden.cases;
    // Control: the frozen cases hold the 80 cases and none uses exemptRoles.
    expect(cases).toHaveLength(80);
    expect(cases.some(([input]) => input.denies.some((rule) => "exemptRoles" in rule))).toBe(false);
    for (const [input, query] of cases) {
      const compiled = compilePolicy(catalog, input);
      hash.update(JSON.stringify([compiled.digest, scopeFilter(compiled, query)]));
      for (const properties of resources) {
        const request = requestFor(query, properties);
        hash.update(JSON.stringify(explain(compiled, request)));
        hash.update(JSON.stringify(decide(compiled, request)));
      }
      const actions = decideActions(
        compiled,
        {
          subject: query.subject,
          resource: { type: "doc", id: "r-1", properties: resources[100] },
          context: query.context,
        },
        ["read", "edit"],
      );
      hash.update(JSON.stringify(actions));
    }
    expect(hash.digest("hex")).toBe(recorded);
  });
});

const reader: PolicyInput = {
  schema: 2,
  version: "v1",
  roles: {
    member: {
      grants: [
        {
          id: "member-read",
          permissions: ["doc:read"],
          scope: { kind: "all" },
          limits: { kind: "unlimited" },
        },
      ],
    },
    editor: {
      grants: [
        {
          id: "editor-edit",
          permissions: ["doc:edit"],
          scope: { kind: "all" },
          limits: { kind: "range", properties: { size: { min: null, max: 100 } } },
        },
      ],
    },
  },
  denies: [
    {
      id: "no-archive-team",
      permissions: ["doc:edit"],
      scope: { kind: "match", properties: { team: ["archive"] } },
    },
  ],
  approvalRules: [
    {
      id: "big-edits",
      permissions: ["doc:edit"],
      when: { kind: "threshold", properties: { size: { gte: 50 } } },
      approvers: 1,
      eligibleApprovers: { kind: "permission" },
      expiresInSeconds: 3600,
      requireProof: false,
    },
  ],
  separationOfDuties: separation,
};
const policy = compilePolicy(catalog, reader);

function filterQuery(subject: Subject, action = "read", context: object = { now }): unknown {
  return { subject, action: { name: action }, resource: { type: "doc" }, context };
}
const own = (id: string) => ({ kind: "match" as const, properties: { owner: [id] } });

const agentActor = (expiresAt: string) => ({
  type: "agent" as const,
  id: "a1",
  grant: {
    id: "g1",
    principalId: "u1",
    principalType: "human" as const,
    agentId: "a1",
    entries: [
      { permissions: ["doc:read"], scope: own("u1"), limits: { kind: "unlimited" as const } },
    ],
    notBefore: null,
    expiresAt,
    revokedAt: null,
  },
  act: null,
});

describe("scopeFilter() results", () => {
  it("gives the owner condition for a role assigned to the subject's own resources", () => {
    const filter = scopeFilter(
      policy,
      filterQuery({
        type: "human",
        id: "u1",
        roles: [{ role: "member", scope: own("u1") }],
        act: null,
      }),
    );
    expect(filter).toEqual({
      kind: "any",
      matches: [[{ property: "owner", kind: "in", values: ["u1"] }]],
      policy: { version: "v1", digest: policy.digest },
    });
    expect(Object.isFrozen(filter)).toBe(true);
    expect(filter.kind === "any" && Object.isFrozen(filter.matches[0]?.[0])).toBe(true);
  });

  it("merges many assignments of one role into one list", () => {
    const roles = Array.from({ length: 200 }, (_, index) => ({
      role: "member",
      scope: { kind: "match" as const, properties: { team: [`t${index}`] } },
    }));
    const filter = scopeFilter(policy, filterQuery({ type: "human", id: "u1", roles, act: null }));
    expect(filter.kind).toBe("any");
    if (filter.kind !== "any") return;
    expect(filter.matches).toHaveLength(1);
    expect(filter.matches[0]?.[0]).toMatchObject({ property: "team", kind: "in" });
    expect(filter.matches[0]?.[0]?.kind === "in" && filter.matches[0][0].values.length).toBe(200);
  });

  it("states deny rules, limits and approval thresholds as conditions", () => {
    const filter = scopeFilter(
      policy,
      filterQuery(
        { type: "human", id: "u1", roles: [{ role: "editor", scope: { kind: "all" } }], act: null },
        "edit",
      ),
    );
    expect(filter).toMatchObject({
      kind: "any",
      matches: [
        [
          { property: "size", kind: "range", min: null, max: 100 },
          { property: "size", kind: "below", value: 50 },
          { property: "team", kind: "not_in", values: ["archive"] },
        ],
      ],
    });
  });

  it("gives all for an unscoped role, none with the reason otherwise", () => {
    const member = { role: "member", scope: { kind: "all" as const } };
    expect(
      scopeFilter(policy, filterQuery({ type: "human", id: "u1", roles: [member], act: null }))
        .kind,
    ).toBe("all");
    expect(
      scopeFilter(policy, filterQuery({ type: "human", id: "u1", roles: [], act: null })),
    ).toMatchObject({
      kind: "none",
      reason: "no_grant",
    });
    expect(
      scopeFilter(
        policy,
        filterQuery({ type: "human", id: "u1", roles: [member], act: null }, "read", {
          now,
          policyVersion: "v0",
        }),
      ),
    ).toMatchObject({ kind: "none", reason: "policy_version_mismatch" });
  });

  it("narrows to the agent grant, and gives none for an expired one", () => {
    const member = { role: "member", scope: { kind: "all" as const } };
    const subject = (expiresAt: string): Subject => ({
      type: "human",
      id: "u1",
      roles: [member],
      act: agentActor(expiresAt),
    });
    expect(scopeFilter(policy, filterQuery(subject("2027-01-01T00:00:00Z")))).toMatchObject({
      kind: "any",
      matches: [[{ property: "owner", kind: "in", values: ["u1"] }]],
    });
    expect(scopeFilter(policy, filterQuery(subject("2026-01-01T00:00:00Z")))).toMatchObject({
      kind: "none",
      reason: "agent_grant_expired",
    });
  });

  it("gives per_row when the filter would get too large", () => {
    const denies = Array.from({ length: 9 }, (_, index) => ({
      id: `d${index}`,
      permissions: ["doc:read"],
      scope: {
        kind: "match" as const,
        properties: { team: [`t${index}`], owner: [`o${index}`] },
      },
    }));
    const wide = compilePolicy(catalog, { ...reader, denies });
    const member = { role: "member", scope: { kind: "all" as const } };
    const filter = scopeFilter(
      wide,
      filterQuery({ type: "human", id: "u1", roles: [member], act: null }),
    );
    expect(filter).toMatchObject({ kind: "per_row", reason: "too_complex" });
    // Eight such rules stay within the bound: 2^8 = 256 entries.
    const fewer = compilePolicy(catalog, { ...reader, denies: denies.slice(0, 8) });
    const kept = scopeFilter(
      fewer,
      filterQuery({ type: "human", id: "u1", roles: [member], act: null }),
    );
    expect(kept.kind === "any" && kept.matches.length).toBe(256);
  });
});

describe("scopeFilter() work bound", { timeout: 60_000 }, () => {
  it("gives per_row when merging would cost more than the work bound", () => {
    const values = Array.from({ length: 1000 }, (_, index) => `t${index}`);
    const grants = Array.from({ length: 10 }, (_, index) => ({
      id: `g${index}`,
      permissions: ["doc:read"],
      scope: { kind: "match" as const, properties: { team: values } },
      limits: { kind: "range" as const, properties: { size: { min: index, max: null } } },
    }));
    const heavy = compilePolicy(catalog, { ...reader, roles: { member: { grants } } });
    const member = { role: "member", scope: { kind: "all" as const } };
    const subject = (count: number): Subject => ({
      type: "human",
      id: "u1",
      roles: Array.from({ length: count }, () => member),
      act: null,
    });
    // 200 assignments times 10 grants times 1,000 values is over the bound of 500,000.
    expect(scopeFilter(heavy, filterQuery(subject(200)))).toMatchObject({
      kind: "per_row",
      reason: "too_complex",
    });
    // Control: 3 assignments stay inside it. The filter turns per_row at 11.
    expect(scopeFilter(heavy, filterQuery(subject(3))).kind).toBe("any");
  });
});

describe("scopeFilter() with keys over 8,192 characters", () => {
  // Entry keys are looked up in pieces of 8,192 characters. A value holds at most 4,096
  // characters, so a key of that size needs a list of values. `listA` and `listB` differ only in
  // their last value, which differs only in its last character: the keys of two entries that
  // hold them differ only after the first piece.
  const common = ["1", "2"].map((end) => `${"L".repeat(4000)}${end}`);
  const [la, lb, lc] = ["a", "b", "c"].map((end) => `${"L".repeat(4000)}${end}`) as [
    string,
    string,
    string,
  ];
  const listA = [...common, la];
  const listB = [...common, lb];

  /** Checks the filter against decide() for each team and owner, and returns the filter. */
  function compared(input: PolicyInput, subject: Subject): ScopeFilter {
    const compiled = compilePolicy(catalog, input);
    const query = filterQuery(subject) as ScopeFilterQuery;
    const filter = scopeFilter(compiled, query);
    expect(filter.kind).toBe("any");
    const teamValues = ["a", "b", la, lb, lc];
    const ownerValues = [undefined, "u1", "u2", la, lb, lc];
    for (const team of teamValues) {
      for (const owner of ownerValues) {
        const properties: Record<string, Scalar> = { team };
        if (owner !== undefined) properties["owner"] = owner;
        const decision = decide(compiled, requestFor(query, properties));
        expect(admits(filter, properties), `${team.slice(-1)} ${String(owner).slice(-2)}`).toBe(
          decision.allowed,
        );
      }
    }
    return filter;
  }

  it("keeps two entries whose keys differ only after the first piece", () => {
    const subject: Subject = {
      type: "human",
      id: "u1",
      roles: [listA, listB].map((team) => ({
        role: "member",
        scope: { kind: "match" as const, properties: { team, owner: ["u1"] } },
      })),
      act: null,
    };
    const filter = compared(reader, subject);
    expect(filter.kind === "any" && filter.matches.length).toBe(2);
  });

  it("merges entries whose merge keys are equal and longer than the first piece", () => {
    const denies = [
      {
        id: "d0",
        permissions: ["doc:read"],
        scope: { kind: "match" as const, properties: { owner: listA, team: ["x"] } },
      },
    ];
    const subject: Subject = {
      type: "human",
      id: "u1",
      roles: ["a", "b"].map((team) => ({
        role: "member",
        scope: { kind: "match" as const, properties: { team: [team] } },
      })),
      act: null,
    };
    const filter = compared({ ...reader, denies }, subject);
    const withOwner =
      filter.kind === "any"
        ? filter.matches.filter((match) =>
            match.some((condition) => condition.property === "owner"),
          )
        : [];
    expect(withOwner.length).toBe(1);
  });
});

describe("scopeFilter() input", () => {
  const subject: Subject = {
    type: "human",
    id: "u1",
    roles: [{ role: "member", scope: own("u1") }],
    act: null,
  };

  it("throws policy_unknown for a policy that compilePolicy did not return", () => {
    let caught: unknown;
    try {
      scopeFilter({ ...policy }, filterQuery(subject));
    } catch (error) {
      caught = error;
    }
    expect(PermitkitError.is(caught) && caught.code).toBe("policy_unknown");
  });

  it("refuses a resource instance, a non-plain query and an oversized query", () => {
    const refused = { kind: "none", reason: "invalid_request" };
    const base = filterQuery(subject) as ScopeFilterQuery;
    const withProperties = { ...base, resource: { type: "doc", properties: { owner: "u2" } } };
    const withId = { ...base, resource: { type: "doc", id: "r-1" } };
    const withGetter = {
      ...base,
      get subject() {
        return subject;
      },
    };
    const proxied = new Proxy(base, {});
    const tooMany = {
      ...base,
      subject: { ...subject, roles: Array.from({ length: 1001 }, () => subject.roles[0]) },
    };
    expect(scopeFilter(policy, withProperties)).toMatchObject(refused);
    expect(scopeFilter(policy, withId)).toMatchObject(refused);
    expect(scopeFilter(policy, withGetter)).toMatchObject(refused);
    expect(scopeFilter(policy, tooMany)).toMatchObject(refused);
    expect(scopeFilter(policy, null)).toMatchObject(refused);
    // Node refuses a proxy; the portable path copies it as the data it reports.
    expect(["invalid_request", undefined]).toContain(
      (scopeFilter(policy, proxied) as { reason?: unknown }).reason,
    );
    // Control: the same query without the extra fields gives a filter.
    expect(scopeFilter(policy, base).kind).toBe("any");
  });

  it("gives the same filter under a polluted Object.prototype", () => {
    const clean = scopeFilter(policy, filterQuery(subject));
    const proto = Object.prototype as Record<string, unknown>;
    proto["kind"] = "all";
    proto["properties"] = { owner: ["u2"] };
    proto["0"] = { property: "owner", kind: "in", values: ["u2"] };
    let polluted: ScopeFilter;
    try {
      polluted = scopeFilter(policy, filterQuery(subject));
    } finally {
      delete proto["kind"];
      delete proto["properties"];
      delete proto["0"];
    }
    expect(polluted).toEqual(clean);
    expect(clean.kind).toBe("any");
  });
});
