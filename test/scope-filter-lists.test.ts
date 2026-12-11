// scopeFilter() on list properties against decide(). For every generated policy, subject and
// context, a filter of kind `all`, `any` or `none` admits a resource exactly when decide() gives
// `allow` for it, also where scopes, deny rules and agent grant entries name a list property. The
// filter is read with the meaning that docs/reference.md states for `overlaps` and `not_overlaps`.
import * as fc from "fast-check";
import { describe, expect, it } from "vitest";

import {
  compilePolicy,
  decide,
  defineCatalog,
  explain,
  scopeFilter,
  type FilterCondition,
  type Limits,
  type PolicyInput,
  type PropertyValue,
  type Scope,
  type ScopeFilter,
  type ScopeFilterQuery,
  type Subject,
  type TraceStep,
} from "../src/index.js";

const catalog = defineCatalog({
  doc: { actions: ["read", "edit"], scopes: ["team"], listScopes: ["aud"], limits: ["size"] },
});
const permissions = ["doc:read", "doc:edit"];
const roleNames = ["r0", "r1", "r2"];
const now = "2026-01-15T10:00:00.000Z";
const noSeparation = {
  requesterNeverApprovesSameType: false,
  exclusiveRequestAndApproveRoles: false,
};

// Valid resources: the list missing, null, empty, with repeats, with listed and unlisted values;
// the scalar scope missing, listed, unlisted or of the wrong type; the limit missing or a number.
const lists: (PropertyValue | undefined)[] = [
  undefined,
  null,
  [],
  ["g1"],
  ["g2", "g1"],
  ["g1", "g1"],
  ["g3"],
  ["g4", "g5"],
  ["g5"],
];
const teams: (PropertyValue | undefined)[] = [undefined, "a", "b", 1];
const sizes: (PropertyValue | undefined)[] = [undefined, 5, 50];
const resources: Record<string, PropertyValue>[] = [];
for (const audience of lists) {
  for (const team of teams) {
    for (const size of sizes) {
      const properties: Record<string, PropertyValue> = {};
      if (audience !== undefined) properties["aud"] = audience;
      if (team !== undefined) properties["team"] = team;
      if (size !== undefined) properties["size"] = size;
      resources.push(properties);
    }
  }
}
// Invalid resources: decide() refuses them, and the filter must not admit them either.
const refused: Record<string, PropertyValue>[] = [
  { aud: "g1" },
  { aud: "g1", team: "a" },
  { team: ["a"] },
  { aud: ["g1"], team: ["a"] },
];

/** The documented meaning of one condition, on the properties of one resource. */
function meets(condition: FilterCondition, properties: Record<string, PropertyValue>): boolean {
  const value = Object.hasOwn(properties, condition.property)
    ? properties[condition.property]
    : undefined;
  switch (condition.kind) {
    case "in":
      return typeof value === "string" && condition.values.includes(value);
    case "not_in":
      return typeof value === "string" && !condition.values.includes(value);
    case "overlaps":
      return Array.isArray(value) && value.some((item) => condition.values.includes(item));
    case "not_overlaps":
      return (
        Array.isArray(value) &&
        value.length > 0 &&
        !value.some((item) => condition.values.includes(item))
      );
    case "range":
      return (
        typeof value === "number" &&
        (condition.min === null || value >= condition.min) &&
        (condition.max === null || value <= condition.max)
      );
    case "below":
      return typeof value === "number" && value < condition.value;
    default:
      throw new Error("A condition kind is not known to this test.");
  }
}

function admits(filter: ScopeFilter, properties: Record<string, PropertyValue>): boolean {
  if (filter.kind === "all") return true;
  if (filter.kind !== "any") return false;
  return filter.matches.some((match) => match.every((condition) => meets(condition, properties)));
}

/** Breaches of the shape rules: sorted, unique, non-empty value lists, sorted properties. */
function shapeProblems(filter: ScopeFilter): string[] {
  const problems: string[] = [];
  if (filter.kind !== "any") return problems;
  for (const match of filter.matches) {
    const names = match.map((condition) => condition.property);
    if (names.join("|") !== names.toSorted().join("|")) problems.push("properties not sorted");
    for (const condition of match) {
      if (!("values" in condition)) continue;
      const canonical = [...new Set(condition.values)].toSorted();
      if (condition.values.length === 0) problems.push("empty list");
      if (condition.values.join("|") !== canonical.join("|")) problems.push("list not sorted");
    }
  }
  return problems;
}

const subsetOf = <T>(values: T[]) => fc.subarray(values, { minLength: 1 });
const withoutUndefined = <T extends object>(value: T): T =>
  Object.fromEntries(Object.entries(value).filter(([, item]) => item !== undefined)) as T;

const matchScopeArb: fc.Arbitrary<Scope> = fc
  .record(
    { aud: subsetOf(["g1", "g2", "g3", "g4"]), team: subsetOf(["a", "b"]) },
    {
      requiredKeys: [],
    },
  )
  .filter((properties) => Object.keys(properties).length > 0)
  .map((properties): Scope => ({ kind: "match", properties }));
const scopeArb: fc.Arbitrary<Scope> = fc.oneof(
  { weight: 1, arbitrary: fc.constant<Scope>({ kind: "all" }) },
  { weight: 4, arbitrary: matchScopeArb },
);
const boundArb = fc.constantFrom(0, 10, 100);
/** Request limits are not checked against the catalogue, so they can name the list property. */
const limitsArb = (name: string): fc.Arbitrary<Limits> =>
  fc.oneof(
    fc.constant<Limits>({ kind: "unlimited" }),
    fc
      .record({ min: fc.option(boundArb, { nil: null }), max: fc.option(boundArb, { nil: null }) })
      .filter(({ min, max }) => (min !== null || max !== null) && (min ?? 0) <= (max ?? 1000))
      .map((bounds): Limits => ({ kind: "range", properties: { [name]: bounds } })),
  );

const policyArb: fc.Arbitrary<PolicyInput> = fc
  .record({
    roles: fc.tuple(
      ...roleNames.map(() =>
        fc.array(
          fc.record({
            permissions: subsetOf(permissions),
            scope: scopeArb,
            limits: limitsArb("size"),
          }),
          { maxLength: 3 },
        ),
      ),
    ),
    denies: fc.array(
      fc
        .record({
          permissions: subsetOf(permissions),
          roles: fc.option(subsetOf(roleNames), { nil: undefined }),
          scope: fc.oneof(
            { weight: 1, arbitrary: fc.constant<Scope>({ kind: "all" }) },
            { weight: 6, arbitrary: matchScopeArb },
          ),
        })
        .map(withoutUndefined),
      { maxLength: 3 },
    ),
    gte: fc.option(boundArb, { nil: undefined }),
  })
  .map(({ roles, denies, gte }): PolicyInput => ({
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
    approvalRules:
      gte === undefined
        ? []
        : [
            {
              id: "ap",
              permissions: ["doc:edit"],
              approvers: 1,
              expiresInSeconds: 3600,
              when: { kind: "threshold" as const, properties: { size: { gte } } },
              eligibleApprovers: { kind: "permission" as const },
              requireProof: false,
            },
          ],
    separationOfDuties: noSeparation,
  }));

const subjectArb: fc.Arbitrary<Subject> = fc
  .record({
    roles: fc.array(fc.record({ role: fc.constantFrom(...roleNames), scope: scopeArb }), {
      minLength: 1,
      maxLength: 4,
    }),
    entries: fc.option(
      fc.array(
        fc.record({
          permissions: subsetOf(permissions),
          scope: scopeArb,
          limits: fc.oneof(limitsArb("size"), limitsArb("aud")),
        }),
        { minLength: 1, maxLength: 2 },
      ),
      { nil: null, freq: 2 },
    ),
  })
  .map(({ roles, entries }): Subject => ({
    type: "human",
    id: "u1",
    roles,
    act:
      entries === null
        ? null
        : {
            type: "agent",
            id: "agent-1",
            grant: {
              id: "grant-1",
              principalId: "u1",
              principalType: "human",
              agentId: "agent-1",
              entries,
              notBefore: null,
              expiresAt: "2027-01-01T00:00:00Z",
              revokedAt: null,
            },
            act: null,
          },
  }));

const queryArb: fc.Arbitrary<ScopeFilterQuery> = fc
  .record({ subject: subjectArb, action: fc.constantFrom("read", "edit") })
  .map(({ subject, action }) => ({
    subject,
    action: { name: action },
    resource: { type: "doc" },
    context: { now },
  }));

const requestFor = (query: ScopeFilterQuery, properties: Record<string, PropertyValue>) => ({
  ...query,
  resource: { type: "doc", id: "r-1", properties },
});

describe("scopeFilter() on list properties against decide()", { timeout: 600_000 }, () => {
  it("admits exactly the resources that decide() allows", () => {
    const seen = { any: 0, overlaps: 0, notOverlaps: 0, twoOverlaps: 0, admitted: 0 };
    fc.assert(
      fc.property(policyArb, queryArb, (input, query) => {
        const policy = compilePolicy(catalog, input);
        const filter = scopeFilter(policy, query);
        expect(shapeProblems(filter)).toEqual([]);
        if (filter.kind === "per_row") return;
        if (filter.kind === "any") {
          seen.any += 1;
          const conditions = filter.matches.flat();
          if (conditions.some((item) => item.kind === "overlaps")) seen.overlaps += 1;
          if (conditions.some((item) => item.kind === "not_overlaps")) seen.notOverlaps += 1;
          const two = filter.matches.some(
            (match) => match.filter((item) => item.kind === "overlaps").length > 1,
          );
          if (two) seen.twoOverlaps += 1;
        }
        for (const properties of resources) {
          const decision = decide(policy, requestFor(query, properties));
          expect(decision.reason).not.toBe("invalid_request");
          const inFilter = admits(filter, properties);
          if (inFilter) seen.admitted += 1;
          if (inFilter !== decision.allowed) {
            throw new Error(
              `filter ${inFilter ? "admits" : "rejects"} ${JSON.stringify(properties)}, decide gives ${decision.outcome} (${decision.reason}); filter ${JSON.stringify(filter)}`,
            );
          }
        }
        // The filter is exact only for valid rows (reference, "Scope filters"): a row that mixes a
        // list and a string in the wrong place is refused by decide(), whatever the filter says.
        for (const properties of refused) {
          expect(decide(policy, requestFor(query, properties)).reason).toBe("invalid_request");
        }
      }),
      { numRuns: 300 },
    );
    // Controls: the runs reach every new shape, so the comparison above is not one-sided.
    expect({
      any: seen.any > 30,
      overlaps: seen.overlaps > 20,
      notOverlaps: seen.notOverlaps > 5,
      twoOverlaps: seen.twoOverlaps > 5,
      admitted: seen.admitted > 500,
    }).toEqual({ any: true, overlaps: true, notOverlaps: true, twoOverlaps: true, admitted: true });
  });
});

/**
 * The policies of policyArb with exempt roles on some deny rules, and a role `x` that holds no
 * grants and only lifts deny rules.
 */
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

/** A match scope on the list property alone: an assignment with it covers only by overlap. */
const listOnlyScopeArb: fc.Arbitrary<Scope> = subsetOf(["g1", "g2", "g3", "g4"]).map(
  (values): Scope => ({ kind: "match", properties: { aud: values } }),
);

/** The queries of queryArb with up to two assignments of the role `x`. */
const exemptQueryArb: fc.Arbitrary<ScopeFilterQuery> = fc
  .tuple(
    queryArb,
    fc.array(fc.record({ role: fc.constant("x"), scope: fc.oneof(scopeArb, listOnlyScopeArb) }), {
      maxLength: 2,
    }),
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

type DenyStep = Extract<TraceStep, { step: "deny_rule" }>;

/** True if every assignment of the role scopes the list property, so it covers only by overlap. */
function coversOnlyByList(subject: Subject, role: string): boolean {
  const held = subject.roles.filter((assignment) => assignment.role === role);
  return (
    held.length > 0 &&
    held.every(
      (assignment) =>
        assignment.scope.kind === "match" && Object.hasOwn(assignment.scope.properties, "aud"),
    )
  );
}

describe(
  "scopeFilter() and explain() on list properties with exempt roles",
  { timeout: 600_000 },
  () => {
    it("admits exactly the resources that decide() allows, and explain() names the exempt role", () => {
      const seen = { any: 0, admitted: 0, lifted: 0, liftedByList: 0 };
      fc.assert(
        fc.property(exemptPolicyArb, exemptQueryArb, (input, query) => {
          const policy = compilePolicy(catalog, input);
          const strict = compilePolicy(catalog, withoutExemptions(input));
          const filter = scopeFilter(policy, query);
          expect(shapeProblems(filter)).toEqual([]);
          if (filter.kind === "per_row") return;
          if (filter.kind === "any") seen.any += 1;
          const exempt = new Set(
            input.denies.filter((deny) => deny.exemptRoles !== undefined).map((deny) => deny.id),
          );
          for (const properties of resources) {
            const request = requestFor(query, properties);
            const decision = decide(policy, request);
            expect(decision.reason).not.toBe("invalid_request");
            const inFilter = admits(filter, properties);
            if (inFilter) seen.admitted += 1;
            if (inFilter !== decision.allowed) {
              throw new Error(
                `filter ${inFilter ? "admits" : "rejects"} ${JSON.stringify(properties)}, decide gives ${decision.outcome} (${decision.reason}); filter ${JSON.stringify(filter)}`,
              );
            }
            const explanation = explain(policy, request);
            expect(explanation.decision).toMatchObject({
              outcome: decision.outcome,
              reason: decision.reason,
            });
            const steps = explanation.steps.filter(
              (step): step is DenyStep => step.step === "deny_rule",
            );
            for (const step of steps) expect("exemptedBy" in step).toBe(exempt.has(step.id));
            if (!decision.allowed || decide(strict, request).allowed) continue;
            seen.lifted += 1;
            const exemptedBy = steps.find(
              (step) => typeof step.exemptedBy === "string",
            )?.exemptedBy;
            if (exemptedBy === undefined || exemptedBy === null) {
              throw new Error(
                `explain() names no exempt role for a lifted rule: ${JSON.stringify(steps)}`,
              );
            }
            if (coversOnlyByList(query.subject, exemptedBy)) seen.liftedByList += 1;
          }
        }),
        { numRuns: 300 },
      );
      // Controls: an exemption allows some resources, and some of them only through an exempt
      // assignment that scopes the list property, so it covers only by overlap.
      expect({
        any: seen.any > 30,
        admitted: seen.admitted > 500,
        lifted: seen.lifted > 50,
        liftedByList: seen.liftedByList > 20,
      }).toEqual({ any: true, admitted: true, lifted: true, liftedByList: true });
    });
  },
);

function queryOf(...scopes: Scope[]): ScopeFilterQuery {
  return {
    subject: {
      type: "human",
      id: "u1",
      roles: scopes.map((scope) => ({ role: "r", scope })),
      act: null,
    },
    action: { name: "read" },
    resource: { type: "doc" },
    context: { now },
  };
}

function aud(...values: string[]): Scope {
  return { kind: "match", properties: { aud: values } };
}

/** 250 group names from `start` on. */
function groups(start: number): string[] {
  return Array.from({ length: 250 }, (_, i) => `g${String(start + i).padStart(4, "0")}`);
}

describe("scopeFilter() conditions on a list property", () => {
  const grantAll = {
    permissions: ["doc:read"],
    scope: { kind: "all" as const },
    limits: { kind: "unlimited" as const },
  };

  function policyWith(grantScope: Scope, denyValues?: string[]) {
    return compilePolicy(catalog, {
      schema: 2,
      version: "unit",
      roles: { r: { grants: [{ ...grantAll, id: "g", scope: grantScope }] } },
      denies:
        denyValues === undefined
          ? []
          : [
              {
                id: "d",
                permissions: ["doc:read"],
                scope: { kind: "match", properties: { aud: denyValues } },
              },
            ],
      approvalRules: [],
      separationOfDuties: noSeparation,
    });
  }

  it("gives overlaps for a scope on a list property", () => {
    expect(scopeFilter(policyWith({ kind: "all" }), queryOf(aud("g2", "g1")))).toMatchObject({
      kind: "any",
      matches: [[{ property: "aud", kind: "overlaps", values: ["g1", "g2"] }]],
    });
  });

  it("merges assignments that differ only in their overlap values into one entry", () => {
    const filter = scopeFilter(
      policyWith({ kind: "all" }),
      queryOf(aud(...groups(0)), aud(...groups(250)), aud(...groups(500)), aud(...groups(750))),
    );
    expect(filter.kind).toBe("any");
    if (filter.kind !== "any") return;
    expect(filter.matches).toHaveLength(1);
    const condition = filter.matches[0]?.[0];
    expect(condition?.kind).toBe("overlaps");
    expect(condition !== undefined && "values" in condition ? condition.values.length : 0).toBe(
      1000,
    );
  });

  it("keeps two overlaps on one property apart: each must hold", () => {
    const filter = scopeFilter(policyWith(aud("g2", "g3")), queryOf(aud("g1", "g2")));
    expect(filter).toMatchObject({
      kind: "any",
      matches: [
        [
          { property: "aud", kind: "overlaps", values: ["g1", "g2"] },
          { property: "aud", kind: "overlaps", values: ["g2", "g3"] },
        ],
      ],
    });
  });

  it("drops an overlaps whose values contain those of another", () => {
    const filter = scopeFilter(policyWith(aud("g1", "g2")), queryOf(aud("g1")));
    expect(filter).toMatchObject({
      kind: "any",
      matches: [[{ property: "aud", kind: "overlaps", values: ["g1"] }]],
    });
  });

  it("gives not_overlaps for a deny scope and takes its values out of an overlaps", () => {
    const filter = scopeFilter(policyWith({ kind: "all" }, ["g1"]), queryOf(aud("g1", "g2")));
    expect(filter).toMatchObject({
      kind: "any",
      matches: [
        [
          { property: "aud", kind: "overlaps", values: ["g2"] },
          { property: "aud", kind: "not_overlaps", values: ["g1"] },
        ],
      ],
    });
  });

  it("gives none where the deny values contain every value of an overlaps", () => {
    const filter = scopeFilter(policyWith({ kind: "all" }, ["g1", "g2"]), queryOf(aud("g1")));
    expect(filter).toMatchObject({ kind: "none", reason: null });
  });
});
