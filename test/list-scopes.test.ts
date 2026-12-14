// List properties: a catalogue declares them in `listScopes`, a resource passes a list of strings,
// and a match scope on one matches where the lists share a value. These cases state the rules of
// docs/reference.md ("List properties") one by one.
import { describe, expect, it } from "vitest";

import {
  compilePolicy,
  decide,
  decideActions,
  decideAndRecord,
  defineCatalog,
  evaluateApprovals,
  explain,
  parseRequest,
  PermitkitError,
  reevaluate,
  requestDigest,
  toDecisionRecord,
  type PolicyInput,
  type PropertyValue,
  type Subject,
} from "../src/index.js";
import {
  accessRequest,
  everywhere,
  human,
  role,
  unlimited,
  viaAgent,
  within,
} from "../src/testing/index.js";

const definition = {
  document: {
    actions: ["read", "publish"],
    scopes: ["release"],
    listScopes: ["audience"],
    limits: ["size"],
  },
  // The same name as a scalar scope on another type.
  file: { actions: ["read"], scopes: ["audience"] },
};
const catalog = defineCatalog(definition);

const policyInput = {
  schema: 2,
  version: "lists-1",
  roles: {
    reader: {
      grants: [
        {
          id: "reader-read",
          permissions: ["document:read", "file:read"],
          scope: { kind: "all" },
          limits: { kind: "unlimited" },
        },
      ],
    },
    staff: {
      grants: [
        {
          id: "staff-read",
          permissions: ["document:read"],
          scope: { kind: "match", properties: { audience: ["g-staff", "g-all"] } },
          limits: { kind: "unlimited" },
        },
      ],
    },
    publisher: {
      grants: [
        {
          id: "publisher-publish",
          permissions: ["document:publish"],
          scope: { kind: "all" },
          limits: { kind: "unlimited" },
        },
      ],
    },
    approver: { grants: [] },
  },
  denies: [
    {
      id: "external",
      permissions: ["document:read"],
      scope: { kind: "match", properties: { audience: ["g-external"] } },
    },
  ],
  approvalRules: [
    {
      id: "publish-review",
      permissions: ["document:publish"],
      when: { kind: "always" },
      approvers: 1,
      expiresInSeconds: 3600,
      eligibleApprovers: { kind: "roles", roles: ["approver"] },
      requireProof: false,
    },
  ],
  separationOfDuties: {
    requesterNeverApprovesSameType: false,
    exclusiveRequestAndApproveRoles: false,
  },
} satisfies PolicyInput;

const policy = compilePolicy(catalog, policyInput);

const reader = (groups: string[]): Subject =>
  human("u-1", role("reader", within({ audience: groups })));
const read = (subject: Subject, properties?: Record<string, PropertyValue>) =>
  accessRequest(subject, "document:read", { id: "d-1", ...(properties ? { properties } : {}) });

describe("catalogue listScopes", () => {
  it("lists the list properties of a type, sorted", () => {
    const entry = defineCatalog({
      doc: { actions: ["read"], listScopes: ["tags", "audience"] },
    }).resources[0];
    expect(entry?.listScopes).toEqual(["audience", "tags"]);
    expect(catalog.resources.find((item) => item.type === "file")?.listScopes).toEqual([]);
  });

  it("keeps the digest of a catalogue that declares no list property", () => {
    const plain = defineCatalog({ doc: { actions: ["read"], scopes: ["team"] } });
    const empty = defineCatalog({ doc: { actions: ["read"], scopes: ["team"], listScopes: [] } });
    const listed = defineCatalog({
      doc: { actions: ["read"], scopes: ["team"], listScopes: ["a"] },
    });
    expect(empty.digest).toBe(plain.digest);
    expect(listed.digest).not.toBe(plain.digest);
  });

  it.each([
    [{ actions: ["read"], scopes: ["a"], listScopes: ["a"] }, "both a scope and a list scope"],
    [{ actions: ["read"], limits: ["a"], listScopes: ["a"] }, "both a list scope and a limit"],
    [{ actions: ["read"], listScopes: ["a", "a"] }, "appears twice"],
    [{ actions: ["read"], listScopes: ["A"] }, "is not valid"],
  ])("refuses an invalid list scope declaration %#", (entry, message) => {
    let error: unknown;
    try {
      defineCatalog({ doc: entry });
    } catch (caught) {
      error = caught;
    }
    expect(error).toBeInstanceOf(PermitkitError);
    expect((error as PermitkitError).code).toBe("catalog_invalid");
    expect(JSON.stringify((error as PermitkitError).issues)).toContain(message);
  });

  it.each([
    ["a string", "aud"],
    ["a number", 5],
    ["an object", { aud: true }],
  ])("refuses list scopes given as %s", (_label, listScopes) => {
    let error: unknown;
    try {
      defineCatalog({ doc: { actions: ["read"], listScopes } as never });
    } catch (caught) {
      error = caught;
    }
    expect(error).toBeInstanceOf(PermitkitError);
    expect((error as PermitkitError).code).toBe("catalog_invalid");
    expect((error as PermitkitError).issues).toEqual([
      expect.objectContaining({
        path: "doc.listScopes",
        message: "List scopes must be a list of property names.",
      }),
    ]);
  });
});

describe("policies on list properties", () => {
  it("accepts a scope on a list property and names list scopes in the hint", () => {
    const input = structuredClone(policyInput) as PolicyInput;
    const grant = input.roles["staff"]?.grants[0];
    if (grant === undefined) throw new Error("fixture");
    grant.scope = { kind: "match", properties: { unknown: ["x"] } };
    let error: unknown;
    try {
      compilePolicy(catalog, input);
    } catch (caught) {
      error = caught;
    }
    expect((error as PermitkitError).issues).toEqual([
      expect.objectContaining({
        path: "roles.staff.grants.0.scope.properties.unknown",
        hint: "Use one of: release, audience.",
      }),
    ]);
  });
});

describe("request validation of list values", () => {
  const subject = reader(["g-staff"]);

  it("accepts a list, null, an empty list or no value on a list property", () => {
    for (const audience of [["g-staff"], ["g-staff", "g-staff"], [], null]) {
      expect(decide(policy, read(subject, { audience })).reason).not.toBe("invalid_request");
    }
    expect(decide(policy, read(subject)).reason).not.toBe("invalid_request");
  });

  it.each<[string, Record<string, unknown>]>([
    ["a single string on a list property", { audience: "g-staff" }],
    ["a number on a list property", { audience: 1 }],
    ["a list on a scalar property", { release: ["final"] }],
    ["a list on a property that the type does not declare", { tags: ["a"] }],
    ["a list with a value that is not a string", { audience: ["g-staff", 1] }],
    ["a list with a null value", { audience: [null] }],
    ["a list value over 4,096 characters", { audience: ["x".repeat(4097)] }],
    ["a list of more than 1,000 values", { audience: Array.from({ length: 1001 }, () => "g") }],
  ])("refuses %s", (_label, properties) => {
    const request = read(subject, properties as Record<string, PropertyValue>);
    const decision = decide(policy, request);
    expect(decision).toMatchObject({ outcome: "deny", reason: "invalid_request" });
    expect(decision.requestDigest).toBeNull();
    expect(() => requestDigest(policy, request)).toThrow(PermitkitError);
  });

  it("refuses a list on a type that the catalogue does not list", () => {
    const request = accessRequest(subject, "folder:read", { properties: { audience: ["g"] } });
    expect(decide(policy, request).reason).toBe("invalid_request");
  });

  it("refuses a list on a property that is a list property of another type only", () => {
    const request = accessRequest(subject, "file:read", { properties: { audience: ["g-staff"] } });
    expect(decide(policy, request).reason).toBe("invalid_request");
    const scalar = accessRequest(subject, "file:read", { properties: { audience: "g-staff" } });
    expect(decide(policy, scalar).reason).toBe("granted");
  });

  it("refuses every list in parseRequest(), which has no catalogue", () => {
    expect(parseRequest(read(subject, { audience: ["g-staff"] })).ok).toBe(false);
    expect(parseRequest(read(subject, { audience: null })).ok).toBe(true);
  });
});

describe("decide() on list properties", () => {
  it("covers where the assignment scope and the list share a value", () => {
    const decision = decide(
      policy,
      read(reader(["g-sales", "g-staff"]), { audience: ["g-staff"] }),
    );
    expect(decision).toMatchObject({ outcome: "allow", rule: { id: "reader-read" } });
  });

  it.each<[string, PropertyValue | undefined]>([
    ["a list without a shared value", ["g-other"]],
    ["an empty list", []],
    ["null", null],
    ["no value", undefined],
  ])("covers nothing for %s", (_label, audience) => {
    // Without the deny rule: an empty, null or absent list is inside it and would deny first.
    const withoutDenies = compilePolicy(catalog, { ...policyInput, denies: [] });
    const properties = audience === undefined ? {} : { audience };
    const decision = decide(withoutDenies, read(reader(["g-staff"]), properties));
    expect(decision).toMatchObject({ outcome: "deny", reason: "scope_mismatch" });
  });

  it("applies the overlap rule to a grant scope", () => {
    const staff = human("u-2", role("staff", everywhere));
    expect(decide(policy, read(staff, { audience: ["g-all", "g-x"] })).outcome).toBe("allow");
    expect(decide(policy, read(staff, { audience: ["g-x"] })).reason).toBe("scope_mismatch");
  });

  it("applies the overlap rule to an agent grant entry scope", () => {
    const principal = human("u-3", role("reader", everywhere));
    const agent = viaAgent(principal, "agent-1", {
      entries: [
        { permissions: ["document:read"], scope: within({ audience: ["g-a"] }), limits: unlimited },
      ],
    });
    expect(decide(policy, read(agent, { audience: ["g-b", "g-a"] })).outcome).toBe("allow");
    expect(decide(policy, read(agent, { audience: ["g-b"] })).reason).toBe(
      "agent_grant_insufficient",
    );
  });

  it("denies by a deny rule whose values the list shares, and where the list is empty or absent", () => {
    const subject = human("u-4", role("reader", everywhere));
    expect(decide(policy, read(subject, { audience: ["g-staff", "g-external"] }))).toMatchObject({
      reason: "denied_by_rule",
      rule: { kind: "deny", id: "external" },
    });
    // An empty or missing list counts as inside a deny scope: leaving it out never escapes.
    for (const properties of [{ audience: [] }, { audience: null }, {}]) {
      expect(decide(policy, read(subject, properties)).reason).toBe("denied_by_rule");
    }
    expect(decide(policy, read(subject, { audience: ["g-staff"] })).outcome).toBe("allow");
  });

  it("ignores repeats and order in a list", () => {
    const subject = reader(["g-staff"]);
    const once = decide(policy, read(subject, { audience: ["g-b", "g-staff"] }));
    const twice = decide(policy, read(subject, { audience: ["g-staff", "g-b", "g-staff"] }));
    expect(twice.outcome).toBe(once.outcome);
    expect(twice.requestDigest).toBe(once.requestDigest);
  });

  it("shows the list that did not overlap in explain()", () => {
    const explanation = explain(policy, read(reader(["g-staff"]), { audience: ["g-x", "g-y"] }));
    expect(explanation.steps).toContainEqual({
      step: "grant",
      role: "reader",
      id: "reader-read",
      result: "assignment_scope_mismatch",
      detail: { ok: false, property: "audience", allowed: ["g-staff"], actual: ["g-x", "g-y"] },
    });
  });

  it("gives decideActions() the decisions of decide() for a list", () => {
    const subject = human("u-5", role("reader", within({ audience: ["g-a"] })));
    const request = { subject, resource: { type: "document", properties: { audience: ["g-a"] } } };
    const context = { now: "2026-01-15T10:00:00Z" };
    const result = decideActions(policy, { ...request, context });
    expect(result.actions.map((entry) => entry.outcome)).toEqual(["deny", "allow"]);
    for (const entry of result.actions) {
      const single = decide(policy, { ...request, action: { name: entry.action ?? "" }, context });
      expect({ outcome: entry.outcome, reason: entry.reason }).toEqual({
        outcome: single.outcome,
        reason: single.reason,
      });
    }
    const invalid = decideActions(policy, {
      subject,
      resource: { type: "document", properties: { audience: "g-a" } },
      context: { now: "2026-01-15T10:00:00Z" },
    });
    expect(invalid.valid).toBe(false);
  });
});

describe("request digest of list properties", () => {
  const subject = reader(["g-staff"]);

  it("hashes a list as its sorted values without repeats", () => {
    const sortedList = requestDigest(policy, read(subject, { audience: ["a", "b"] }));
    expect(requestDigest(policy, read(subject, { audience: ["b", "a", "b"] }))).toBe(sortedList);
    expect(requestDigest(policy, read(subject, { audience: ["a", "c"] }))).not.toBe(sortedList);
    expect(requestDigest(policy, read(subject, { audience: ["a"] }))).not.toBe(sortedList);
  });

  it("keeps the list as passed in the record, and replays it", () => {
    const { decision, record } = decideAndRecord(
      policy,
      read(subject, { audience: ["g-staff", "g-b", "g-staff"] }),
    );
    expect(record.request?.resource.properties).toEqual({
      audience: ["g-staff", "g-b", "g-staff"],
    });
    expect(reevaluate(policy, record)).toEqual({ status: "reproduced", decision });
  });

  it("records the request of a decision with a list through toDecisionRecord()", () => {
    const request = read(subject, { audience: ["g-staff"] });
    const decision = decide(policy, request);
    const record = toDecisionRecord(request, decision);
    expect(record.request?.resource.properties).toEqual({ audience: ["g-staff"] });
    expect(reevaluate(policy, record).status).toBe("reproduced");
  });

  it("does not replay a recorded list on a property that the policy's catalogue does not declare", () => {
    const request = read(subject, { release: ["final"] });
    const record = toDecisionRecord(request, decide(policy, read(subject)));
    expect(record.request?.resource.properties).toEqual({ release: ["final"] });
    expect(reevaluate(policy, record)).toEqual({ status: "not_replayable" });
  });
});

describe("evaluateApprovals() with list properties", () => {
  const requester = human("u-req", role("publisher", everywhere));
  const request = accessRequest(requester, "document:publish", {
    id: "d-9",
    properties: { audience: ["g-b", "g-a"] },
  });
  const digest = requestDigest(policy, request);
  const approve = (approver: Subject, requestDigestValue = digest) => ({
    approver,
    approvedAt: "2026-01-15T10:10:00.000Z",
    requestDigest: requestDigestValue,
  });

  it("counts an approver whose assignment scope overlaps the list", async () => {
    const result = await evaluateApprovals(policy, {
      request: {
        ...request,
        resource: { ...request.resource, properties: { audience: ["g-a", "g-b", "g-a"] } },
      },
      now: "2026-01-15T10:30:00.000Z",
      approvals: [approve(human("u-a", role("approver", within({ audience: ["g-a"] }))))],
    });
    expect(result).toMatchObject({ outcome: "allow", reason: "approved", counted: ["u-a"] });
  });

  it("rejects an approver whose assignment scope shares no value with the list", async () => {
    const result = await evaluateApprovals(policy, {
      request,
      now: "2026-01-15T10:30:00.000Z",
      approvals: [approve(human("u-a", role("approver", within({ audience: ["g-c"] }))))],
    });
    expect(result.rejected).toEqual([
      { index: 0, approverId: "u-a", reason: "approver_role_missing" },
    ]);
  });

  it("refuses a request with a list on a property that the catalogue does not declare", async () => {
    const result = await evaluateApprovals(policy, {
      request: { ...request, resource: { ...request.resource, properties: { release: ["x"] } } },
      now: "2026-01-15T10:30:00.000Z",
      approvals: [],
    });
    expect(result).toMatchObject({ outcome: "deny", reason: "invalid_input" });
  });
});
