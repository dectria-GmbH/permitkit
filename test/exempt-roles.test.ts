// Deny rules with exempt roles: a deny rule does not apply to a subject that holds one of its
// exempt roles with an assignment whose scope covers the resource. An exemption lifts a deny rule;
// it never grants anything by itself.
import { describe, expect, it } from "vitest";

import {
  compilePolicy,
  decide,
  decideActions,
  defineCatalog,
  evaluateApprovals,
  explain,
  PermitkitError,
  requestDigest,
  type PolicyInput,
  type Subject,
} from "../src/index.js";
import {
  accessRequest,
  everywhere,
  fixedNow,
  human,
  role,
  viaAgent,
  within,
} from "../src/testing/index.js";

const catalog = defineCatalog({
  document: { actions: ["read", "publish"], scopes: ["audience", "release"] },
  page: { actions: ["read"] },
});

const separation = {
  requesterNeverApprovesSameType: false,
  exclusiveRequestAndApproveRoles: false,
};
const unlimited = { kind: "unlimited" as const };

const input: PolicyInput = {
  schema: 2,
  version: "v1",
  roles: {
    reader: {
      grants: [
        {
          id: "read-docs",
          permissions: ["document:read", "page:read"],
          scope: everywhere,
          limits: unlimited,
        },
      ],
    },
    publisher: {
      grants: [
        { id: "publish", permissions: ["document:publish"], scope: everywhere, limits: unlimited },
      ],
    },
    // Grants nothing; it only lifts the rule below.
    preview: { grants: [] },
    approver: { grants: [] },
  },
  denies: [
    {
      id: "unreleased",
      permissions: ["document:read", "document:publish"],
      scope: { kind: "match", properties: { release: ["draft"] } },
      exemptRoles: ["preview"],
    },
  ],
  approvalRules: [
    {
      id: "publish-review",
      permissions: ["document:publish"],
      when: { kind: "always" },
      approvers: 1,
      eligibleApprovers: { kind: "roles", roles: ["approver"] },
      expiresInSeconds: 3600,
      requireProof: false,
    },
  ],
  separationOfDuties: separation,
};
const policy = compilePolicy(catalog, input);

const reader = role("reader", everywhere);
const draft = { id: "d-1", properties: { audience: "a", release: "draft" } };
const released = { id: "d-2", properties: { audience: "a", release: "released" } };

/** The issue paths of compiling the policy with these exemptRoles on its deny rule. */
function issuesOf(exemptRoles: unknown): unknown {
  try {
    compilePolicy(catalog, { ...input, denies: [{ ...input.denies[0], exemptRoles }] });
  } catch (error) {
    if (error instanceof PermitkitError) return error.issues.map((issue) => issue.path);
    throw error;
  }
  return "compiled";
}

describe("exemptRoles in a policy document", () => {
  it("keeps the key where it was written and leaves other deny rules without it", () => {
    const deny = policy.document.denies[0];
    expect(deny?.exemptRoles).toEqual(["preview"]);
    const plain = compilePolicy(catalog, {
      ...input,
      denies: [{ id: "unreleased", permissions: ["document:read"], scope: everywhere }],
    });
    expect(Object.hasOwn(plain.document.denies[0] ?? {}, "exemptRoles")).toBe(false);
  });

  it("refuses an empty list, a non-identifier and a role that the policy does not define", () => {
    expect(issuesOf([])).toEqual(["denies.0.exemptRoles"]);
    expect(issuesOf(["no space"])).toEqual(["denies.0.exemptRoles.0"]);
    expect(issuesOf(null)).toEqual(["denies.0.exemptRoles"]);
    expect(issuesOf(["preview", "ghost"])).toEqual(["denies.0.exemptRoles.1"]);
  });
});

describe("decide() with exempt roles", () => {
  it("denies by the rule without an exempt role, and allows released documents", () => {
    const subject = human("u1", reader);
    expect(decide(policy, accessRequest(subject, "document:read", draft))).toMatchObject({
      outcome: "deny",
      reason: "denied_by_rule",
      rule: { kind: "deny", id: "unreleased" },
    });
    expect(decide(policy, accessRequest(subject, "document:read", released)).outcome).toBe("allow");
  });

  it("lifts the rule for an exempt role whose assignment covers the resource", () => {
    const subject = human("u1", reader, role("preview", everywhere));
    expect(decide(policy, accessRequest(subject, "document:read", draft))).toMatchObject({
      outcome: "allow",
      reason: "granted",
      rule: { kind: "grant", role: "reader", id: "read-docs" },
    });
  });

  it("lifts the rule only where the exempt assignment's scope covers the resource", () => {
    const subject = human("u1", reader, role("preview", within({ audience: ["a"] })));
    expect(decide(policy, accessRequest(subject, "document:read", draft)).outcome).toBe("allow");
    const otherAudience = { id: "d-3", properties: { audience: "b", release: "draft" } };
    expect(decide(policy, accessRequest(subject, "document:read", otherAudience)).reason).toBe(
      "denied_by_rule",
    );
    // A missing property is not covered, so the rule stays.
    const noAudience = { id: "d-4", properties: { release: "draft" } };
    expect(decide(policy, accessRequest(subject, "document:read", noAudience)).reason).toBe(
      "denied_by_rule",
    );
  });

  it("grants nothing through an exempt role alone", () => {
    const subject = human("u1", role("preview", everywhere));
    expect(decide(policy, accessRequest(subject, "document:read", draft))).toMatchObject({
      outcome: "deny",
      reason: "no_grant",
    });
    expect(decide(policy, accessRequest(subject, "document:read", released)).reason).toBe(
      "no_grant",
    );
  });

  it("names the exempt role in explain(), only on steps of rules with exemptRoles", () => {
    const exempt = explain(
      policy,
      accessRequest(human("u1", reader, role("preview", everywhere)), "document:read", draft),
    );
    expect(exempt.steps).toContainEqual({
      step: "deny_rule",
      id: "unreleased",
      matched: false,
      exemptedBy: "preview",
    });
    const denied = explain(policy, accessRequest(human("u1", reader), "document:read", draft));
    expect(denied.steps).toContainEqual({
      step: "deny_rule",
      id: "unreleased",
      matched: true,
      exemptedBy: null,
    });
    const plain = compilePolicy(catalog, {
      ...input,
      denies: [{ id: "all", permissions: ["page:read"], scope: everywhere }],
    });
    const steps = explain(plain, accessRequest(human("u1", reader), "page:read")).steps;
    expect(steps).toContainEqual({ step: "deny_rule", id: "all", matched: true });
    expect(steps.some((step) => step.step === "deny_rule" && "exemptedBy" in step)).toBe(false);
  });

  it("gives decideActions() the same verdicts as decide() per action", () => {
    for (const subject of [
      human("u1", reader, role("publisher", everywhere)),
      human("u1", reader, role("publisher", everywhere), role("preview", everywhere)),
      human("u1", reader, role("preview", within({ audience: ["b"] }))),
    ]) {
      const bulk = decideActions(
        policy,
        { subject, resource: { type: "document", ...draft }, context: { now: fixedNow } },
        ["read", "publish"],
      );
      ["read", "publish"].forEach((action, index) => {
        const single = decide(policy, accessRequest(subject, `document:${action}`, draft));
        expect(bulk.actions[index]).toMatchObject({
          outcome: single.outcome,
          reason: single.reason,
          rule: single.rule,
        });
      });
    }
  });
});

describe("exempt roles and agents", () => {
  const entries = [{ permissions: ["document:read"], scope: everywhere, limits: unlimited }];

  it("read the principal's assignments when an agent acts, as the design note states", () => {
    const principal = human("u1", reader, role("preview", everywhere));
    const request = accessRequest(viaAgent(principal, "bot", { entries }), "document:read", draft);
    expect(decide(policy, request).outcome).toBe("allow");
    const without = accessRequest(
      viaAgent(human("u1", reader), "bot", { entries }),
      "document:read",
      draft,
    );
    expect(decide(policy, without).reason).toBe("denied_by_rule");
  });

  it("still need the agent grant to cover the request", () => {
    const principal = human("u1", reader, role("preview", everywhere));
    const narrow = [{ permissions: ["page:read"], scope: everywhere, limits: unlimited }];
    const request = accessRequest(
      viaAgent(principal, "bot", { entries: narrow }),
      "document:read",
      draft,
    );
    expect(decide(policy, request).reason).toBe("agent_grant_insufficient");
  });

  it("stay out of previews with a deny rule for agents that names no exempt role", () => {
    const agentsOut = compilePolicy(catalog, {
      ...input,
      denies: [
        ...input.denies,
        {
          id: "no-agent-previews",
          permissions: ["document:read"],
          subjectTypes: ["agent"],
          scope: { kind: "match", properties: { release: ["draft"] } },
        },
      ],
    });
    const principal = human("u1", reader, role("preview", everywhere));
    const request = accessRequest(viaAgent(principal, "bot", { entries }), "document:read", draft);
    expect(decide(agentsOut, request)).toMatchObject({
      reason: "denied_by_rule",
      rule: { kind: "deny", id: "no-agent-previews" },
    });
    expect(decide(agentsOut, accessRequest(principal, "document:read", draft)).outcome).toBe(
      "allow",
    );
  });
});

describe("exempt roles and approvals", () => {
  const requester = human(
    "u-req",
    reader,
    role("publisher", everywhere),
    role("preview", everywhere),
  );
  const request = accessRequest(requester, "document:publish", draft);
  const digest = requestDigest(policy, request);
  const later = "2026-01-15T10:30:00.000Z";
  const approval = (approver: Subject) => ({
    approver,
    approvedAt: "2026-01-15T10:10:00.000Z",
    requestDigest: digest,
  });

  it("lift a deny rule for an approver with a covering exempt role, and only then", async () => {
    expect(decide(policy, request).outcome).toBe("approval_required");
    const exempt = human("u-a", role("approver", everywhere), role("preview", everywhere));
    const partial = human(
      "u-b",
      role("approver", everywhere),
      role("preview", within({ audience: ["b"] })),
    );
    const result = await evaluateApprovals(policy, {
      request,
      now: later,
      approvals: [approval(partial), approval(exempt)],
    });
    expect(result).toMatchObject({ outcome: "allow", counted: ["u-a"] });
    expect(result.rejected).toEqual([
      { index: 0, approverId: "u-b", reason: "approver_denied_by_rule", detail: "unreleased" },
    ]);
  });

  it("do not make an exempt approver eligible", async () => {
    const onlyPreview = human("u-a", role("preview", everywhere));
    const result = await evaluateApprovals(policy, {
      request,
      now: later,
      approvals: [approval(onlyPreview)],
    });
    expect(result.rejected).toEqual([
      { index: 0, approverId: "u-a", reason: "approver_role_missing" },
    ]);
  });

  it("do not lift the separation of request and approve roles", () => {
    const strict = compilePolicy(catalog, {
      ...input,
      approvalRules: [
        {
          id: "publish-review",
          permissions: ["document:publish"],
          when: { kind: "always" },
          approvers: 1,
          eligibleApprovers: { kind: "roles", roles: ["preview"] },
          expiresInSeconds: 3600,
          requireProof: false,
        },
      ],
      separationOfDuties: { ...separation, exclusiveRequestAndApproveRoles: true },
    });
    expect(decide(strict, request)).toMatchObject({
      outcome: "deny",
      reason: "sod_role_conflict",
    });
  });
});
