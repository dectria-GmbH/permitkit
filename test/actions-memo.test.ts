import { describe, expect, it, vi } from "vitest";

import { compilePolicy, decide, decideActions, defineCatalog } from "../src/index.js";

const evaluations = vi.hoisted(() => ({ count: 0 }));

vi.mock("../src/decide.js", async (importOriginal) => {
  const original = await importOriginal<typeof import("../src/decide.js")>();
  return {
    ...original,
    permissionDecision: (...args: Parameters<typeof original.permissionDecision>) => {
      evaluations.count += 1;
      return original.permissionDecision(...args);
    },
  };
});

const catalog = defineCatalog({ ticket: { actions: ["read", "close", "refund"] } });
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
const approvalCatalog = defineCatalog({ ticket: { actions: ["read", "refund"] } });
const approvalPolicy = compilePolicy(approvalCatalog, {
  schema: 2,
  version: "p",
  roles: {
    r0: {
      grants: [
        {
          id: "g",
          permissions: ["ticket:read", "ticket:refund"],
          scope: { kind: "all" },
          limits: { kind: "unlimited" },
        },
      ],
    },
    approver: { grants: [] },
    lead: { grants: [] },
  },
  denies: [],
  approvalRules: [
    {
      id: "ap",
      permissions: ["ticket:refund"],
      when: { kind: "always" },
      approvers: 2,
      eligibleApprovers: { kind: "roles", roles: ["approver", "lead"] },
      expiresInSeconds: 3600,
      requireProof: false,
    },
  ],
  separationOfDuties: {
    requesterNeverApprovesSameType: false,
    exclusiveRequestAndApproveRoles: false,
  },
});
const request = {
  subject: { type: "human", id: "u1", roles: [{ role: "r0", scope: { kind: "all" } }], act: null },
  resource: { type: "ticket" },
  context: { now: "2026-01-15T10:00:00.000Z" },
};

describe("decideActions decides each distinct action once per call", () => {
  it("costs one evaluation for 1,000 identical names, with an equal entry at every position", () => {
    const names = Array.from({ length: 1000 }, () => "read");
    evaluations.count = 0;
    const result = decideActions(policy, request, names);
    expect(evaluations.count).toBe(1);
    expect(result.actions).toHaveLength(1000);
    const expected = decide(policy, { ...request, action: { name: "read" } });
    expect(expected.allowed).toBe(true);
    for (const entry of result.actions) {
      expect(entry).toEqual({
        action: "read",
        permission: "ticket:read",
        outcome: expected.outcome,
        allowed: true,
        reason: expected.reason,
        rule: expected.rule,
        approval: expected.approval,
      });
    }
  });

  it("evaluates each distinct name once, keeps the order, and ignores non-strings", () => {
    evaluations.count = 0;
    const result = decideActions(policy, request, [
      "close",
      "refund",
      "close",
      "nope",
      7,
      "refund",
      "close",
      7,
    ] as unknown as string[]);
    expect(evaluations.count).toBe(3);
    expect(result.actions.map((entry) => [entry.action, entry.reason])).toEqual([
      ["close", "granted"],
      ["refund", "no_grant"],
      ["close", "granted"],
      ["nope", "unknown_permission"],
      [null, "invalid_request"],
      ["refund", "no_grant"],
      ["close", "granted"],
      [null, "invalid_request"],
    ]);
  });

  it("gives each position its own entry and rule object", () => {
    const result = decideActions(policy, request, ["read", "read"]);
    const [first, second] = result.actions as unknown as [
      { action: string; rule: { id: string } },
      { action: string; rule: { id: string } },
    ];
    expect(first).not.toBe(second);
    expect(first.rule).not.toBe(second.rule);
    first.action = "changed";
    first.rule.id = "changed";
    expect(second.action).toBe("read");
    expect(second.rule.id).toBe("g");
  });

  it("gives each position its own approval object and approver roles", () => {
    const names = ["refund", "refund", "refund"];
    const result = decideActions(approvalPolicy, request, names);
    const expected = decide(approvalPolicy, { ...request, action: { name: "refund" } });
    expect(expected.outcome).toBe("approval_required");
    expect(expected.approval?.approverRoles).toEqual(["approver", "lead"]);
    type Approval = {
      ruleId: string;
      approvers: number;
      approverRoles: string[];
      requireProof: boolean;
      expiresAt: string;
    };
    const [first, second, third] = result.actions.map((entry) => entry.approval) as [
      Approval,
      Approval,
      Approval,
    ];
    expect(first).toEqual(expected.approval);
    expect(first).not.toBe(second);
    expect(first.approverRoles).not.toBe(second.approverRoles);
    first.ruleId = "changed";
    first.approvers = 99;
    first.requireProof = true;
    first.expiresAt = "changed";
    first.approverRoles.push("extra");
    first.approverRoles[0] = "changed";
    for (const other of [second, third]) expect(other).toEqual(expected.approval);
    // A later call gets entries that the earlier changes did not reach.
    const later = decideActions(approvalPolicy, request, ["refund"]);
    expect(later.actions[0]?.approval).toEqual(expected.approval);
  });

  it("treats names such as __proto__ and constructor as plain names", () => {
    evaluations.count = 0;
    const result = decideActions(policy, request, ["__proto__", "constructor", "__proto__"]);
    expect(evaluations.count).toBe(2);
    expect(result.actions.map((entry) => [entry.action, entry.reason])).toEqual([
      ["__proto__", "unknown_permission"],
      ["constructor", "unknown_permission"],
      ["__proto__", "unknown_permission"],
    ]);
  });
});
