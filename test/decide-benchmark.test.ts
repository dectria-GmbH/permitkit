// CPU cost of decide() with and without the request digest, with budgets that fail in CI. The
// "portable" vitest project loads src without node:util, as in a runtime such as workerd without
// nodejs_compat; the "node" project measures the Node path. Only decide() runs in the measured
// loop. The harness reads CPU time with process.cpuUsage, which the measured code never calls.
import { describe, expect, it } from "vitest";

import { compilePolicy, decide, defineCatalog, plainDataRuntime } from "../src/index.js";
import { expectedRuntime } from "./runtime.js";

/** One role with a scoped assignment, a deny rule, an approval rule, and an agent with a grant. */
const catalog = defineCatalog({
  ticket: {
    actions: ["read", "close", "refund"],
    scopes: ["queue", "project"],
    limits: ["amount"],
  },
  report: { actions: ["read", "export"], scopes: ["project"] },
});

const policy = compilePolicy(catalog, {
  schema: 2,
  version: "benchmark",
  roles: {
    member: {
      grants: [
        {
          id: "member-read",
          permissions: ["ticket:read", "report:read"],
          scope: { kind: "all" },
          limits: { kind: "unlimited" },
        },
        {
          id: "member-work",
          permissions: ["ticket:close", "ticket:refund"],
          scope: { kind: "match", properties: { queue: ["a", "b"] } },
          limits: { kind: "range", properties: { amount: { min: null, max: 500 } } },
        },
      ],
    },
    lead: {
      grants: [
        {
          id: "lead-all",
          permissions: ["ticket:read", "ticket:close", "ticket:refund", "report:export"],
          scope: { kind: "all" },
          limits: { kind: "unlimited" },
        },
      ],
    },
  },
  denies: [
    {
      id: "no-agent-export",
      permissions: ["report:export"],
      subjectTypes: ["agent"],
      scope: { kind: "all" },
    },
  ],
  approvalRules: [
    {
      id: "refund-dual",
      permissions: ["ticket:refund"],
      when: { kind: "threshold", properties: { amount: { gte: 100 } } },
      approvers: 2,
      eligibleApprovers: { kind: "permission" },
      expiresInSeconds: 86400,
      requireProof: false,
    },
  ],
  separationOfDuties: {
    requesterNeverApprovesSameType: false,
    exclusiveRequestAndApproveRoles: false,
  },
});

/** A person's token acts as an agent with a narrowed grant and reads a ticket: an allow. */
const request = {
  subject: {
    type: "human",
    id: "u-17",
    roles: [{ role: "member", scope: { kind: "match", properties: { project: ["alpha"] } } }],
    act: {
      type: "agent",
      id: "token-9",
      grant: {
        id: "grant-9",
        principalId: "u-17",
        principalType: "human",
        agentId: "token-9",
        entries: [
          {
            permissions: ["ticket:read", "report:read"],
            scope: { kind: "all" },
            limits: { kind: "unlimited" },
          },
          {
            permissions: ["ticket:close"],
            scope: { kind: "match", properties: { queue: ["a"] } },
            limits: { kind: "unlimited" },
          },
        ],
        notBefore: null,
        expiresAt: "2027-01-01T00:00:00Z",
        revokedAt: null,
      },
      act: null,
    },
  },
  action: { name: "read" },
  resource: { type: "ticket", id: "t-4711", properties: { queue: "a", project: "alpha" } },
  context: { now: "2026-11-30T10:00:00Z" },
};

/**
 * Budgets, in microseconds of CPU per decide() (the lowest of all rounds). Measured in this test
 * on an Apple M2 at load 8 to 11 (2026-11-30, five runs): 44.7 to 45.5 with the digest and 23.4
 * to 24.4 without it on the portable path, 50.7 to 52.0 and 26.8 to 27.4 on the Node path, ratio
 * 0.52 to 0.54. With the opt-out turned off in decide(), the ratio was 0.97 and 1.00.
 * - Without the digest, a decision costs at most 80 % of one with it. If the opt-out computed the
 *   digest again, the ratio would be about 1. Both sides run in the same rounds, alternating, so
 *   load on the machine changes both.
 * - The absolute bounds are about eight times the values measured here, so about three times
 *   what a CI runner that is 2.5 times slower would measure (an estimate, not measured). They
 *   catch only a large regression of either side.
 */
const ratioBudget = 0.8;
const withDigestBudgetUs = 400;
const withoutDigestBudgetUs = 200;
const batch = 400;
const rounds = 15;
const warmUpRounds = 5;

/** Mean CPU time per call over one batch, in microseconds. */
function cpuPerCall(run: () => unknown): number {
  const start = process.cpuUsage();
  for (let index = 0; index < batch; index += 1) run();
  const used = process.cpuUsage(start);
  return (used.user + used.system) / batch;
}

describe(`decide() cost on the ${expectedRuntime} path`, () => {
  it("stays in budget, and the opt-out saves most of it", { timeout: 60_000 }, () => {
    expect(plainDataRuntime).toBe(expectedRuntime);
    expect(decide(policy, request)).toMatchObject({ reason: "granted" });
    expect(decide(policy, request, { requestDigest: false })).toMatchObject({ reason: "granted" });

    const withDigest = () => decide(policy, request);
    const withoutDigest = () => decide(policy, request, { requestDigest: false });
    for (let round = 0; round < warmUpRounds; round += 1) {
      cpuPerCall(withDigest);
      cpuPerCall(withoutDigest);
    }
    // The lowest of several rounds is the one least disturbed by load.
    let withUs = Infinity;
    let withoutUs = Infinity;
    for (let round = 0; round < rounds; round += 1) {
      withUs = Math.min(withUs, cpuPerCall(withDigest));
      withoutUs = Math.min(withoutUs, cpuPerCall(withoutDigest));
    }
    const summary =
      `${expectedRuntime} path: ${withUs.toFixed(1)} us with the digest, ` +
      `${withoutUs.toFixed(1)} us without (ratio ${(withoutUs / withUs).toFixed(2)})`;
    // vitest shows this line for a failed run, and with --silent=false (pnpm bench).
    // oxlint-disable-next-line eslint/no-console
    console.info(`decide() CPU per call, ${summary}`);
    // Soft, so that a failure reports every budget.
    expect.soft(withoutUs, summary).toBeLessThanOrEqual(ratioBudget * withUs);
    expect.soft(withUs, summary).toBeLessThanOrEqual(withDigestBudgetUs);
    expect.soft(withoutUs, summary).toBeLessThanOrEqual(withoutDigestBudgetUs);
  });
});
