// Fixed inputs without list properties, and a hash of every output that permitkit gives for each:
// decide(), explain(), requestDigest(), decideActions(), scopeFilter() and toDecisionRecord().
// test/legacy-outputs/0.2.0.txt holds the hashes that release 0.2.0 (418d6fa) gave; see
// test/legacy-outputs.test.ts. The library is a parameter, so the same code ran against the build of
// 0.2.0 and runs against src. Do not change the inputs: the recorded hashes cannot be made again
// without that build.
import { createHash } from "node:crypto";

import * as fc from "fast-check";

import type * as permitkit from "../src/index.js";
import { policyInput } from "./fixtures.js";
import { requestArb } from "./request-arbitraries.js";

type Library = typeof permitkit;

const now = "2026-01-15T10:00:00.000Z";
const scopeArb = fc.oneof(
  fc.constant({ kind: "all" }),
  fc
    .record(
      {
        queue: fc.subarray(["vip", "std", "eu"], { minLength: 1 }),
        project: fc.subarray(["alpha", "beta"], { minLength: 1 }),
      },
      { requiredKeys: [] },
    )
    .filter((properties) => Object.keys(properties).length > 0)
    .map((properties) => ({ kind: "match", properties })),
);
const scalarArb = fc.oneof(
  { arbitrary: fc.constantFrom("vip", "std", "eu", "alpha", "beta"), weight: 6 },
  { arbitrary: fc.constantFrom(0, 99, 100, 250, 501), weight: 3 },
  { arbitrary: fc.constant(null), weight: 1 },
  { arbitrary: fc.boolean(), weight: 1 },
);

/** Requests on the fixture catalogue that reach every step of a decision. */
const fixtureRequestArb = fc
  .record({
    type: fc.constantFrom("human", "service"),
    roles: fc.array(
      fc.record({
        role: fc.constantFrom("support", "lead", "lead", "auditor", "approver", "ghost"),
        scope: scopeArb,
      }),
      { minLength: 1, maxLength: 3 },
    ),
    agent: fc.option(
      fc.record({
        permissions: fc.subarray(["ticket:read", "ticket:close", "ticket:refund", "report:read"], {
          minLength: 1,
        }),
        scope: scopeArb,
        max: fc.option(fc.constantFrom(100, 500), { nil: null }),
      }),
      { nil: null },
    ),
    permission: fc.constantFrom(
      "ticket:read",
      "ticket:close",
      "ticket:refund",
      "ticket:delete",
      "report:read",
      "report:export",
      "ticket:archive",
    ),
    properties: fc.option(
      fc.record(
        { queue: scalarArb, project: scalarArb, amount: scalarArb, other: scalarArb },
        { requiredKeys: [] },
      ),
      { nil: undefined },
    ),
    pin: fc.constantFrom(undefined, undefined, undefined, "2026-01-01.1", "other"),
  })
  .map(({ type, roles, agent, permission, properties, pin }) => {
    const [resourceType = "", action = ""] = permission.split(":");
    const subject = {
      type,
      id: "u-1",
      roles,
      act:
        agent === null
          ? null
          : {
              type: "agent",
              id: "bot",
              grant: {
                id: "grant-1",
                principalId: "u-1",
                principalType: type,
                agentId: "bot",
                entries: [
                  {
                    permissions: agent.permissions,
                    scope: agent.scope,
                    limits:
                      agent.max === null
                        ? { kind: "unlimited" }
                        : { kind: "range", properties: { amount: { min: null, max: agent.max } } },
                  },
                ],
                notBefore: null,
                expiresAt: "2027-01-01T00:00:00.000Z",
                revokedAt: null,
              },
              act: null,
            },
    };
    return {
      subject,
      action: { name: action },
      resource: {
        type: resourceType,
        id: "t-1",
        ...(properties === undefined ? {} : { properties }),
      },
      context: { now, ...(pin === undefined ? {} : { policyVersion: pin }) },
    };
  });

const hash = (value: unknown): string =>
  createHash("sha256")
    .update(JSON.stringify(value) ?? "undefined")
    .digest("hex")
    .slice(0, 16);

function attempt(run: () => unknown): unknown {
  try {
    return run();
  } catch (error) {
    return { threw: (error as { code?: unknown }).code ?? String(error) };
  }
}

/** One line per input: the hash of each output, in a fixed order. */
export function legacyLines(library: Library): string[] {
  const catalog = library.defineCatalog({
    ticket: {
      actions: ["read", "close", "refund", "delete"],
      scopes: ["queue", "project"],
      limits: ["amount"],
    },
    report: { actions: ["read", "export"], scopes: ["project"] },
  });
  const policy = library.compilePolicy(catalog, policyInput);
  const inputs = [
    ...fc.sample(fixtureRequestArb, { seed: 418, numRuns: 400 }),
    ...fc.sample(requestArb, { seed: 418, numRuns: 200 }),
  ];
  const lines = [`catalog ${catalog.digest} policy ${policy.digest}`];
  for (const [index, input] of inputs.entries()) {
    const request = input as { action?: unknown; resource?: { type?: unknown } };
    const { action: _action, ...withoutAction } = request;
    const query = { ...request, resource: { type: request.resource?.type } };
    const decision = library.decide(policy, input);
    const outputs = [
      decision,
      library.explain(policy, input),
      attempt(() => library.requestDigest(policy, input)),
      library.decideActions(policy, withoutAction),
      library.scopeFilter(policy, query),
      attempt(() => library.toDecisionRecord(input, decision)),
    ];
    lines.push(`${index} ${decision.reason} ${outputs.map(hash).join(" ")}`);
  }
  return lines;
}
