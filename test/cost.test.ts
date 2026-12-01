import { describe, expect, it, vi } from "vitest";

import {
  canonicalJson,
  compilePolicy,
  decide,
  decideActions,
  defineCatalog,
  PermitkitError,
  scopeFilter,
} from "../src/index.js";
import { accessRequest, everywhere, human, role } from "../src/testing/index.js";
import { policy } from "./fixtures.js";
import { expectedRuntime } from "./runtime.js";

/**
 * A swapped typed array or boxed string has one own key per element. The slot checks must
 * refuse it before its keys are listed, on both paths. Listing 1e7 keys took seconds and about
 * 2 GB.
 */
const size = 10_000_000;
const budgetMs = 250;

const huge: [string, () => object][] = [
  ["typed array", () => Object.setPrototypeOf(new Uint8Array(size), Object.prototype)],
  ["boxed string", () => Object.setPrototypeOf(Object("x".repeat(size)), Object.prototype)],
];

/** CPU time, not wall time: other test runs on the same machine must not fail a budget. */
function timed(run: () => unknown): { result: unknown; ms: number } {
  const start = process.cpuUsage();
  const result = run();
  const used = process.cpuUsage(start);
  return { result, ms: (used.user + used.system) / 1000 };
}

function codeOf(run: () => unknown): unknown {
  try {
    run();
    return "ok";
  } catch (error) {
    return error instanceof PermitkitError ? error.code : "raw error";
  }
}

/** A request from JSON text with 19 x 1,000 copies of `item` in its properties. */
function jsonRequestWith(item: () => unknown): unknown {
  const lead = human("u-lead", role("lead", everywhere));
  const request = accessRequest(lead, "ticket:read", { properties: { queue: "a" } });
  const blob = Array.from({ length: 19 }, () => Array.from({ length: 1000 }, item));
  return JSON.parse(
    JSON.stringify({
      ...request,
      resource: { ...request.resource, properties: { queue: "a", blob } },
    }),
  );
}

interface PathApi {
  readonly runtime: string;
  readonly decide: (input: unknown) => string;
  readonly canonicalJson: (input: unknown) => number;
}

/**
 * A fresh copy of src on the given path. src/plain.ts picks its path when it loads, so the
 * portable copy loads while process.getBuiltinModule is hidden, as in test/setup.
 */
async function loadPath(path: "node" | "portable"): Promise<PathApi> {
  const descriptor = Object.getOwnPropertyDescriptor(process, "getBuiltinModule");
  if (descriptor === undefined) throw new Error("process.getBuiltinModule is missing");
  vi.resetModules();
  if (path === "portable") Reflect.deleteProperty(process, "getBuiltinModule");
  try {
    const api = await import("../src/index.js");
    const plain = await import("../src/plain.js");
    const catalog = api.defineCatalog({ ticket: { actions: ["read"], scopes: ["queue"] } });
    const compiled = api.compilePolicy(catalog, {
      schema: 2,
      version: "cost",
      roles: {
        lead: {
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
    return {
      runtime: plain.plainDataRuntime,
      decide: (input) => api.decide(compiled, input).reason,
      canonicalJson: (input) => api.canonicalJson(input).length,
    };
  } finally {
    Object.defineProperty(process, "getBuiltinModule", descriptor);
  }
}

describe(`many small plain JSON objects (${expectedRuntime} project)`, () => {
  /**
   * The portable path must cost about what the Node path costs, measured in the same run, so
   * that load on the machine changes both sides. With brand checks that throw for a plain object,
   * decide() with 19,000 {} took about 1.8 s of CPU on the portable path against 13 ms on Node
   * (5b09c79). One throw per object still gave about 180 ms for decide() and 870 ms against
   * 80 ms for canonicalJson. Without throws, the portable path costs less than the Node path.
   */
  const ratio = 2;
  const slackMs = 10;
  const rounds = 5;
  const lengthRequest = jsonRequestWith(() => ({ length: 0 }));
  const emptyRequest = jsonRequestWith(() => ({}));
  const emptyObjects: unknown = JSON.parse(
    JSON.stringify(Array.from({ length: 200 }, () => Array.from({ length: 1000 }, () => ({})))),
  );
  const cases: [string, (api: PathApi) => unknown, unknown][] = [
    ["decide(), 19,000 {length: 0}", (api) => api.decide(lengthRequest), "invalid_request"],
    ["decide(), 19,000 {}", (api) => api.decide(emptyRequest), "invalid_request"],
    ["canonicalJson, 200,000 {}", (api) => api.canonicalJson(emptyObjects), 600_401],
  ];

  it("cost at most twice the Node path on the portable path", { timeout: 120_000 }, async () => {
    const node = await loadPath("node");
    const portable = await loadPath("portable");
    expect([node.runtime, portable.runtime]).toEqual(["node", "portable"]);
    for (const [label, run, expected] of cases) {
      expect({ label, node: run(node), portable: run(portable) }).toEqual({
        label,
        node: expected,
        portable: expected,
      });
      // The lowest of several runs is the one least disturbed by load. The paths alternate, so
      // that a burst of load hits both.
      let nodeMs = Infinity;
      let portableMs = Infinity;
      for (let round = 0; round < rounds; round += 1) {
        nodeMs = Math.min(nodeMs, timed(() => run(node)).ms);
        portableMs = Math.min(portableMs, timed(() => run(portable)).ms);
      }
      const limitMs = ratio * nodeMs + slackMs;
      // Soft, so that a failure reports every case.
      expect
        .soft(
          portableMs,
          `${label}: portable ${portableMs.toFixed(1)} ms, Node ${nodeMs.toFixed(1)} ms of CPU`,
        )
        .toBeLessThanOrEqual(limitMs);
    }
  });
});

describe(`huge built-ins with a swapped prototype (${expectedRuntime} path)`, () => {
  const lead = human("u-lead", role("lead", everywhere));

  it("deny in decide() without listing their keys", () => {
    for (const [label, make] of huge) {
      const blob = make();
      const request = accessRequest(lead, "ticket:read", {
        properties: { queue: "a", blob } as never,
      });
      const { result, ms } = timed(() => decide(policy, request).reason);
      expect({ label, result, fast: ms < budgetMs }).toEqual({
        label,
        result: "invalid_request",
        fast: true,
      });
    }
  });

  it("are refused by canonicalJson without listing their keys", () => {
    for (const [label, make] of huge) {
      const blob = make();
      const { result, ms } = timed(() => codeOf(() => canonicalJson({ blob })));
      expect({ label, result, fast: ms < budgetMs }).toEqual({
        label,
        result: "not_canonical",
        fast: true,
      });
    }
  });
});

// The timing loop takes several seconds under load; the default 5 s timeout is too short.
describe("decideActions against one decide() per action", { timeout: 120_000 }, () => {
  /**
   * A list of allowed tools for a user is one decision per tool. decide() copies, validates and
   * hashes the request each time; decideActions() copies and validates it once and hashes it
   * never. The budget is a ratio of the two, measured in the same run, so that load on the
   * machine changes both sides. Measured on 2026-11-30 at load 600: 0.07 ms against 1.8 ms
   * (ratio 0.04), so the budget of 0.25 leaves a margin of about six.
   */
  const actions = Array.from({ length: 30 }, (_, index) => `a${String(index).padStart(2, "0")}`);
  const toolCatalog = defineCatalog({
    tool: { actions, scopes: ["workspace"], limits: ["amount"] },
  });
  const all = { kind: "all" } as const;
  const unlimited = { kind: "unlimited" } as const;
  const toolPolicy = compilePolicy(toolCatalog, {
    schema: 2,
    version: "tools",
    roles: {
      member: {
        grants: [
          {
            id: "member-tools",
            permissions: actions.slice(0, 20).map((name) => `tool:${name}`),
            scope: { kind: "match", properties: { workspace: ["w1", "w2"] } },
            limits: unlimited,
          },
        ],
      },
      admin: {
        grants: [
          {
            id: "admin-tools",
            permissions: actions.map((name) => `tool:${name}`),
            scope: all,
            limits: { kind: "range", properties: { amount: { min: null, max: 1000 } } },
          },
        ],
      },
      viewer: { grants: [] },
    },
    denies: [
      {
        id: "no-agent-a29",
        permissions: ["tool:a29"],
        subjectTypes: ["agent"],
        scope: all,
      },
    ],
    approvalRules: [
      {
        id: "a28-dual",
        permissions: ["tool:a28"],
        when: { kind: "always" },
        approvers: 2,
        eligibleApprovers: { kind: "permission" },
        expiresInSeconds: 3600,
        requireProof: false,
      },
    ],
    separationOfDuties: {
      requesterNeverApprovesSameType: false,
      exclusiveRequestAndApproveRoles: false,
    },
  });
  /** A member who is also admin, through an agent whose grant covers half of the tools. */
  const request = {
    subject: {
      type: "human",
      id: "u-17",
      roles: [
        { role: "member", scope: { kind: "match", properties: { workspace: ["w1"] } } },
        { role: "admin", scope: all },
        { role: "viewer", scope: all },
      ],
      act: {
        type: "agent",
        id: "assistant-1",
        grant: {
          id: "grant-1",
          principalId: "u-17",
          principalType: "human",
          agentId: "assistant-1",
          entries: [
            {
              permissions: actions.slice(0, 15).map((name) => `tool:${name}`),
              scope: all,
              limits: unlimited,
            },
            { permissions: ["tool:a28", "tool:a29"], scope: all, limits: unlimited },
          ],
          notBefore: null,
          expiresAt: "2027-01-01T00:00:00.000Z",
          revokedAt: null,
        },
        act: null,
      },
    },
    resource: { type: "tool", properties: { workspace: "w1", amount: 10 } },
    context: { now: "2026-01-15T10:00:00.000Z" },
  };
  const iterations = 20;
  const rounds = 5;
  const ratio = 0.25;

  const bulk = () => decideActions(toolPolicy, request, actions).actions.map((item) => item.reason);
  const loop = () =>
    actions.map((name) => decide(toolPolicy, { ...request, action: { name } }).reason);

  it("decides 30 actions for at most a quarter of the CPU time of 30 decide() calls", ({
    annotate,
  }) => {
    expect(bulk()).toEqual(loop());
    expect(new Set(bulk())).toEqual(
      new Set(["granted", "agent_grant_insufficient", "approval_required", "denied_by_rule"]),
    );
    // The lowest of several runs is the one least disturbed by load. The sides alternate, so
    // that a burst of load hits both.
    let bulkMs = Infinity;
    let loopMs = Infinity;
    for (let round = 0; round < rounds; round += 1) {
      bulkMs = Math.min(bulkMs, timed(() => repeat(bulk)).ms / iterations);
      loopMs = Math.min(loopMs, timed(() => repeat(loop)).ms / iterations);
    }
    const message = `30 actions: decideActions ${bulkMs.toFixed(3)} ms, 30 x decide ${loopMs.toFixed(3)} ms of CPU per call`;
    void annotate(message);
    expect({ message, cheaper: bulkMs <= ratio * loopMs }).toEqual({ message, cheaper: true });
  });

  function repeat(run: () => unknown): void {
    for (let index = 0; index < iterations; index += 1) run();
  }
});

describe(`scopeFilter on wide entries (${expectedRuntime} project)`, { timeout: 300_000 }, () => {
  /**
   * The filter must cost about what decide() costs on the same query. Both sides are measured in
   * the same run, so that load on the machine changes both. On 6f5314b, with 256 role assignments
   * and one agent grant entry:
   * - 990 properties: about 250 ms of CPU, about 100 times decide(). The bound on conditions held
   *   only for the finished filter, so three steps built about 760,000 conditions first.
   * - 990 properties with one value of 4,096 characters each: about 6.4 s, 210 times decide().
   * - 5 properties with 1,000 values of 4,096 characters each: about 15 s, 110 times decide().
   *   The work bound counted values, not characters, and V8 hashes a string of more than 16,383
   *   characters by its length only, so the entry keys of one length were compared in full.
   * Measured after the fix on a loaded machine: about 17 ms, 90 ms and 185 ms, at most 5 times
   * decide(). The limit of 20 times decide() plus 50 ms is at least 7 times each measurement, and
   * each case on 6f5314b is at least 3 times over it.
   */
  const ratio = 20;
  const slackMs = 50;
  const rounds = 3;
  const catalog = defineCatalog({
    t: { actions: ["read"], scopes: ["region", "dept"], limits: ["amount"] },
  });
  const compiled = compilePolicy(catalog, {
    schema: 2,
    version: "wide",
    roles: {
      r: {
        grants: [
          {
            id: "g",
            permissions: ["t:read"],
            scope: { kind: "all" },
            limits: { kind: "unlimited" },
          },
        ],
      },
    },
    denies: [
      { id: "d", permissions: ["t:read"], scope: { kind: "match", properties: { dept: ["x"] } } },
    ],
    approvalRules: [
      {
        id: "ap",
        permissions: ["t:read"],
        approvers: 1,
        expiresInSeconds: 3600,
        when: { kind: "threshold", properties: { amount: { gte: 100 } } },
        eligibleApprovers: { kind: "permission" },
        requireProof: false,
      },
    ],
    separationOfDuties: {
      requesterNeverApprovesSameType: false,
      exclusiveRequestAndApproveRoles: false,
    },
  });
  const roles = Array.from({ length: 256 }, (_, i) => ({
    role: "r",
    scope: { kind: "match", properties: { region: [`x${i}`], q: [`y${i}`] } },
  }));

  /** The query with one agent grant entry whose scope has the given properties. */
  function queryWith(wide: Record<string, string[]>): object {
    const grant = {
      id: "g",
      principalId: "u",
      principalType: "human",
      agentId: "ag",
      entries: [
        {
          permissions: ["t:read"],
          scope: { kind: "match", properties: wide },
          limits: { kind: "unlimited" },
        },
      ],
      notBefore: null,
      expiresAt: "2027-01-01T00:00:00Z",
      revokedAt: null,
    };
    return {
      subject: {
        type: "human",
        id: "u",
        roles,
        act: { type: "agent", id: "ag", grant, act: null },
      },
      action: { name: "read" },
      resource: { type: "t" },
      context: { now: "2026-01-15T10:00:00.000Z" },
    };
  }

  const manyProperties: Record<string, string[]> = {};
  const longValues: Record<string, string[]> = {};
  for (let i = 0; i < 990; i += 1) {
    manyProperties[`p${i}`] = ["v"];
    longValues[`p${i}`] = [String(i).padEnd(4096, "v")];
  }
  const longLists: Record<string, string[]> = {};
  for (let i = 0; i < 5; i += 1) {
    longLists[`p${i}`] = Array.from({ length: 1000 }, (_, j) => `${i}-${j}-`.padEnd(4096, "w"));
  }
  const cases: [string, Record<string, string[]>][] = [
    ["990 properties", manyProperties],
    ["990 properties of 4,096 characters", longValues],
    ["5 properties of 1,000 values of 4,096 characters", longLists],
  ];

  it.each(cases)("costs about what decide() costs: %s", (label, wide) => {
    const query = queryWith(wide);
    const request = { ...query, resource: { type: "t", id: "r1", properties: { region: "x0" } } };
    expect(scopeFilter(compiled, query).kind).toBe("per_row");
    let decideMs = Infinity;
    let filterMs = Infinity;
    for (let round = 0; round < rounds; round += 1) {
      decideMs = Math.min(decideMs, timed(() => decide(compiled, request)).ms);
      filterMs = Math.min(filterMs, timed(() => scopeFilter(compiled, query)).ms);
    }
    expect(
      filterMs,
      `${label}: scopeFilter ${filterMs.toFixed(1)} ms, decide ${decideMs.toFixed(1)} ms of CPU`,
    ).toBeLessThanOrEqual(ratio * decideMs + slackMs);
  });
});
