import { createHash } from "node:crypto";
import { describe, expect, it, vi } from "vitest";

import {
  canonicalJson,
  compilePolicy,
  type CompiledPolicy,
  type PropertyValue,
  decide,
  decideActions,
  decideAndRecord,
  digest,
  evaluate,
  evaluateApprovals,
  explain,
  parseRequest,
  reevaluate,
  requestDigest,
  toDecisionRecord,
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
  return { result, ms: elapsedCpuMs(start) };
}

function elapsedCpuMs(start: NodeJS.CpuUsage): number {
  const used = process.cpuUsage(start);
  return (used.user + used.system) / 1000;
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

/** A catalogue with one scope `p` and one limit `n`. */
function limitCatalog() {
  return defineCatalog({ t: { actions: ["read"], scopes: ["p"], limits: ["n"] } });
}

/** A fixed shuffle, so that every run sorts the same order. */
function shuffled<T>(list: readonly T[]): T[] {
  const copy = [...list];
  let state = 7;
  for (let i = copy.length - 1; i > 0; i -= 1) {
    state = (Math.imul(state, 1_103_515_245) + 12_345) >>> 0;
    const j = Math.floor((state / 4_294_967_296) * (i + 1));
    [copy[i], copy[j]] = [copy[j] as T, copy[i] as T];
  }
  return copy;
}

/** A query for one subject with the given role assignments and no agent grant. */
function assigned(assignments: object[]): object {
  return {
    subject: { type: "human", id: "u", roles: assignments, act: null },
    action: { name: "read" },
    resource: { type: "t" },
    context: { now: "2026-01-15T10:00:00.000Z" },
  };
}

/** Assignments that each scope 10 values of 4,096 characters of the list property. */
function overlapQuery(count: number): object {
  return assigned(
    Array.from({ length: count }, (_, i) => ({
      role: "r",
      scope: {
        kind: "match",
        properties: {
          aud: Array.from({ length: 10 }, (_value, j) => `${i}-${j}-`.padEnd(4096, "v")),
        },
      },
    })),
  );
}

describe(`scopeFilter on wide entries (${expectedRuntime} project)`, { timeout: 300_000 }, () => {
  /**
   * The filter must cost about what decide() costs on the same query: at most 20 times decide()
   * on one covered resource plus 50 ms of CPU. Both sides are measured in the same run, so that
   * load on the machine changes both. Each case is an input that is legal for the validators and
   * makes one step of scopeFilter() as expensive as it can be:
   * - 256 role assignments and one agent grant entry with 990 properties: every step combines
   *   entries with many conditions, so the bound on conditions must hold while the filter is
   *   built, not only for the finished filter.
   * - The same with one value of 4,096 characters per property, and with 5 properties of 1,000
   *   such values: the work bound must count characters, not only values. V8 hashes a string of
   *   more than 16,383 characters by its length only, so entry keys of one length compare in full.
   * - 256 assignments that each scope two short values, under a grant scope of 12 values of 4,096
   *   characters. All 256 entry keys share about 49,000 characters and have one length; the key
   *   trie keeps the lookups short. The result is `any`, which the cases above never reach.
   * - Roles with thousands of grants that apply but add no condition, and grants that list only
   *   other permissions: every grant visit and every permission compared is charged.
   * - 256 assignments of a role with 5,000 grants that each have a limit. A resource without
   *   properties meets no limit, so a check of the whole query against such a resource would
   *   visit every grant of every assignment; only checks that read no grant may run uncharged.
   * - One assignment that scopes 1,000 values of 4,096 two-byte characters with a common prefix
   *   of 4,086 characters, in random order, under 40 grants with limits. Each comparison reads
   *   about 8 KB, so each list must be sorted once and charged per comparison, not once per entry.
   *   With 300 such values, the sort fits in the work bound and the entries use the rest of it:
   *   the most expensive list length that we found.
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

  interface Case {
    label: string;
    policy: CompiledPolicy;
    query: object;
    kind: string;
    /** The properties of the resource that decide() is timed on. */
    resource: Record<string, PropertyValue>;
  }

  const wideCases: Case[] = (
    [
      ["990 properties", manyProperties],
      ["990 properties of 4,096 characters", longValues],
      ["5 properties of 1,000 values of 4,096 characters", longLists],
    ] as const
  ).map(([label, wide]) => ({
    label,
    policy: compiled,
    query: queryWith(wide),
    kind: "per_row",
    resource: { region: "x0" },
  }));

  const noSeparation = {
    requesterNeverApprovesSameType: false,
    exclusiveRequestAndApproveRoles: false,
  };
  const everywhereGrant = {
    permissions: ["t:read"],
    scope: { kind: "all" as const },
    limits: { kind: "unlimited" as const },
  };

  /** Short entries under a grant scope with long values: only the key trie keeps this cheap. */
  function trieCase(): Case {
    const longScope = Array.from({ length: 12 }, (_, i) => String(i).padEnd(4096, "L"));
    const built = compilePolicy(
      defineCatalog({ t: { actions: ["read"], scopes: ["p", "q", "r"] } }),
      {
        schema: 2,
        version: "trie",
        roles: {
          r: {
            grants: [
              {
                ...everywhereGrant,
                id: "g",
                scope: { kind: "match", properties: { p: longScope } },
              },
            ],
          },
        },
        denies: [],
        approvalRules: [],
        separationOfDuties: noSeparation,
      },
    );
    const assignments = Array.from({ length: 256 }, (_, i) => ({
      role: "r",
      scope: {
        kind: "match",
        properties: {
          q: [`x${String(i).padStart(3, "0")}`],
          r: [`y${String(i).padStart(3, "0")}`],
        },
      },
    }));
    return {
      label: "256 entries that share 49,000 characters of key",
      policy: built,
      query: assigned(assignments),
      kind: "any",
      resource: { p: longScope[0] ?? "", q: "x000", r: "y000" },
    };
  }

  /**
   * Roles with many grants. With `otherActions` 0, every grant lists the queried permission and
   * adds no condition. Otherwise the first grant of each role covers the query and the others
   * list `otherActions` other permissions.
   */
  function grantScanCase(
    label: string,
    roleCount: number,
    grantCount: number,
    otherActions: number,
  ): Case {
    const actions = ["read", ...Array.from({ length: otherActions }, (_, i) => `a${i}`)];
    const others = actions.slice(1).map((action) => `t:${action}`);
    const grantsOf = (index: number) =>
      Array.from({ length: grantCount }, (_, i) => ({
        ...everywhereGrant,
        id: `g${index}-${i}`,
        permissions: i === 0 || others.length === 0 ? ["t:read"] : others,
      }));
    const byName = Object.fromEntries(
      Array.from({ length: roleCount }, (_, index) => [`r${index}`, { grants: grantsOf(index) }]),
    );
    const built = compilePolicy(defineCatalog({ t: { actions, scopes: ["region"] } }), {
      schema: 2,
      version: "scan",
      roles: byName,
      denies: [],
      approvalRules: [],
      separationOfDuties: noSeparation,
    });
    const assignments = Array.from({ length: 256 }, (_, i) => ({
      role: `r${i % roleCount}`,
      scope: { kind: "all" },
    }));
    return {
      label,
      policy: built,
      query: assigned(assignments),
      kind: "per_row",
      resource: { region: "x" },
    };
  }

  /** A role whose grants each give one entry with a limit on `n` from its own minimum. */
  function limitedGrants(count: number, minimumOf: (index: number) => number): object {
    return {
      grants: Array.from({ length: count }, (_, i) => ({
        ...everywhereGrant,
        id: `g${i}`,
        limits: { kind: "range", properties: { n: { min: minimumOf(i), max: null } } },
      })),
    };
  }

  function limitFirstCase(): Case {
    const built = compilePolicy(limitCatalog(), {
      schema: 2,
      version: "limits",
      roles: { r: limitedGrants(5000, () => 0) },
      denies: [],
      approvalRules: [],
      separationOfDuties: noSeparation,
    });
    const assignments = Array.from({ length: 256 }, () => ({ role: "r", scope: { kind: "all" } }));
    return {
      label: "256 assignments of 5,000 grants with a limit",
      policy: built,
      query: assigned(assignments),
      kind: "per_row",
      resource: { n: 5 },
    };
  }

  function sharedPrefixCase(count: number, kind: string): Case {
    const prefix = "\u4e00".repeat(4086);
    const values = shuffled(
      Array.from({ length: count }, (_, i) => `${prefix}${String(i).padStart(10, "0")}`),
    );
    const built = compilePolicy(limitCatalog(), {
      schema: 2,
      version: "sort",
      roles: { r: limitedGrants(40, (i) => i) },
      denies: [],
      approvalRules: [],
      separationOfDuties: noSeparation,
    });
    return {
      label: `${count.toLocaleString("en")} two-byte values of 4,096 characters with a common prefix`,
      policy: built,
      query: assigned([{ role: "r", scope: { kind: "match", properties: { p: values } } }]),
      kind,
      resource: { p: values[0] ?? "", n: 1000 },
    };
  }

  /**
   * Deny rules that apply to the subject, each with many one-value properties. Their escapes are
   * built before the grants are read, and a list of one value needs no sort. The deterministic
   * test "charges the escapes of deny rules to the work bound" enforces that each condition is
   * charged for its own build. The two 240-rule cases only guard CPU time. With a grant the
   * filter needs one entry per escape and is `per_row`; without one it is `none`.
   */
  function denyManyCase(withGrant: boolean): Case {
    const names = Array.from({ length: 990 }, (_, i) => `d${i}`);
    const scope = {
      kind: "match" as const,
      properties: Object.fromEntries(names.map((n) => [n, ["z"]])),
    };
    const built = compilePolicy(defineCatalog({ t: { actions: ["read"], scopes: names } }), {
      schema: 2,
      version: "deny-many",
      roles: { r: { grants: [{ ...everywhereGrant, id: "g" }] }, s: { grants: [] } },
      denies: Array.from({ length: 240 }, (_, i) => ({
        id: `d${i}`,
        permissions: ["t:read"],
        scope,
      })),
      approvalRules: [],
      separationOfDuties: noSeparation,
    });
    return {
      label: `240 deny rules of 990 one-value properties, ${withGrant ? "with" : "without"} a grant`,
      policy: built,
      query: assigned([{ role: withGrant ? "r" : "s", scope: { kind: "all" } }]),
      kind: withGrant ? "per_row" : "none",
      resource: { d0: "a" },
    };
  }

  /** A catalogue with one list property `aud`, one scope `team` and one limit `n`. */
  const listCatalog = defineCatalog({
    t: { actions: ["read"], scopes: ["team"], listScopes: ["aud"], limits: ["n"] },
  });

  function listPolicy(grantScope: object): CompiledPolicy {
    return compilePolicy(listCatalog, {
      schema: 2,
      version: "lists",
      roles: { r: { grants: [{ ...everywhereGrant, id: "g", scope: grantScope }] } },
      denies: [],
      approvalRules: [],
      separationOfDuties: noSeparation,
    });
  }

  /**
   * Many role assignments that each scope other values of the list property: the entries differ
   * only in the values of one `overlaps` condition and merge into one entry with the union. The
   * request bound of 20,000 values caps the shape: 256 assignments of 70 short values, or 18
   * assignments of 1,000 values of 4,096 characters. Both are over the work bound. Each merge is
   * charged for the union so far, so the work grows with the square of the count: 100 assignments
   * of 20 values give `any` with one merged entry of 2,000 values.
   */
  function listMergeCase(count: number, width: number, length: number, kind: string): Case {
    const scoped = Array.from({ length: count }, (_, i) => ({
      role: "r",
      scope: {
        kind: "match",
        properties: {
          aud: Array.from({ length: width }, (_value, j) => `${i}-${j}-`.padEnd(length, "m")),
        },
      },
    }));
    return {
      label: `${count} assignments of ${width.toLocaleString("en")} list values of ${length.toLocaleString("en")} characters`,
      policy: listPolicy({ kind: "all" }),
      query: assigned(scoped),
      kind,
      resource: { aud: ["0-0-".padEnd(length, "m")] },
    };
  }

  /**
   * Grant, assignment and agent grant scopes on the same list property, each with 1,000 values.
   * The lists share 999 values and differ in one, so no list is a subset of another: every entry
   * keeps three `overlaps` conditions, and each subset test reads a whole list.
   */
  function threeOverlapsCase(assignments: number, length: number, kind: string): Case {
    const shared = Array.from({ length: 999 }, (_, j) => `${j}-`.padEnd(length, "s"));
    const own = (tag: string) => [...shared, tag.padEnd(length, "o")];
    const grant = {
      id: "gr",
      principalId: "u",
      principalType: "human",
      agentId: "ag",
      entries: [
        {
          permissions: ["t:read"],
          scope: { kind: "match", properties: { aud: own("agent") } },
          limits: { kind: "unlimited" },
        },
      ],
      notBefore: null,
      expiresAt: "2027-01-01T00:00:00Z",
      revokedAt: null,
    };
    const scoped = Array.from({ length: assignments }, () => ({
      role: "r",
      scope: { kind: "match", properties: { aud: own("assignment") } },
    }));
    const query = assigned(scoped) as { subject: Record<string, unknown> };
    return {
      label: `three overlaps of 1,000 values of ${length.toLocaleString("en")} characters, ${assignments} assignments`,
      policy: listPolicy({ kind: "match", properties: { aud: own("grant") } }),
      query: {
        ...query,
        subject: { ...query.subject, act: { type: "agent", id: "ag", grant, act: null } },
      },
      kind,
      resource: { aud: [shared[0] ?? ""] },
    };
  }

  /** Deny rules that each match 1,000 values of 8 characters of the list property. */
  function listDenyPolicy(count: number): CompiledPolicy {
    return compilePolicy(listCatalog, {
      schema: 2,
      version: "list-denies",
      roles: { r: { grants: [{ ...everywhereGrant, id: "g" }] } },
      denies: Array.from({ length: count }, (_, i) => ({
        id: `d${i}`,
        permissions: ["t:read"],
        scope: {
          kind: "match" as const,
          properties: {
            aud: Array.from({ length: 1000 }, (_value, j) => `${i}-${j}-`.padEnd(8, "v")),
          },
        },
      })),
      approvalRules: [],
      separationOfDuties: noSeparation,
    });
  }

  /**
   * 200 deny rules like those of denyManyCase, each with an exempt role that the subject holds in
   * 255 assignments. Each rule then has 990 escapes and 255 exempt covers as ways out. The deny
   * pass charges about 448,000 units, so without a grant it runs to its end below the bound of
   * 500,000. With `long`, each exempt assignment scopes 70 values of 4,096 characters with a
   * common prefix, near the request bound of 20,000 nodes: the cover of each assignment must be
   * built and sorted once per call, not once per rule.
   */
  function denyExemptCase(withGrant: boolean, long: boolean): Case {
    const names = Array.from({ length: 990 }, (_, i) => `d${i}`);
    const scope = {
      kind: "match" as const,
      properties: Object.fromEntries(names.map((n) => [n, ["z"]])),
    };
    const built = compilePolicy(defineCatalog({ t: { actions: ["read"], scopes: names } }), {
      schema: 2,
      version: "deny-exempt",
      roles: {
        r: { grants: [{ ...everywhereGrant, id: "g" }] },
        s: { grants: [] },
        e: { grants: [] },
      },
      denies: Array.from({ length: 200 }, (_, i) => ({
        id: `d${i}`,
        permissions: ["t:read"],
        exemptRoles: ["e"],
        scope,
      })),
      approvalRules: [],
      separationOfDuties: noSeparation,
    });
    const prefix = "\u4e00".repeat(4080);
    const valuesOf = (i: number): string[] =>
      long
        ? shuffled(Array.from({ length: 70 }, (_, j) => `${prefix}${i}-${j}`.padEnd(4096, "v")))
        : [`v${i}`];
    const exempt = Array.from({ length: 255 }, (_, i) => ({
      role: "e",
      scope: { kind: "match", properties: { [`d${i % 990}`]: valuesOf(i) } },
    }));
    return {
      label: `200 deny rules with an exempt role in 255 assignments${long ? " of 70 long values" : ""}, ${withGrant ? "with" : "without"} a grant`,
      policy: built,
      query: assigned([{ role: withGrant ? "r" : "s", scope: { kind: "all" } }, ...exempt]),
      kind: withGrant ? "per_row" : "none",
      resource: { d0: "a" },
    };
  }

  /**
   * Deny rules on the scalar property `team`, each with an exempt role that the subject holds in
   * 255 assignments on the list property `aud`. Each exempt cover is an `overlaps` condition. The
   * covers differ only in their values, so they merge into one entry, and each merge is charged
   * for the union so far. With 70 values of 4,096 characters per assignment, the request is near
   * its bound of 20,000 values.
   */
  function denyExemptListCase(rules: number, width: number, length: number, kind: string): Case {
    const built = compilePolicy(listCatalog, {
      schema: 2,
      version: "deny-exempt-list",
      roles: { r: { grants: [{ ...everywhereGrant, id: "g" }] }, e: { grants: [] } },
      denies: Array.from({ length: rules }, (_, i) => ({
        id: `d${i}`,
        permissions: ["t:read"],
        exemptRoles: ["e"],
        scope: { kind: "match" as const, properties: { team: ["z"] } },
      })),
      approvalRules: [],
      separationOfDuties: noSeparation,
    });
    const valuesOf = (i: number): string[] =>
      Array.from({ length: width }, (_, j) => `${i}-${j}-`.padEnd(length, "v"));
    const exempt = Array.from({ length: 255 }, (_, i) => ({
      role: "e",
      scope: { kind: "match", properties: { aud: valuesOf(i) } },
    }));
    return {
      label: `${rules} deny rules with an exempt role in 255 assignments of ${width} list values of ${length.toLocaleString("en")} characters`,
      policy: built,
      query: assigned([{ role: "r", scope: { kind: "all" } }, ...exempt]),
      kind,
      resource: { team: "z", aud: [valuesOf(254)[0] ?? ""] },
    };
  }

  const cases: Case[] = [
    ...wideCases,
    denyManyCase(true),
    denyManyCase(false),
    denyExemptCase(false, false),
    denyExemptCase(true, true),
    trieCase(),
    grantScanCase("4 roles of 5,000 grants without conditions", 4, 5000, 0),
    grantScanCase("1,700 grants that list 135 other permissions", 1, 1700, 135),
    limitFirstCase(),
    sharedPrefixCase(1000, "per_row"),
    sharedPrefixCase(300, "per_row"),
    // Budget guards: the list rows check CPU time against decide(), not one code path. Turning
    // off one charge or branch does not move them. Only the 256 x 70 and 18 x 1,000 rows change
    // kind when the charge for list values is turned off.
    listMergeCase(100, 20, 16, "any"),
    listMergeCase(256, 70, 16, "per_row"),
    listMergeCase(18, 1000, 4096, "per_row"),
    threeOverlapsCase(1, 60, "any"),
    threeOverlapsCase(8, 60, "any"),
    threeOverlapsCase(4, 4096, "per_row"),
    denyExemptListCase(1, 1, 8, "any"),
    denyExemptListCase(200, 70, 4096, "per_row"),
  ];

  it("charges the escapes of deny rules to the work bound", () => {
    const names = Array.from({ length: 990 }, (_, i) => `d${i}`);
    const properties = Object.fromEntries(names.map((n) => [n, ["z"]]));
    const built = compilePolicy(
      defineCatalog({ t: { actions: ["read", "edit"], scopes: names } }),
      {
        schema: 2,
        version: "deny-charge",
        roles: {
          s: {
            grants: Array.from({ length: 3000 }, (_, i) => ({
              ...everywhereGrant,
              id: `g${i}`,
              permissions: ["t:edit"],
            })),
          },
        },
        denies: Array.from({ length: 150 }, (_, i) => ({
          id: `d${i}`,
          permissions: ["t:read"],
          scope: { kind: "match" as const, properties },
        })),
        approvalRules: [],
        separationOfDuties: noSeparation,
      },
    );
    const withAssignments = (count: number) =>
      scopeFilter(
        built,
        assigned(Array.from({ length: count }, () => ({ role: "s", scope: { kind: "all" } }))),
      );
    // Each assignment visits 3,000 grants (6,000 units) and the escapes add about 297,000 once.
    // The filter turns per_row at 34 assignments, so 12 and 60 are 2.8x below and 1.8x above it.
    expect(withAssignments(12)).toMatchObject({ kind: "none", reason: null });
    // 60 assignments are over the bound of 500,000 with the escapes.
    expect(withAssignments(60)).toMatchObject({ kind: "per_row", reason: "too_complex" });
  });

  it("charges the values of overlap conditions to the work bound", () => {
    const built = listPolicy({ kind: "all" });
    // Each assignment adds an `overlaps` condition of 10 values of 4,096 characters, about 65
    // units per value for each read. The filter turns per_row at 31 assignments (measured
    // 2026-12-08), so 15 and 64 are 2.1x below and above it. Without the charge for the values,
    // 64 assignments stay far inside the bound.
    expect(scopeFilter(built, overlapQuery(15))).toMatchObject({ kind: "any" });
    expect(scopeFilter(built, overlapQuery(64))).toMatchObject({
      kind: "per_row",
      reason: "too_complex",
    });
  });

  it("charges the values of deny escapes on a list property to the work bound", () => {
    const query = assigned([{ role: "r", scope: { kind: "all" } }]);
    // Each deny rule gives a `not_overlaps` escape of 1,000 values of 8 characters. The filter
    // turns per_row at 17 deny rules (measured 2026-12-08), so 8 and 36 are 2.1x below and above
    // it. Without the charge for the values it turns at 76, 2.1x above 36: short values make a
    // short key text, so the charge for the key alone does not reach the bound.
    expect(scopeFilter(listDenyPolicy(8), query)).toMatchObject({ kind: "any" });
    expect(scopeFilter(listDenyPolicy(36), query)).toMatchObject({
      kind: "per_row",
      reason: "too_complex",
    });
  });

  it("charges the presort and merge of exempt covers on a list property", () => {
    const built = compilePolicy(listCatalog, {
      schema: 2,
      version: "cover-sort",
      roles: { r: { grants: [{ ...everywhereGrant, id: "g" }] }, e: { grants: [] } },
      denies: [{ id: "d", permissions: ["t:read"], exemptRoles: ["e"], scope: everywhere }],
      approvalRules: [],
      separationOfDuties: noSeparation,
    });
    // Two disjoint covers merge into one condition. Each costs 21 times its units to
    // presort, once to combine and once to merge. At 11 units per value, the
    // three charges together cross 500,000. At 10 units the same shape fits.
    const filter = (length: number) => {
      const covers = ["a", "b"].map((prefix) => {
        const aud = shuffled(
          Array.from({ length: 1000 }, (_, i) => `${prefix}${i}`.padStart(length, "x")),
        );
        return role("e", { kind: "match", properties: { aud } });
      });
      return scopeFilter(built, assigned([role("r", everywhere), ...covers]));
    };
    const below = filter(576);
    const matches = below.kind === "any" ? below.matches : [];
    const values = ["a", "b"]
      .flatMap((prefix) =>
        Array.from({ length: 1000 }, (_, i) => `${prefix}${i}`.padStart(576, "x")),
      )
      .toSorted();
    expect(matches).toEqual([[{ kind: "overlaps", property: "aud", values }]]);
    expect(filter(640).kind).toBe("per_row");
  });

  it("charges an exempt role that a deny rule lists more than once only once", () => {
    const built = compilePolicy(
      defineCatalog({ t: { actions: ["read", "edit"], scopes: ["p"] } }),
      {
        schema: 2,
        version: "exempt-repeat",
        roles: {
          s: {
            grants: Array.from({ length: 3000 }, (_, i) => ({
              ...everywhereGrant,
              id: `g${i}`,
              permissions: ["t:edit"],
            })),
          },
          e: { grants: [] },
        },
        denies: Array.from({ length: 40 }, (_, i) => ({
          id: `d${i}`,
          permissions: ["t:read"],
          exemptRoles: Array.from({ length: 9000 }, () => "e"),
          scope: { kind: "match" as const, properties: { p: ["z"] } },
        })),
        approvalRules: [],
        separationOfDuties: noSeparation,
      },
    );
    // The document keeps what was written; only the compiled rules list `e` once.
    expect(built.document.denies[0]?.exemptRoles).toHaveLength(9000);
    // 50 assignments visit 3,000 grants each (300,000 units). Charged per entry, the exempt lists
    // would add 360,000 units and pass the bound of 500,000; charged per distinct role they add 40.
    const filter = scopeFilter(
      built,
      assigned(Array.from({ length: 50 }, () => ({ role: "s", scope: { kind: "all" } }))),
    );
    expect(filter).toMatchObject({ kind: "none", reason: null });
  });

  it("charges the sort of property names to the work bound", { timeout: 60_000 }, () => {
    const names = shuffled(Array.from({ length: 990 }, (_, i) => `l${i}`));
    const built = compilePolicy(
      defineCatalog({ t: { actions: ["read"], scopes: ["p"], limits: names } }),
      {
        schema: 2,
        version: "name-sort",
        roles: {
          r: {
            grants: [
              {
                ...everywhereGrant,
                id: "g",
                limits: {
                  kind: "range",
                  properties: Object.fromEntries(names.map((n, i) => [n, { min: i, max: null }])),
                },
              },
            ],
          },
        },
        denies: [],
        approvalRules: [],
        separationOfDuties: noSeparation,
      },
    );
    const withAssignments = (count: number) =>
      scopeFilter(
        built,
        assigned(Array.from({ length: count }, () => ({ role: "r", scope: { kind: "all" } }))),
      );
    // Each assignment merges 990 shuffled limit properties. Sorting their names costs about as
    // much CPU as the rest of the merge. The filter turns per_row at 106 assignments with the
    // charge for the sort and at 220 without it (about 140 ms of CPU against 60 ms at the bound).
    // The two flips are 2.1x apart, so 150 is only 1.4x from each: a smaller margin than the
    // 2x of the other boundary tests, but the only place where this test tells them apart.
    expect(withAssignments(50)).toMatchObject({ kind: "any" });
    expect(withAssignments(150)).toMatchObject({ kind: "per_row", reason: "too_complex" });
  });

  it.for(cases)("costs about what decide() costs: $label", (item, { annotate }) => {
    const { policy: compiledPolicy, query, kind, resource, label } = item;
    const request = { ...query, resource: { type: "t", id: "r1", properties: resource } };
    expect(scopeFilter(compiledPolicy, query).kind).toBe(kind);
    let decideMs = Infinity;
    let filterMs = Infinity;
    for (let round = 0; round < rounds; round += 1) {
      decideMs = Math.min(decideMs, timed(() => decide(compiledPolicy, request)).ms);
      filterMs = Math.min(filterMs, timed(() => scopeFilter(compiledPolicy, query)).ms);
    }
    void annotate(`scopeFilter/decide CPU ratio ${(filterMs / decideMs).toFixed(2)}`);
    expect(
      filterMs,
      `${label}: scopeFilter ${filterMs.toFixed(1)} ms, decide ${decideMs.toFixed(1)} ms of CPU`,
    ).toBeLessThanOrEqual(ratio * decideMs + slackMs);
  });
});

describe("decide() on list properties", { timeout: 300_000 }, () => {
  /**
   * The largest request with lists that the request bound allows: 15 list properties of 1,000
   * values of 4,096 characters (15,015 of the 20,000 values) and 256 role assignments of a role
   * with 20 grants. Each grant scope shares a value with the first 14 lists and misses the last,
   * so each of the 5,120 grant checks reads every list. decide() builds the set of each list once
   * per request; without that cache each check would build 15 sets of 1,000 values again.
   * The comparison is the same request on the same grants, scoped on a string property instead:
   * both sides copy, validate and hash the same lists, so the ratio is the cost of the list checks.
   */
  const ratio = 2;
  const rounds = 3;
  const names = Array.from({ length: 15 }, (_, i) => `a${String(i).padStart(2, "0")}`);
  const catalog = defineCatalog({ t: { actions: ["read"], scopes: ["s"], listScopes: names } });
  const lists = names.map((_, i) =>
    Array.from({ length: 1000 }, (_value, j) => `${i}-${j}-`.padEnd(4096, "w")),
  );
  const last = names.length - 1;
  const listScope = {
    kind: "match",
    properties: Object.fromEntries(
      names.map((name, i) => [name, [i === last ? "missing" : (lists[i]?.[999] ?? "")]]),
    ),
  };
  const stringScope = { kind: "match", properties: { s: ["missing"] } };
  const policyWith = (scope: object) =>
    compilePolicy(catalog, {
      schema: 2,
      version: "lists",
      roles: {
        r: {
          grants: Array.from({ length: 20 }, (_, i) => ({
            id: `g${i}`,
            permissions: ["t:read"],
            scope,
            limits: { kind: "unlimited" },
          })),
        },
      },
      denies: [],
      approvalRules: [],
      separationOfDuties: {
        requesterNeverApprovesSameType: false,
        exclusiveRequestAndApproveRoles: false,
      },
    });
  const request = {
    subject: {
      type: "human",
      id: "u",
      roles: Array.from({ length: 256 }, () => ({ role: "r", scope: { kind: "all" } })),
      act: null,
    },
    action: { name: "read" },
    resource: {
      type: "t",
      id: "r1",
      properties: { s: "x", ...Object.fromEntries(names.map((name, i) => [name, lists[i]])) },
    },
    context: { now: "2026-01-15T10:00:00.000Z" },
  };

  it("costs at most twice decide() with string scopes on the same request", ({ annotate }) => {
    const listPolicy = policyWith(listScope);
    const stringPolicy = policyWith(stringScope);
    expect(decide(listPolicy, request)).toMatchObject({
      outcome: "deny",
      reason: "scope_mismatch",
    });
    expect(decide(stringPolicy, request)).toMatchObject({
      outcome: "deny",
      reason: "scope_mismatch",
    });
    let listMs = Infinity;
    let stringMs = Infinity;
    for (let round = 0; round < rounds; round += 1) {
      listMs = Math.min(listMs, timed(() => decide(listPolicy, request)).ms);
      stringMs = Math.min(stringMs, timed(() => decide(stringPolicy, request)).ms);
    }
    const message = `15 lists of 1,000 values: decide ${listMs.toFixed(1)} ms on list scopes, ${stringMs.toFixed(1)} ms on a string scope, ratio ${(listMs / stringMs).toFixed(2)}`;
    void annotate(message);
    expect({ message, within: listMs <= ratio * stringMs }).toEqual({ message, within: true });
  });
});

describe(`decide() with exempt roles (${expectedRuntime} project)`, { timeout: 300_000 }, () => {
  /**
   * 8,000 deny rules that each match and list 40 exempt roles; only the last role covers the
   * resource. The subject holds the 39 other roles in 254 assignments of 60 values each, so each
   * assignment scope must be read once per decision, not once per rule. The budget compares with
   * decide() on the same rules with 40 roles that the subject does not hold: every rule is read,
   * none matches. Both sides are measured in the same run. The list variant scopes the list
   * property `q` and decides on a resource list of 1,000 values that no exempt scope shares.
   */
  const ratio = 4;
  const slackMs = 20;
  const rounds = 3;
  const exemptNames = Array.from({ length: 40 }, (_, i) => `e${i}`);
  const otherNames = Array.from({ length: 40 }, (_, i) => `n${i}`);
  const catalog = defineCatalog({ t: { actions: ["read"], scopes: ["p"], listScopes: ["q"] } });
  const roles = Object.fromEntries(
    ["r", ...exemptNames, ...otherNames].map((name) => [
      name,
      {
        grants:
          name === "r"
            ? [
                {
                  id: "g",
                  permissions: ["t:read"],
                  scope: { kind: "all" },
                  limits: { kind: "unlimited" },
                },
              ]
            : [],
      },
    ]),
  );
  const policyWith = (rule: (i: number) => object): CompiledPolicy =>
    compilePolicy(catalog, {
      schema: 2,
      version: "exempt-decide",
      roles,
      denies: Array.from({ length: 8000 }, (_, i) => ({
        id: `d${i}`,
        permissions: ["t:read"],
        scope: { kind: "all" },
        ...rule(i),
      })),
      approvalRules: [],
      separationOfDuties: {
        requesterNeverApprovesSameType: false,
        exclusiveRequestAndApproveRoles: false,
      },
    });
  const exempt = policyWith(() => ({ exemptRoles: exemptNames }));
  const baseline = policyWith(() => ({ roles: otherNames }));
  const values = Array.from({ length: 60 }, (_, i) => `x${i}`);
  /** The request on a resource with this value of `property`. */
  const requestOn = (property: string, value: PropertyValue) => ({
    subject: {
      type: "human",
      id: "u",
      roles: [
        { role: "r", scope: { kind: "all" } },
        ...Array.from({ length: 254 }, (_, i) => ({
          role: exemptNames[i % 39],
          scope: { kind: "match", properties: { [property]: values } },
        })),
        { role: "e39", scope: { kind: "all" } },
      ],
      act: null,
    },
    action: { name: "read" },
    resource: { type: "t", id: "r1", properties: { [property]: value } },
    context: { now: "2026-01-15T10:00:00.000Z" },
  });

  /** The CPU time of decide() with the exempt roles and of the baseline, measured in one run. */
  function cpuTimes(request: object): { exemptMs: number; baselineMs: number } {
    expect(decide(exempt, request)).toMatchObject({ outcome: "allow" });
    expect(decide(baseline, request)).toMatchObject({ outcome: "allow" });
    let exemptMs = Infinity;
    let baselineMs = Infinity;
    for (let round = 0; round < rounds; round += 1) {
      baselineMs = Math.min(baselineMs, timed(() => decide(baseline, request)).ms);
      exemptMs = Math.min(exemptMs, timed(() => decide(exempt, request)).ms);
    }
    return { exemptMs, baselineMs };
  }

  it("bounds the CPU cost of tracing every exempt deny rule", () => {
    const request = requestOn(
      "q",
      Array.from({ length: 1000 }, (_, i) => `y${i}`),
    );
    const trace = explain(exempt, request);
    expect(trace.decision.outcome).toBe("allow");
    expect(
      trace.steps.filter((step) => step.step === "deny_rule" && step.exemptedBy === "e39"),
    ).toHaveLength(8000);
    expectCpu(() => explain(exempt, request), 65);
  });

  it("reads each exempt assignment once per decision", () => {
    const { exemptMs, baselineMs } = cpuTimes(requestOn("p", "y"));
    expect(
      exemptMs,
      `exempt roles ${exemptMs.toFixed(1)} ms, baseline ${baselineMs.toFixed(1)} ms of CPU`,
    ).toBeLessThanOrEqual(ratio * baselineMs + slackMs);
  });

  it("reads each exempt assignment on a list property once per decision", () => {
    const resourceList = Array.from({ length: 1000 }, (_, i) => `y${i}`);
    const { exemptMs, baselineMs } = cpuTimes(requestOn("q", resourceList));
    expect(
      exemptMs,
      `exempt roles ${exemptMs.toFixed(1)} ms, baseline ${baselineMs.toFixed(1)} ms of CPU`,
    ).toBeLessThanOrEqual(ratio * baselineMs + slackMs);
  });
});

/**
 * Take the best of three samples to limit noise from garbage collection. Budgets allow
 * at least six times the slower of the Node and portable samples.
 */
function expectCpu(run: () => unknown, limitMs: number): void {
  let best = Infinity;
  for (let i = 0; i < 3; i += 1) best = Math.min(best, timed(run).ms);
  expect(best, "CPU ms").toBeLessThanOrEqual(limitMs);
}

describe("CPU cost near the request node limit", { timeout: 120_000 }, () => {
  // Shuffled keys with a common prefix force the canonical sort to read past the prefix.
  const keys = shuffled(Array.from({ length: 999 }, (_, i) => `property_${i}`));
  // Last in both insertion and canonical order. Change only the final byte of its value.
  const last = "property_999";
  keys.push(last);
  const properties = Object.fromEntries(keys.map((key) => [key, key.padEnd(512, "x")]));
  // Build the reference independently of the shuffled input and its padding helper.
  const expected: Record<string, string> = {};
  for (let i = 0; i < 1000; i += 1) {
    const name = `property_${i}`;
    expected[name] = name + "x".repeat(512 - name.length);
  }
  const changedProperties = { ...properties, [last]: `${last.padEnd(511, "x")}y` };
  const earlyProperties = { ...properties, property_0: `${"property_0".padEnd(511, "x")}y` };
  const sha256 = /^[a-f0-9]{64}$/;
  // Fill the rest of the 20,000-node budget with scoped assignments. Only the last grants access.
  const project = Array.from({ length: 1000 }, (_, i) => `p${i}`);
  const assignments = Array.from({ length: 18 }, () =>
    role("auditor", { kind: "match", properties: { project } }),
  );
  const subject = human("reader", ...assignments, role("lead", everywhere));
  const request = accessRequest(subject, "ticket:read", { properties });
  const changedRequest = accessRequest(subject, "ticket:read", { properties: changedProperties });
  const decision = decide(policy, request);
  const record = toDecisionRecord(request, decision);

  it("parses the full property map", () => {
    const parsed = parseRequest(request);
    expect(parsed.ok && parsed.request.resource.properties).toEqual(expected);
    expectCpu(() => parseRequest(request), 20);
  });

  it("hashes the full canonical property map", () => {
    const original = digest(properties);
    const changed = digest(changedProperties);
    // For this flat string map, sorted JSON keys give the canonical bytes.
    const json = JSON.stringify(expected, Object.keys(expected).toSorted());
    const reference = createHash("sha256").update(json).digest("hex");
    const reversed = Object.fromEntries(Object.entries(properties).toReversed());
    expect(original).toBe(reference);
    expect(digest(earlyProperties)).not.toBe(original);
    expect(digest(reversed)).toBe(reference);
    expect(changed).toMatch(sha256);
    expect(changed).not.toBe(original);
    expectCpu(() => digest(properties), 20);
  });

  it("binds the wide resource to the request digest", () => {
    const earlyRequest = accessRequest(subject, "ticket:read", { properties: earlyProperties });
    const early = requestDigest(policy, earlyRequest);
    expect(decide(policy, earlyRequest).outcome).toBe("allow");
    expect(early).toMatch(sha256);
    const changedDecision = decide(policy, changedRequest);
    expect(decision.outcome).toBe("allow");
    expect(changedDecision.outcome).toBe("allow");
    const original = requestDigest(policy, request);
    const changed = requestDigest(policy, changedRequest);
    expect(early).not.toBe(original);
    expect(original).toMatch(sha256);
    expect(changed).toMatch(sha256);
    expect(changed).not.toBe(original);
    expect(original).toBe(decision.requestDigest);
    expect(changed).toBe(changedDecision.requestDigest);
    expectCpu(() => requestDigest(policy, request), 35);
  });

  it("evaluates the wide resource through AuthZEN", () => {
    const input = {
      subject: {
        type: subject.type,
        id: subject.id,
        properties: { roles: subject.roles, act: subject.act },
      },
      action: request.action,
      resource: { type: "ticket", properties },
      context: { now: request.context.now },
    };
    const original = evaluate(policy, input);
    const changed = evaluate(policy, {
      ...input,
      resource: { ...input.resource, properties: changedProperties },
    });
    const early = evaluate(policy, {
      ...input,
      resource: { ...input.resource, properties: earlyProperties },
    });
    for (const response of [original, changed, early]) {
      expect(response.decision).toBe(true);
      expect(response.context.outcome).toBe("allow");
      expect(response.context.request_digest).toMatch(sha256);
    }
    expect(early.context.request_digest).not.toBe(original.context.request_digest);
    expect(changed.context.request_digest).not.toBe(original.context.request_digest);
    expect(original.context.request_digest).toBe(decision.requestDigest);
    expectCpu(() => evaluate(policy, input), 45);
  });

  function expectCopy(copy: typeof record.request): void {
    expect(copy).toEqual(request);
    expect(copy?.resource.properties).not.toBe(request.resource.properties);
    expect(copy?.subject.roles).not.toBe(request.subject.roles);
    const scope = copy?.subject.roles[0]?.scope;
    const copiedProject = scope?.kind === "match" ? scope.properties.project : undefined;
    expect(copiedProject).toEqual(project);
    expect(copiedProject).not.toBe(project);
  }

  it("copies the wide request into the audit record", () => {
    expect(record.request).not.toBe(request);
    expectCopy(record.request);
    expectCpu(() => toDecisionRecord(request, decision), 20);
  });

  it("decides and records the same wide request", () => {
    expect(decision.outcome).toBe("allow");
    const result = decideAndRecord(policy, request);
    expect(result).toEqual({ decision, record });
    expectCopy(result.record.request);
    expectCpu(() => decideAndRecord(policy, request), 55);
  });

  it("replays the wide record", () => {
    expect(reevaluate(policy, record)).toEqual({ status: "reproduced", decision });
    expectCpu(() => reevaluate(policy, record), 65);
  });
});

it("bounds the CPU cost of checking all 20 approvals with the eligible role last", async () => {
  const request = accessRequest(human("requester", role("lead", everywhere)), "ticket:refund", {
    properties: { amount: 250 },
  });
  const hash = requestDigest(policy, request);
  const roles = Array.from({ length: 255 }, () => role("auditor", everywhere));
  const approvals = Array.from({ length: 20 }, (_, i) => ({
    approver: human(`peer${i}`, ...roles, role("lead", everywhere)),
    approvedAt: "2026-01-15T10:10:00.000Z",
    requestDigest: hash,
  }));
  const input = { request, approvals, now: "2026-01-15T10:30:00.000Z" };
  let best = Infinity;
  for (let i = 0; i < 3; i += 1) {
    // Include the asynchronous work, not just the time to return the promise.
    const start = process.cpuUsage();
    const result = await evaluateApprovals(policy, input);
    best = Math.min(best, elapsedCpuMs(start));
    expect(result).toMatchObject({ outcome: "allow", allowed: true, reason: "approved" });
    expect(result.counted).toEqual(approvals.map(({ approver }) => approver.id));
  }
  expect(best, "CPU ms").toBeLessThanOrEqual(80);

  // Keep the final identity and role count, but remove its only refund grant.
  const mixed = approvals.map((approval, i) =>
    i === 19
      ? {
          ...approval,
          approver: human(approval.approver.id, ...roles, role("auditor", everywhere)),
        }
      : approval,
  );
  const result = await evaluateApprovals(policy, { ...input, approvals: mixed });
  expect(result).toMatchObject({ outcome: "allow", reason: "approved" });
  expect(result.counted).toEqual(approvals.slice(0, 19).map(({ approver }) => approver.id));
  expect(result.rejected).toMatchObject([
    { index: 19, approverId: "peer19", reason: "approver_not_permitted" },
  ]);
});
