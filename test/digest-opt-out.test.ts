// decide(policy, request, { requestDigest: false }): the same decision without the request digest.
// The digest and the time parser are mocked with pass-through wrappers, so a test can count digest
// calls and make the decision fail after validation (the internal-failure deny of decide()).
import * as fc from "fast-check";
import { afterEach, describe, expect, it, vi } from "vitest";

import {
  decide,
  decideAndRecord,
  PermitkitError,
  reevaluate,
  requestDigest,
  toDecisionRecord,
  type Decision,
  type DecisionWithoutDigest,
} from "../src/index.js";
import { stepArb, mutate } from "./differential.js";
import { policy as fixturePolicy } from "./fixtures.js";
import { requestArb } from "./request-arbitraries.js";
import { replacementPolicies, replacementRequests } from "./replacement-corpus.js";

const spy = vi.hoisted(() => ({
  digests: 0,
  timeFault: false,
}));

vi.mock("../src/canonical.js", async (importOriginal) => {
  const original = await importOriginal<typeof import("../src/canonical.js")>();
  return {
    ...original,
    digest: (value: unknown) => {
      spy.digests += 1;
      return original.digest(value);
    },
  };
});

vi.mock("../src/time.js", async (importOriginal) => {
  const original = await importOriginal<typeof import("../src/time.js")>();
  return {
    ...original,
    // decide() reads the request time with instant() after validation, on both paths.
    instant: (value: string) => {
      if (spy.timeFault) throw new Error("injected fault");
      return original.instant(value);
    },
  };
});

afterEach(() => {
  spy.digests = 0;
  spy.timeFault = false;
});

const optOut = { requestDigest: false } as const;

/** The default decision without its requestDigest field, with the remaining keys in order. */
function withoutDigestField(decision: Decision): Record<string, unknown> {
  const { requestDigest: _digest, ...rest } = decision;
  return rest;
}

/** Fails with the input if the opted-out decision differs from the default one. */
function expectSameDecision(policy: Parameters<typeof decide>[0], request: unknown): Decision {
  const full = decide(policy, request);
  const skipped = decide(policy, request, optOut);
  expect(Object.hasOwn(skipped, "requestDigest"), "requestDigest must be absent").toBe(false);
  expect(Object.keys(skipped)).toEqual(Object.keys(withoutDigestField(full)));
  expect(skipped).toStrictEqual(withoutDigestField(full));
  return full;
}

describe("decide with { requestDigest: false }", () => {
  it("decides every corpus request like the default path", () => {
    const requests = replacementRequests(400);
    const reasons = new Set<string>();
    for (const policy of replacementPolicies) {
      for (const request of requests) reasons.add(expectSameDecision(policy, request).reason);
    }
    // The corpus must reach every step, or the comparison proves little. Its requests are
    // valid; the next test covers invalid input.
    const expected = [
      "granted",
      "approval_required",
      "denied_by_rule",
      "no_grant",
      "scope_mismatch",
      "limit_exceeded",
      "unknown_permission",
      "agent_grant_expired",
      "agent_grant_revoked",
      "agent_grant_insufficient",
    ];
    expect(expected.filter((reason) => !reasons.has(reason))).toEqual([]);
  });

  it("decides generated and mutated requests like the default path", () => {
    const bases = replacementRequests(40);
    const reasons = new Set<string>();
    fc.assert(
      fc.property(
        fc.constantFrom(...bases),
        fc.array(stepArb, { maxLength: 3 }),
        fc.constantFrom(...replacementPolicies),
        (base, steps, policy) => {
          reasons.add(expectSameDecision(policy, mutate(base, steps).input).reason);
        },
      ),
      { numRuns: 400, seed: 20261130 },
    );
    fc.assert(
      fc.property(requestArb, (request) => {
        reasons.add(expectSameDecision(fixturePolicy, request).reason);
      }),
      { numRuns: 300, seed: 20261130 },
    );
    // Valid and invalid inputs both occur.
    expect(reasons).toContain("invalid_request");
    expect(reasons.size).toBeGreaterThan(3);
  }, 60_000);

  it("computes no digest, and the default path computes one", () => {
    const [request] = replacementRequests(0);
    const [policy] = replacementPolicies;
    if (policy === undefined) throw new Error("no policy");
    decide(policy, request, optOut);
    expect(spy.digests).toBe(0);
    decide(policy, request);
    expect(spy.digests).toBe(1);
  });

  it("gives the internal-failure deny without the field", () => {
    const [request] = replacementRequests(0);
    const [policy] = replacementPolicies;
    if (policy === undefined) throw new Error("no policy");
    // The request is valid, so the deny below comes from the fault, not from validation.
    expect(decide(policy, request).reason).not.toBe("invalid_request");
    spy.timeFault = true;
    const full = decide(policy, request);
    const skipped = decide(policy, request, optOut);
    expect(full).toMatchObject({ reason: "invalid_request", requestDigest: null });
    expect(skipped).toStrictEqual(withoutDigestField(full));
    expect(Object.hasOwn(skipped, "requestDigest")).toBe(false);
  });

  it("keeps the digest for every other options value", () => {
    const [request] = replacementRequests(0);
    const [policy] = replacementPolicies;
    if (policy === undefined) throw new Error("no policy");
    const expected = decide(policy, request).requestDigest;
    expect(expected).toMatch(/^[0-9a-f]{64}$/);
    const revoked = Proxy.revocable({}, {});
    revoked.revoke();
    const throwing = new Proxy(
      {},
      {
        getOwnPropertyDescriptor: () => {
          throw new Error("trap");
        },
      },
    );
    const others: [string, unknown][] = [
      ["undefined", undefined],
      ["null", null],
      ["false", false],
      ["an empty object", {}],
      ["true", { requestDigest: true }],
      ["0", { requestDigest: 0 }],
      ["the string false", { requestDigest: "false" }],
      [
        "a getter that returns false",
        Object.defineProperty({}, "requestDigest", { get: () => false, enumerable: true }),
      ],
      ["an inherited false", Object.create({ requestDigest: false })],
      ["a revoked proxy", revoked.proxy],
      ["a proxy with a throwing trap", throwing],
    ];
    for (const [label, options] of others) {
      const decision = decide(policy, request, options as typeof optOut);
      expect({ label, digest: (decision as Decision).requestDigest }).toEqual({
        label,
        digest: expected,
      });
    }
  });

  it("ignores a requestDigest key on Object.prototype", () => {
    const [request] = replacementRequests(0);
    const [policy] = replacementPolicies;
    if (policy === undefined) throw new Error("no policy");
    const expected = decide(policy, request).requestDigest;
    Reflect.set(Object.prototype, "requestDigest", false);
    let decision: Decision;
    try {
      decision = decide(policy, request, {} as typeof optOut) as unknown as Decision;
    } finally {
      Reflect.deleteProperty(Object.prototype, "requestDigest");
    }
    expect(decision.requestDigest).toBe(expected);
  });

  it("keeps decide.length at 2", () => {
    expect(decide.length).toBe(2);
  });

  it("ignores an options object on Array.prototype[0]", () => {
    const [request] = replacementRequests(0);
    const [policy] = replacementPolicies;
    if (policy === undefined) throw new Error("no policy");
    Reflect.set(Array.prototype, 0, optOut);
    let decision: Decision;
    try {
      decision = decide(policy, request);
    } finally {
      Reflect.deleteProperty(Array.prototype, 0);
    }
    expect(Object.hasOwn(decision, "requestDigest")).toBe(true);
  });

  it("accepts a frozen options object without a prototype", () => {
    const [request] = replacementRequests(0);
    const [policy] = replacementPolicies;
    if (policy === undefined) throw new Error("no policy");
    const options = Object.freeze(Object.assign(Object.create(null), optOut) as typeof optOut);
    expect(Object.hasOwn(decide(policy, request, options), "requestDigest")).toBe(false);
  });
});

/** The code of a thrown PermitkitError, "raw" for any other throw. */
function codeOf(run: () => unknown): string {
  try {
    run();
    return "no throw";
  } catch (error) {
    return PermitkitError.is(error) ? error.code : "raw";
  }
}

describe("toDecisionRecord with a decision without the digest", () => {
  const [request] = replacementRequests(0);
  const [policy] = replacementPolicies;
  if (policy === undefined) throw new Error("no policy");

  it("refuses the result, a copy and a JSON copy", () => {
    const skipped: DecisionWithoutDigest = decide(policy, request, optOut);
    const forms: [string, unknown][] = [
      ["the result", skipped],
      ["a spread copy", { ...skipped }],
      ["a JSON copy", JSON.parse(JSON.stringify(skipped))],
      ["a copy with requestDigest undefined", { ...skipped, requestDigest: undefined }],
    ];
    for (const [label, decision] of forms) {
      expect({
        label,
        code: codeOf(() => toDecisionRecord(request, decision as Decision)),
      }).toEqual({ label, code: "digest_missing" });
    }
  });

  it("refuses the result and its copies also if Object.prototype supplies a digest", () => {
    const skipped = decide(policy, request, optOut);
    const forms: [string, unknown][] = [
      ["the result", skipped],
      ["a spread copy", { ...skipped }],
      ["a JSON copy", JSON.parse(JSON.stringify(skipped))],
    ];
    for (const inherited of ["f".repeat(64), null]) {
      Reflect.set(Object.prototype, "requestDigest", inherited);
      let codes: string[];
      try {
        codes = forms.map(([, decision]) =>
          codeOf(() => toDecisionRecord(request, decision as Decision)),
        );
      } finally {
        Reflect.deleteProperty(Object.prototype, "requestDigest");
      }
      expect({ inherited, codes }).toEqual({ inherited, codes: forms.map(() => "digest_missing") });
    }
  });

  it("refuses a decision whose digest is a getter", () => {
    const full = decide(policy, request);
    const getter = { ...full };
    Object.defineProperty(getter, "requestDigest", { get: () => full.requestDigest });
    expect(codeOf(() => toDecisionRecord(request, getter))).toBe("digest_missing");
  });

  it("accepts a null digest only for the reason invalid_request", () => {
    const invalidRequest = decide(policy, { not: "a request" });
    expect(invalidRequest).toMatchObject({ reason: "invalid_request", requestDigest: null });
    expect(toDecisionRecord({ not: "a request" }, invalidRequest).requestDigest).toBeNull();
    const skipped = decide(policy, request, optOut);
    expect(skipped.reason).not.toBe("invalid_request");
    const forged = { ...skipped, requestDigest: null } as Decision;
    expect(codeOf(() => toDecisionRecord(request, forged))).toBe("digest_missing");
  });

  it("records default decisions as before, also for an invalid request", () => {
    const record = toDecisionRecord(request, decide(policy, request));
    expect(record.requestDigest).toBe(requestDigest(policy, request));
    expect(reevaluate(policy, record).status).toBe("reproduced");
    expect(toDecisionRecord({ bad: true }, decide(policy, { bad: true })).requestDigest).toBe(null);
    expect(decideAndRecord(policy, request).record.requestDigest).toBe(record.requestDigest);
  });
});
