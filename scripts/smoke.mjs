// Imports the built package through its own exports map and runs one decision.
// Fails with a non-zero exit code if an entry point is missing or behaves wrongly.
import assert from "node:assert/strict";

const core = await import("permitkit");
const testing = await import("permitkit/testing");

const catalog = core.defineCatalog({ ticket: { actions: ["read"] } });
const policy = core.compilePolicy(catalog, {
  schema: 2,
  version: "smoke",
  roles: {
    reader: {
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
const allowed = core.decide(
  policy,
  testing.accessRequest(
    testing.human("u", testing.role("reader", testing.everywhere)),
    "ticket:read",
  ),
);
const denied = core.decide(policy, testing.accessRequest(testing.human("u"), "ticket:read"));
const filter = core.scopeFilter(policy, {
  subject: testing.human("u", testing.role("reader", testing.everywhere)),
  action: { name: "read" },
  resource: { type: "ticket" },
  context: { now: "2026-01-15T10:00:00Z" },
});
assert.equal(filter.kind, "all");
assert.equal(allowed.outcome, "allow");
assert.equal(denied.outcome, "deny");
assert.equal(denied.reason, "no_grant");
const { action: _action, ...withoutAction } = testing.accessRequest(
  testing.human("u", testing.role("reader", testing.everywhere)),
  "ticket:read",
);
const actions = core.decideActions(policy, withoutAction, ["read", "write"]);
assert.deepEqual(
  actions.actions.map((entry) => entry.reason),
  ["granted", "unknown_permission"],
);
// Node gives util.types, so the package must not fall back to the portable checks.
// process.getBuiltinModule needs Node 22.3 or newer, which engines.node promises.
assert.equal(typeof process.getBuiltinModule, "function", "engines.node promises 22.3 or newer");
assert.equal(core.plainDataRuntime, "node", "the package fell back to the portable path");
// The captured prototypes, read through real Node package resolution: dist/intrinsics.js imports
// `#async-generator-shape`, which Node resolves with the "imports" map of package.json. The list
// must be the 0.1.0 list. A map entry that Node picks by another condition, and that drops the
// async generator module, fails here.
const { expectedBuiltinPrototypes } = await import("./expected-prototypes.mjs");
const { capturedBuiltinPrototypes } = await import(
  new URL("../dist/intrinsics.js", import.meta.url).href
);
const expectedPrototypes = expectedBuiltinPrototypes();
const capturedPrototypes = capturedBuiltinPrototypes();
const differing = expectedPrototypes
  .filter(([, prototype], index) => capturedPrototypes[index] !== prototype)
  .map(([name]) => name);
assert.deepEqual(differing, [], "captured prototypes differ from the expected list");
assert.equal(
  capturedPrototypes.length,
  expectedPrototypes.length,
  "captured prototypes differ in number",
);
console.log("smoke ok: permitkit and permitkit/testing load from dist");
