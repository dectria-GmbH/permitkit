// Loads the built package in a fresh V8 context without process, Buffer or require, as in
// Cloudflare workerd without nodejs_compat, and runs decisions and digests there.
// Run with: node --experimental-vm-modules scripts/smoke-vm.mjs
// Fails with a non-zero exit code if dist needs Node, or if a result differs from Node.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import vm from "node:vm";

import { expectedBuiltinPrototypes } from "./expected-prototypes.mjs";
import { allowlist, compareWithAllowlist, filesUnder } from "./portable-scan.mjs";

const root = new URL("../", import.meta.url);
const dist = new URL("dist/", root);

// 1. Every Node global or specifier in dist is a listed one (portable-allowlist.json).
const files = filesUnder(root, "dist/", ".js");
assert.ok(files.length > 10, "dist has too few files; run the build first");
assert.deepEqual(
  compareWithAllowlist(root, files, allowlist.dist),
  [],
  "dist needs Node built-ins",
);

// 2. Load dist in a context that holds no Node object. workerd provides TextEncoder; this one is
// written in plain JavaScript and evaluated inside the context, because Node's TextEncoder
// reaches Node's process through its constructor.
const encoderSource = `globalThis.TextEncoder = class TextEncoder {
  get encoding() { return "utf-8"; }
  encode(input = "") {
    const text = \`\${input}\`;
    const bytes = [];
    for (let index = 0; index < text.length; index += 1) {
      let code = text.charCodeAt(index);
      if (code >= 0xd800 && code <= 0xdbff && index + 1 < text.length) {
        const low = text.charCodeAt(index + 1);
        if (low >= 0xdc00 && low <= 0xdfff) {
          code = 0x10000 + ((code - 0xd800) << 10) + (low - 0xdc00);
          index += 1;
        } else {
          code = 0xfffd;
        }
      } else if (code >= 0xd800 && code <= 0xdfff) {
        code = 0xfffd;
      }
      if (code < 0x80) bytes.push(code);
      else if (code < 0x800) bytes.push(0xc0 | (code >> 6), 0x80 | (code & 63));
      else if (code < 0x10000) {
        bytes.push(0xe0 | (code >> 12), 0x80 | ((code >> 6) & 63), 0x80 | (code & 63));
      } else {
        bytes.push(0xf0 | (code >> 18), 0x80 | ((code >> 12) & 63));
        bytes.push(0x80 | ((code >> 6) & 63), 0x80 | (code & 63));
      }
    }
    return new Uint8Array(bytes);
  }
};`;
const context = vm.createContext({});
vm.runInContext(encoderSource, context);
for (const name of ["process", "Buffer", "require", "global"]) {
  assert.equal(vm.runInContext(`typeof ${name}`, context), "undefined", `${name} in the context`);
}
assert.equal(
  vm.runInContext("TextEncoder.constructor('return typeof process')()", context),
  "undefined",
  "the context reaches Node's process",
);
// The encoder in the context gives the same bytes as Node's, also for lone surrogates.
for (const text of ["", "abc", "Grüße", "😀 𝔘", "a\ud800b", "\udc00", "x\ud83d"]) {
  const inside = vm.runInContext(
    `Array.from(new TextEncoder().encode(${JSON.stringify(text)}))`,
    context,
  );
  assert.deepEqual(
    [...inside],
    [...new TextEncoder().encode(text)],
    `encoding of ${JSON.stringify(text)}`,
  );
}
// 2b. Remove what Hermes lacks, so a use of it in dist fails at load or at the first call. Measured
// on a React Native app: Array.prototype.toSorted and structuredClone are undefined there.
for (const [name, source] of [
  ["Array.prototype.toSorted", "delete Array.prototype.toSorted"],
  ["structuredClone", "delete globalThis.structuredClone"],
]) {
  vm.runInContext(source, context);
  assert.equal(vm.runInContext(`typeof ${name}`, context), "undefined", `${name} in the context`);
}
const modules = new Map();
// A `#` import takes its "default" target in package.json: workerd sets no react-native condition.
const packageImports = JSON.parse(readFileSync(new URL("package.json", root), "utf8")).imports;
function resolve(specifier, parent) {
  if (specifier.startsWith(".")) return new URL(specifier, parent).href;
  const target = specifier.startsWith("#") ? packageImports?.[specifier]?.default : undefined;
  if (typeof target === "string") return new URL(target, root).href;
  throw new Error(`cannot resolve ${specifier} from ${parent}`);
}
function load(url) {
  let module = modules.get(url);
  if (module === undefined) {
    const source = readFileSync(fileURLToPath(url), "utf8");
    module = new vm.SourceTextModule(source, { identifier: url, context });
    modules.set(url, module);
  }
  return module;
}
async function namespaceOf(path) {
  const module = load(new URL(path, dist).href);
  // A module that another entry imported is linked and evaluated already.
  if (module.status === "unlinked") {
    await module.link(async (specifier, referrer) => load(resolve(specifier, referrer.identifier)));
  }
  if (module.status !== "evaluated") await module.evaluate();
  return module.namespace;
}
const core = await namespaceOf("index.js");
const testing = await namespaceOf("testing/index.js");
const plain = await namespaceOf("plain.js");
assert.equal(plain.plainDataRuntime, "portable");
assert.equal(core.plainDataRuntime, "portable", "the package root reports the portable path");

// 3. The built-in prototypes captured in the context are the 0.1.0 list, item by item.
const intrinsics = await namespaceOf("intrinsics.js");
const expected = vm.runInContext(`(${expectedBuiltinPrototypes.toString()})()`, context);
const captured = intrinsics.capturedBuiltinPrototypes();
const differing = expected
  .filter(([, prototype], index) => captured[index] !== prototype)
  .map(([name]) => name);
// The arrays come from the context, so compare the length, not with deepEqual across realms.
assert.equal(differing.length, 0, `captured prototypes differ: ${differing.join(", ")}`);
assert.equal(captured.length, expected.length, "captured prototypes differ in number");
assert.ok(
  expected.some(([name]) => name === "%AsyncGeneratorPrototype%"),
  "the context has no async generators",
);

// 4. Decisions and digests in the context match the same calls in Node.
const host = await import(new URL("index.js", dist).href);
const hostTesting = await import(new URL("testing/index.js", dist).href);
// Inputs built inside the context, so they are its plain objects, not Node's.
const inContext = (value) => vm.runInContext("JSON.parse", context)(JSON.stringify(value));
// Two or more items in every list, in an order that is not sorted, so each sort of 2+ items runs.
const catalogDefinition = {
  ticket: { actions: ["write", "read"], scopes: ["queue", "project"], limits: ["count", "amount"] },
  note: { actions: ["read", "edit"] },
};
const policyInput = {
  schema: 2,
  version: "vm",
  roles: {
    reader: {
      grants: [
        {
          id: "g",
          permissions: ["ticket:read"],
          scope: { kind: "match", properties: { queue: ["a"] } },
          limits: { kind: "unlimited" },
        },
      ],
    },
    admin: {
      grants: [
        {
          id: "h",
          permissions: ["ticket:write", "note:read"],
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
};
function run(api, apiTesting, wrap) {
  const catalog = api.defineCatalog(wrap(catalogDefinition));
  const policy = api.compilePolicy(catalog, wrap(policyInput));
  const subject = apiTesting.human("u", apiTesting.role("reader", apiTesting.everywhere));
  const request = (queue) =>
    apiTesting.accessRequest(subject, "ticket:read", wrap({ properties: { queue } }));
  const subjects = {
    zed: apiTesting.human("z", apiTesting.role("admin", apiTesting.everywhere)),
    amy: subject,
  };
  const cases = wrap([
    { permission: "ticket:read", properties: { queue: "a" } },
    { permission: "ticket:write" },
  ]);
  const matrix = JSON.stringify(apiTesting.permissionMatrix(policy, subjects, cases));
  // The request without its action, for decideActions.
  const withoutAction = (queue) => {
    const { action: _action, ...rest } = request(queue);
    return wrap(rest);
  };
  const value = wrap({ text: "Grüße 😀 \ud800", list: [1, 2.5, null] });
  return {
    allowed: api.decide(policy, request("a")).outcome,
    denied: api.decide(policy, request("b")).reason,
    actions: api
      .decideActions(policy, withoutAction("a"), wrap(["read", "write", "delete"]))
      .actions.map((entry) => entry.reason)
      .join(","),
    filter: JSON.stringify(
      api.scopeFilter(
        policy,
        wrap({
          subject,
          action: { name: "read" },
          resource: { type: "ticket" },
          context: { now: "2026-01-15T10:00:00Z" },
        }),
      ),
    ),
    catalogDigest: catalog.digest,
    policyDigest: policy.digest,
    requestDigest: api.requestDigest(policy, request("a")),
    matrix,
    digest: api.digest(value),
    sha256OfCanonical: createHash("sha256").update(api.canonicalJson(value)).digest("hex"),
  };
}
const inVm = run(core, testing, inContext);
const inNode = run(host, hostTesting, (value) => structuredClone(value));
assert.equal(inVm.allowed, "allow");
assert.equal(inVm.denied, "scope_mismatch");
assert.ok(
  inVm.matrix.indexOf('"subject":"amy"') < inVm.matrix.indexOf('"subject":"zed"'),
  "matrix order",
);
assert.equal(inVm.actions, "granted,no_grant,unknown_permission");
assert.equal(
  JSON.stringify(JSON.parse(inVm.filter).matches),
  JSON.stringify([[{ property: "queue", kind: "in", values: ["a"] }]]),
);
assert.equal(inVm.digest, inVm.sha256OfCanonical, "digest differs from node:crypto");
assert.deepEqual(inVm, inNode, "results in the context differ from Node");
console.log("smoke ok: dist loads and decides without process, Buffer or require");
