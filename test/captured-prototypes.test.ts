// The built-in prototypes that src/intrinsics.ts captures at load must be the same objects, in
// the same order, as in permitkit 0.1.0. src/async-generator-shape.ts moved the async generator
// out of src/intrinsics.ts so that a React Native build can leave it out; on Node nothing may
// change. scripts/smoke-vm.mjs runs the same comparison on dist in a V8 context without Node
// globals, as in Cloudflare workerd.
import { describe, expect, it } from "vitest";

import { expectedBuiltinPrototypes } from "../scripts/expected-prototypes.mjs";
import { capturedBuiltinPrototypes } from "../src/intrinsics.js";

describe("captured built-in prototypes", () => {
  it("are the 0.1.0 list, item by item", () => {
    const expected = expectedBuiltinPrototypes();
    const captured = capturedBuiltinPrototypes();
    const missing = expected.filter(([, prototype]) => !captured.includes(prototype));
    expect(missing.map(([name]) => name)).toEqual([]);
    const differing = expected
      .filter(([, prototype], index) => captured[index] !== prototype)
      .map(([name]) => name);
    expect(differing).toEqual([]);
    expect(captured.length).toBe(expected.length);
  });

  it("include the async generator prototypes", () => {
    const names = new Map(expectedBuiltinPrototypes());
    const captured = capturedBuiltinPrototypes();
    const missing = [
      "%AsyncGeneratorFunction.prototype%",
      "%AsyncGeneratorPrototype%",
      "%AsyncIteratorPrototype%",
    ].filter((name) => {
      const prototype = names.get(name);
      return prototype === undefined || !captured.includes(prototype);
    });
    expect(missing).toEqual([]);
  });
});
