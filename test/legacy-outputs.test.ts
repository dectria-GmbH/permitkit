import { readFileSync } from "node:fs";

import { describe, expect, it } from "vitest";

import * as permitkit from "../src/index.js";
import { legacyGroups, legacyLines } from "./legacy-outputs.js";

describe("outputs on inputs without list properties", () => {
  // The hashes in the fixture came from a build of release 0.2.0 (418d6fa), before list
  // properties existed. Catalogues, policies and requests without lists must give the same
  // decisions, explanations, digests, action lists, filters and records, also near the work
  // bound of scopeFilter().
  it("match release 0.2.0", { timeout: 600_000 }, () => {
    const recorded = readFileSync(new URL("./legacy-outputs/0.2.0.txt", import.meta.url), "utf8");
    const expected = recorded.trimEnd().split("\n");
    const actual = legacyLines(permitkit, legacyGroups());
    expect(actual.length).toBe(expected.length);
    const differing = actual.filter((line, index) => line !== expected[index]);
    expect(differing).toEqual([]);
  });
});
