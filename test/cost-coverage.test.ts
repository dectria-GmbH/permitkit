import { spawnSync } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import { describe, expect, it } from "vitest";

const script = fileURLToPath(new URL("../scripts/cost-coverage.mjs", import.meta.url));

const index = [
  'export { alpha, beta as renamed } from "./a.js";',
  'export type { Shape } from "./a.js";',
  'export { type Other, gamma } from "./a.js";',
  'export { maxActorDepth } from "./request.js";',
].join("\n");

function run(costTest: string, args: string[] = ["--strict"], indexSource = index) {
  const directory = mkdtempSync(join(tmpdir(), "cost-coverage-"));
  const indexFile = join(directory, "index.ts");
  const testFile = join(directory, "cost.test.ts");
  writeFileSync(indexFile, indexSource);
  writeFileSync(testFile, costTest);
  const result = spawnSync(process.execPath, [script, ...args, indexFile, testFile], {
    encoding: "utf8",
  });
  return { status: result.status, stdout: result.stdout, stderr: result.stderr };
}

describe("cost coverage check", () => {
  it("fails in strict mode and names an evaluator without a cost test", () => {
    const result = run("alpha(1);\napi.renamed(2);\n");
    expect(result.status).toBe(1);
    expect(result.stdout).toContain("no cost test calls gamma");
    expect(result.stdout).not.toContain("calls alpha");
    expect(result.stdout).not.toContain("calls renamed");
  });

  it("passes when every evaluator is called and skips types and excluded names", () => {
    const result = run("alpha(1);\napi.renamed(2);\ngamma?.(3);\n");
    expect(result.status).toBe(0);
    expect(result.stdout).toContain("3 of 3 evaluators");
    expect(result.stdout).not.toContain("Shape");
    expect(result.stdout).not.toContain("maxActorDepth");
  });

  it("does not count a call in a comment, a string or a declaration", () => {
    const costTest = [
      "// alpha(1)",
      "/* api.renamed(2) */",
      'const text = "gamma(3)";',
      "const tpl = `alpha(${1})`;",
      "function gamma(value: number) { return value; }",
    ].join("\n");
    const result = run(costTest);
    expect(result.status).toBe(1);
    for (const name of ["alpha", "renamed", "gamma"]) {
      expect(result.stdout).toContain(`no cost test calls ${name}`);
    }
  });

  it("only warns without --strict", () => {
    const result = run("", []);
    expect(result.status).toBe(0);
    expect(result.stdout).toContain("no cost test calls alpha");
    expect(result.stdout).toContain("3 missing");
  });

  it("exits 2 with a message for an unreadable or unsupported file", () => {
    const missing = spawnSync(process.execPath, [script, "/nonexistent/index.ts", "/x"], {
      encoding: "utf8",
    });
    expect(missing.status).toBe(2);
    expect(missing.stderr).toContain("cannot read");
    const star = run("alpha(1);", [], 'export * from "./a.js";');
    expect(star.status).toBe(2);
    expect(star.stderr).toContain("export *");
  });
});
