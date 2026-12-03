import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import { afterAll, describe, expect, it } from "vitest";

const script = fileURLToPath(new URL("../scripts/cost-coverage.mjs", import.meta.url));

const index = [
  'export { alpha, beta as renamed } from "./a.js";',
  'export type { Shape } from "./a.js";',
  'export { type Other, gamma } from "./a.js";',
  'export { maxActorDepth } from "./request.js";',
].join("\n");

const directories: string[] = [];

afterAll(() => {
  for (const directory of directories) rmSync(directory, { recursive: true, force: true });
});

function run(
  costTest: string,
  args: string[] = ["--strict"],
  indexSource = index,
  env: Record<string, string> = {},
) {
  const directory = mkdtempSync(join(tmpdir(), "cost-coverage-"));
  directories.push(directory);
  mkdirSync(join(directory, "src"));
  mkdirSync(join(directory, "test"));
  const indexFile = join(directory, "src", "index.ts");
  const testFile = join(directory, "test", "cost.test.ts");
  writeFileSync(indexFile, indexSource);
  writeFileSync(testFile, costTest);
  const result = spawnSync(process.execPath, [script, ...args, indexFile, testFile], {
    encoding: "utf8",
    env: { ...process.env, COST_COVERAGE_STRICT: "", ...env },
  });
  return { status: result.status, stdout: result.stdout, stderr: result.stderr };
}

describe("cost coverage check", () => {
  it("fails in strict mode and names an evaluator without a cost test", () => {
    const result = run("alpha(1);\nrenamed(2);\n");
    expect(result.status).toBe(1);
    expect(result.stdout).toContain("no cost test calls gamma");
    expect(result.stdout).not.toContain("calls alpha");
    expect(result.stdout).not.toContain("calls renamed");
  });

  it("passes when every evaluator is called and skips types and excluded names", () => {
    const result = run("alpha(1);\nrenamed(2);\ngamma?.(3);\n");
    expect(result.status).toBe(0);
    expect(result.stdout).toContain("3 of 3 evaluators");
    expect(result.stdout).not.toContain("Shape");
    expect(result.stdout).not.toContain("maxActorDepth");
  });

  it("does not count a call in a comment, a string or a declaration", () => {
    const costTest = [
      "// alpha(1)",
      "/* renamed(2) */",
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

  it("reads multi-line export lists with comments in the braces", () => {
    const source = [
      "export {",
      "  // first",
      "  alpha, /* second */ beta,",
      "} from './a.js';",
    ].join("\n");
    const result = run("alpha(1);", ["--strict"], source);
    expect(result.status).toBe(1);
    expect(result.stdout).toContain("no cost test calls beta");
    expect(result.stdout).toContain("1 of 2");
  });

  it("reads export const, let, function, class and enum forms", () => {
    const source = [
      "export const one = 1, two: Map<string, number> = new Map();",
      "export let three = { a: 1,",
      "  b: 2 };",
      "export async function four() {}",
      "export abstract class Five {}",
      "export const enum Six { A }",
      "export declare function seven(): void;",
      "export namespace Eight {}",
      "export interface Shape { x: number }",
      "export type Alias = string;",
    ].join("\n");
    const result = run("", ["--strict"], source);
    expect(result.status).toBe(1);
    for (const name of ["one", "two", "three", "four", "Five", "Six", "seven", "Eight"]) {
      expect(result.stdout).toContain(`no cost test calls ${name} `);
    }
    expect(result.stdout).toContain("8 missing");
  });

  it("counts a call on a namespace import of the index and no other property call", () => {
    const covered = run(
      'import * as pk from "../src/index.js";\npk.alpha(1);\nawait pk.renamed?.(2);\n',
    );
    expect(covered.stdout).not.toContain("calls alpha");
    expect(covered.stdout).not.toContain("calls renamed");
    const dynamic = run('const api = await import("../src/index.js");\napi.alpha(1);\n');
    expect(dynamic.stdout).not.toContain("calls alpha");
    const other = run(
      'import * as fs from "node:fs";\nfs.alpha(1);\nhash.update(1).renamed("hex");\n',
    );
    expect(other.status).toBe(1);
    expect(other.stdout).toContain("no cost test calls alpha");
    expect(other.stdout).toContain("no cost test calls renamed");
  });

  it("does not count a longer name, and counts a generic call", () => {
    const result = run("myalpha(1);\nalphaTwo(2);\nrenamed<Shape>(3);\n");
    expect(result.stdout).toContain("no cost test calls alpha");
    expect(result.stdout).not.toContain("calls renamed");
  });

  it("counts a call inside a template expression, also nested", () => {
    const result = run(
      'const a = `x ${alpha(1)} y`;\nconst b = `p ${ f(`q ${gamma(2)}`, "`") } r`;\n',
    );
    expect(result.stdout).not.toContain("calls alpha");
    expect(result.stdout).not.toContain("calls gamma");
    expect(result.stdout).toContain("no cost test calls renamed");
  });

  it("parses a regex literal before a call on the same line", () => {
    const result = run(
      'const ok = /\\//.test(s) && alpha(1);\nconst q = /"/.test(s) && renamed(2);\ngamma(3);\n',
    );
    expect(result.status).toBe(0);
  });

  it("exits 2 for an unsupported export form or an unknown option", () => {
    for (const source of ["export default function () {}", "export const { p, q } = obj;"]) {
      const result = run("alpha(1);", [], source);
      expect(result.status).toBe(2);
      expect(result.stderr).toContain("unsupported export form");
    }
    const flag = run("alpha(1);", ["--stirct"]);
    expect(flag.status).toBe(2);
    expect(flag.stderr).toContain("unknown option");
  });

  it("fails on a missing name when COST_COVERAGE_STRICT=1", () => {
    const result = run("", [], index, { COST_COVERAGE_STRICT: "1" });
    expect(result.status).toBe(1);
  });

  it("does not count a method definition in an object or a class", () => {
    const costTest = [
      "const double = { alpha(x) { return x; }, async renamed(x): Promise<number> { return 1; } };",
      "class Fake { static gamma<T>(x: T): T { return x; } get delta() { return 1; } }",
    ].join("\n");
    const result = run(costTest);
    expect(result.status).toBe(1);
    for (const name of ["alpha", "renamed", "gamma"]) {
      expect(result.stdout).toContain(`no cost test calls ${name} `);
    }
  });

  it("still counts a call that is followed by a block or a ternary", () => {
    const result = run("if (ok) { alpha(1) }\nconst v = ok ? renamed(2) : { a: 1 };\ngamma(3);\n");
    expect(result.status).toBe(0);
  });

  it("counts a call in a condition and in a return statement", () => {
    const result = run(
      "if (alpha(x)) {\n  return 1;\n}\nfunction f() { return renamed(x); }\nfunction g() { return gamma(x) }\n",
    );
    expect(result.status).toBe(0);
  });

  it("counts a namespace import only if it names the index file", () => {
    for (const path of ["../src/testing/index.js", "./other/index.js", "../src/other.js"]) {
      const result = run(`import * as x from "${path}";\nx.alpha(1);\n`);
      expect(result.stdout).toContain("no cost test calls alpha");
    }
    for (const path of ["../src/index.js", "../src/index.ts", "../src/index"]) {
      const result = run(`import * as x from "${path}";\nx.alpha(1);\n`);
      expect(result.stdout).not.toContain("calls alpha");
    }
  });

  it("does not count a nested property call or a non-awaited import", () => {
    const nested = run('import * as x from "../src/index.js";\nx.y.alpha(1);\n');
    expect(nested.stdout).toContain("no cost test calls alpha");
    const lazy = run('const x = import("../src/index.js");\nx.alpha(1);\n');
    expect(lazy.stdout).toContain("no cost test calls alpha");
  });

  it("reads non-ASCII names and a comparison in an initializer", () => {
    const source = "export const café = 1;\nexport const a = b < c, d = 2;";
    const result = run("", ["--strict"], source);
    for (const name of ["café", "a", "d"]) {
      expect(result.stdout).toContain(`no cost test calls ${name} `);
    }
  });

  it("exits 2 for a default export in a list and for three file arguments", () => {
    const list = run("alpha(1);", [], "export { alpha as default };");
    expect(list.status).toBe(2);
    expect(list.stderr).toContain("unsupported export form");
    const three = spawnSync(process.execPath, [script, "a", "b", "c"], { encoding: "utf8" });
    expect(three.status).toBe(2);
    expect(three.stderr).toContain("at most two files");
  });
});
