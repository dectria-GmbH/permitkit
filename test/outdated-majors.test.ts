import { spawnSync } from "node:child_process";
import { describe, expect, it } from "vitest";

import { evaluate, majorOf, outdatedMajors } from "../scripts/outdated-majors.mjs";

const report = {
  "@types/node": { current: "24.19.2", latest: "26.6.11", wanted: "24.19.2" },
  vitest: { current: "5.1.1", latest: "5.1.2", wanted: "5.1.1" },
  oxlint: { current: "1.94.0", latest: "2.0.0", wanted: "1.94.0" },
};
const plain = { strict: false, github: false };

describe("outdated majors", () => {
  it("reads the leading number of a version", () => {
    expect(majorOf("26.6.11")).toBe(26);
    expect(majorOf("v7.0.2")).toBe(7);
    expect(majorOf("12")).toBe(12);
    expect(majorOf("latest")).toBeNull();
    expect(majorOf(undefined)).toBeNull();
  });

  it("lists only packages whose latest major is higher", () => {
    expect(outdatedMajors(report).map((entry) => entry.name)).toEqual(["@types/node", "oxlint"]);
  });

  it("skips entries without a readable current or latest version", () => {
    expect(outdatedMajors({ a: { latest: "2.0.0" }, b: { current: "1.0.0" }, c: null })).toEqual(
      [],
    );
  });

  it("warns and exits 0 when a major is outdated", () => {
    const result = evaluate({ status: 1, stdout: JSON.stringify(report) }, plain);
    expect(result.code).toBe(0);
    expect(result.lines).toEqual([
      "warning: @types/node 24.19.2 has a newer major: 26.6.11",
      "warning: oxlint 1.94.0 has a newer major: 2.0.0",
    ]);
  });

  it("writes workflow annotations on GitHub Actions", () => {
    const result = evaluate(
      { status: 1, stdout: JSON.stringify(report) },
      { ...plain, github: true },
    );
    expect(result.lines[0]).toBe("::warning::@types/node 24.19.2 has a newer major: 26.6.11");
  });

  it("exits 1 in strict mode only when a major is outdated", () => {
    const strict = { strict: true, github: false };
    expect(evaluate({ status: 1, stdout: JSON.stringify(report) }, strict).code).toBe(1);
    const minorOnly = { vitest: report.vitest };
    expect(evaluate({ status: 1, stdout: JSON.stringify(minorOnly) }, strict).code).toBe(0);
  });

  it("treats exit 0 with empty or empty-object output as nothing outdated", () => {
    expect(evaluate({ status: 0, stdout: "" }, plain)).toEqual({ code: 0, lines: [] });
    expect(evaluate({ status: 0, stdout: "{}" }, plain)).toEqual({ code: 0, lines: [] });
  });

  it("exits 2 when pnpm fails, does not run, or prints something else", () => {
    expect(evaluate({ status: 3, stdout: "{}" }, plain).code).toBe(2);
    expect(evaluate({ status: null, stdout: "", error: new Error("ENOENT") }, plain).code).toBe(2);
    expect(evaluate({ status: 1, stdout: "not json" }, plain).code).toBe(2);
    expect(evaluate({ status: 1, stdout: "[]" }, plain).code).toBe(2);
    expect(evaluate({ status: 1, stdout: "null" }, plain).code).toBe(2);
  });

  it("exits 2 when the registry fails, also in strict mode", () => {
    const failed = { status: 1, stdout: "", stderr: "Error: ERR_PNPM_OUTDATED_REGISTRY_ERROR\n" };
    expect(evaluate(failed, plain)).toEqual({
      code: 2,
      lines: ["outdated-majors: pnpm outdated failed: Error: ERR_PNPM_OUTDATED_REGISTRY_ERROR"],
    });
    expect(evaluate(failed, { strict: true, github: false }).code).toBe(2);
  });

  it("marks every exit-2 line as an error annotation on GitHub Actions only", () => {
    const github = { strict: false, github: true };
    const cases = [
      { status: null, stdout: "", error: new Error("ENOENT") },
      { status: 3, stdout: "{}" },
      { status: 1, stdout: "", stderr: "Error: ERR_PNPM_OUTDATED_REGISTRY_ERROR\n" },
      { status: 1, stdout: "not json" },
      { status: 1, stdout: "[]" },
    ];
    for (const input of cases) {
      const onGithub = evaluate(input, github);
      const elsewhere = evaluate(input, plain);
      expect(onGithub.code).toBe(2);
      expect(onGithub.lines).toEqual([`::error::${elsewhere.lines[0]}`]);
      expect(elsewhere.lines[0]).toMatch(/^outdated-majors: /);
    }
  });

  it("is a script that does nothing when imported", () => {
    const result = spawnSync(
      process.execPath,
      ["--input-type=module", "-e", 'await import("./scripts/outdated-majors.mjs")'],
      { cwd: new URL("..", import.meta.url), encoding: "utf8" },
    );
    expect(result.status).toBe(0);
    expect(result.stdout).toBe("");
  });
});
