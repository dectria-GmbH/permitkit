// Reports each dependency whose latest release has a higher major version than the installed one.
// It warns and exits 0, so a registry release cannot fail a pull request. With --strict, or with
// OUTDATED_STRICT=1, it exits 1 when a major is outdated. Exit 2 means the check itself failed:
// pnpm did not run, or its output is not the JSON report.
// Not part of `pnpm check`: the result depends on the registry, not on the change under review.
import { spawnSync } from "node:child_process";
import { pathToFileURL } from "node:url";

/** The leading number of a version such as "4.11.0", or null if there is none. */
export function majorOf(version) {
  const match = /^v?(\d+)(?:\.|$|-|\+)/.exec(String(version));
  return match ? Number(match[1]) : null;
}

/** The packages of a `pnpm outdated --format json` report whose latest major is higher. */
export function outdatedMajors(report) {
  const found = [];
  for (const [name, entry] of Object.entries(report)) {
    const current = majorOf(entry?.current);
    const latest = majorOf(entry?.latest);
    if (current === null || latest === null || latest <= current) continue;
    found.push({ name, current: entry.current, latest: entry.latest });
  }
  return found;
}

/**
 * Turns the result of the pnpm call into output lines and an exit code. `pnpm outdated` exits 1
 * when anything is outdated, so exit 0 and 1 both carry a report; any other status does not.
 * It also exits 1, with no report, when the registry fails.
 */
export function evaluate({ status, stdout, stderr = "", error }, { strict, github }) {
  // A failed check is an error annotation on GitHub Actions, a plain line elsewhere.
  const failed = (text) => ({ code: 2, lines: [`${github ? "::error::" : ""}${text}`] });
  if (error) return failed(`outdated-majors: pnpm did not run: ${error.message}`);
  if (status !== 0 && status !== 1) {
    return failed(`outdated-majors: pnpm outdated exited with status ${status}`);
  }
  if (status === 1 && stdout.trim() === "") {
    const reason = stderr.trim().split("\n")[0] || "no output";
    return failed(`outdated-majors: pnpm outdated failed: ${reason}`);
  }
  let report;
  try {
    report = stdout.trim() === "" ? {} : JSON.parse(stdout);
  } catch (parseError) {
    return failed(`outdated-majors: pnpm output is not JSON: ${parseError.message}`);
  }
  if (report === null || typeof report !== "object" || Array.isArray(report)) {
    return failed("outdated-majors: pnpm output is not a package report");
  }
  const found = outdatedMajors(report);
  const lines = found.map(({ name, current, latest }) => {
    const text = `${name} ${current} has a newer major: ${latest}`;
    return github ? `::warning::${text}` : `warning: ${text}`;
  });
  return { code: strict && found.length > 0 ? 1 : 0, lines };
}

function main() {
  const result = spawnSync("pnpm", ["outdated", "--format", "json"], {
    encoding: "utf8",
    maxBuffer: 16 * 1024 * 1024,
  });
  const { code, lines } = evaluate(result, {
    strict: process.argv.includes("--strict") || process.env.OUTDATED_STRICT === "1",
    github: process.env.GITHUB_ACTIONS === "true",
  });
  for (const line of lines) process.stdout.write(`${line}\n`);
  process.exitCode = code;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) main();
