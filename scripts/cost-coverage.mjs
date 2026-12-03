// Warns when a public evaluator has no worst-case cost test.
//
// An evaluator is a runtime export of src/index.ts that walks policy or request data at call
// time. Every such export must be called in test/cost.test.ts. The export list comes from the
// text of src/index.ts, not from the built module: the check then runs before the build, needs
// no import side effects, and sees the same names that a reviewer sees in the file.
//
// Usage: node scripts/cost-coverage.mjs [--strict] [index file] [cost test file]
//   default: warn mode, one line per missing name, exit 0.
//   --strict (or COST_COVERAGE_STRICT=1): exit 1 if any name is missing.
//   unreadable file or unsupported syntax: exit 2.
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

/**
 * Runtime exports that are not evaluators. Everything else exported from src/index.ts needs a
 * cost test, so a new export is reported until it is covered or listed here with a reason.
 */
const notEvaluators = new Map([
  ["isCatalog", "type guard: one WeakSet lookup, no walk over input"],
  ["isCompiledPolicy", "type guard: one internal slot lookup, no walk over input"],
  ["permissionOf", "joins two strings that a validated request already holds"],
  ["maxActorDepth", "constant"],
  ["policySchemaVersion", "constant"],
  ["plainDataRuntime", "constant: name of the selected runtime path"],
  ["approvalReasonCodes", "constant table"],
  ["approvalRejectionCodes", "constant table"],
  ["reasonCodes", "constant table"],
  ["reasonHints", "constant table"],
  ["PermitkitError", "error class: holds a code and a message"],
]);

class UsageError extends Error {}

/**
 * Replaces comments with spaces and the content of string and template literals with nothing, so
 * a name in a comment or a string is not seen as a call. Newlines stay. A regex literal that
 * holds a quote character is not handled; it would only hide or show text inside the literal.
 */
export function stripCommentsAndStrings(source) {
  let out = "";
  let i = 0;
  while (i < source.length) {
    const char = source[i];
    const next = source[i + 1];
    if (char === "/" && next === "/") {
      while (i < source.length && source[i] !== "\n") i += 1;
    } else if (char === "/" && next === "*") {
      const end = source.indexOf("*/", i + 2);
      if (end === -1) throw new UsageError("unterminated block comment");
      out += source.slice(i, end + 2).replace(/[^\n]/g, " ");
      i = end + 2;
    } else if (char === '"' || char === "'" || char === "`") {
      out += char;
      i += 1;
      while (i < source.length && source[i] !== char) i += source[i] === "\\" ? 2 : 1;
      if (i >= source.length) throw new UsageError("unterminated string literal");
      out += char;
      i += 1;
    } else {
      out += char;
      i += 1;
    }
  }
  return out;
}

/** Names of the runtime (non-type) exports of an index module. */
export function runtimeExports(indexSource) {
  const code = stripCommentsAndStrings(indexSource);
  const names = new Set();
  if (/export\s*\*/.test(code)) throw new UsageError("`export *` is not supported in the index");
  for (const match of code.matchAll(/export\s*(?!type\b)\{([^}]*)\}/g)) {
    for (const specifier of match[1].split(",")) {
      const text = specifier.trim();
      if (text === "" || /^type\s/.test(text)) continue;
      const exported = text.split(/\s+as\s+/).pop();
      if (!/^[\w$]+$/.test(exported)) throw new UsageError(`cannot read export "${text}"`);
      names.add(exported);
    }
  }
  for (const match of code.matchAll(
    /export\s+(?:async\s+)?(?:function\*?|const|let|var|class)\s+([\w$]+)/g,
  )) {
    names.add(match[1]);
  }
  return [...names];
}

/** True if the test source calls `name(` or `.name(` outside comments and strings. */
export function callsName(testSource, name) {
  const code = stripCommentsAndStrings(testSource);
  const escaped = name.replace(/\$/g, "\\$");
  const call = new RegExp(`(?<![\\w$])${escaped}\\s*(?:\\?\\.)?\\(`, "g");
  for (const match of code.matchAll(call)) {
    const before = code.slice(0, match.index);
    if (!/\bfunction\s*\*?\s*$/.test(before)) return true;
  }
  return false;
}

function read(path) {
  try {
    return readFileSync(path, "utf8");
  } catch (error) {
    throw new UsageError(`cannot read ${path}: ${error.code ?? error.message}`);
  }
}

function main(argv) {
  const strict = argv.includes("--strict") || process.env.COST_COVERAGE_STRICT === "1";
  const paths = argv.filter((arg) => !arg.startsWith("--"));
  const indexPath = paths[0] ?? fileURLToPath(new URL("../src/index.ts", import.meta.url));
  const testPath = paths[1] ?? fileURLToPath(new URL("../test/cost.test.ts", import.meta.url));

  const evaluators = runtimeExports(read(indexPath)).filter((name) => !notEvaluators.has(name));
  if (evaluators.length === 0) throw new UsageError(`no evaluator found in ${indexPath}`);
  const testSource = read(testPath);
  const missing = evaluators.filter((name) => !callsName(testSource, name));

  for (const name of missing) {
    console.log(`cost-coverage: no cost test calls ${name} (src/index.ts export)`);
  }
  console.log(
    `cost-coverage: ${evaluators.length - missing.length} of ${evaluators.length} evaluators have a cost test, ${missing.length} missing${strict ? " (strict)" : " (warn only)"}`,
  );
  return strict && missing.length > 0 ? 1 : 0;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  try {
    process.exitCode = main(process.argv.slice(2));
  } catch (error) {
    console.error(`cost-coverage: ${error.message}`);
    process.exitCode = 2;
  }
}
