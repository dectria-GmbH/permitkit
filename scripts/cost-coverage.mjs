// Warns when a public evaluator has no worst-case cost test.
//
// An evaluator is a runtime export of src/index.ts that walks policy or request data at call
// time. Every such export must be called in test/cost.test.ts. The export list comes from the
// text of src/index.ts, not from the built module: the check then runs before the build, needs
// no import side effects, and sees the same names that a reviewer sees in the file.
//
// Usage: node scripts/cost-coverage.mjs [--strict] [index file] [cost test file]
//   A call counts if it is bare (`name(`, `name<T>(`) or on a namespace import of the index.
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
  ["permissionOf", "joins two strings of its argument; walks no policy or list"],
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

const regexKeywords = new Set([
  "return",
  "typeof",
  "instanceof",
  "in",
  "of",
  "new",
  "delete",
  "void",
  "throw",
  "case",
  "do",
  "else",
  "yield",
  "await",
]);

/**
 * Removes comments, blanks string and regex literals and keeps the code inside template
 * expressions (`${ ... }`), so a name in a comment or a string is not seen as a call but a call
 * in a template expression is. Newlines stay, so line numbers match. With keepStrings, string
 * content stays (used to read import paths). A slash starts a regex literal after an operator,
 * an opening bracket, a keyword or at the start; after a name, a number, `)` or `]` it divides.
 */
export function sanitize(source, keepStrings = false) {
  let i = 0;

  function skipString(quote) {
    let text = "";
    i += 1;
    while (i < source.length && source[i] !== quote) {
      if (source[i] === "\\") {
        text += source.slice(i, i + 2);
        i += 2;
      } else {
        if (source[i] === "\n") throw new UsageError("unterminated string literal");
        text += source[i];
        i += 1;
      }
    }
    if (i >= source.length) throw new UsageError("unterminated string literal");
    i += 1;
    return quote + (keepStrings ? text : "") + quote;
  }

  function skipTemplate() {
    let out = "`";
    i += 1;
    while (i < source.length && source[i] !== "`") {
      if (source[i] === "\\") {
        i += 2;
      } else if (source[i] === "$" && source[i + 1] === "{") {
        i += 2;
        out += " " + code(true) + " ";
        i += 1;
      } else {
        out += source[i] === "\n" ? "\n" : "";
        i += 1;
      }
    }
    if (i >= source.length) throw new UsageError("unterminated template literal");
    i += 1;
    return out + "`";
  }

  function skipRegex() {
    let inClass = false;
    i += 1;
    while (i < source.length) {
      const char = source[i];
      if (char === "\n") throw new UsageError("unterminated regex literal");
      if (char === "\\") i += 1;
      else if (char === "[") inClass = true;
      else if (char === "]") inClass = false;
      else if (char === "/" && !inClass) break;
      i += 1;
    }
    if (i >= source.length) throw new UsageError("unterminated regex literal");
    i += 1;
    while (i < source.length && /[\w$]/.test(source[i])) i += 1;
    return "0";
  }

  function code(inExpression) {
    let out = "";
    let depth = 0;
    let previous = "";
    while (i < source.length) {
      const char = source[i];
      const next = source[i + 1];
      if (inExpression && char === "}" && depth === 0) return out;
      if (char === "/" && next === "/") {
        while (i < source.length && source[i] !== "\n") i += 1;
      } else if (char === "/" && next === "*") {
        const end = source.indexOf("*/", i + 2);
        if (end === -1) throw new UsageError("unterminated block comment");
        out += source.slice(i, end + 2).replace(/[^\n]/g, " ");
        i = end + 2;
      } else if (char === '"' || char === "'") {
        out += skipString(char);
        previous = "0";
      } else if (char === "`") {
        out += skipTemplate();
        previous = "0";
      } else if (char === "/") {
        const isRegex =
          previous === "" ||
          regexKeywords.has(previous) ||
          (previous.length === 1 && !/[\w$)\]}]/.test(previous));
        if (isRegex) {
          out += skipRegex();
          previous = "0";
        } else {
          out += char;
          previous = char;
          i += 1;
        }
      } else if (/[\w$]/.test(char)) {
        const start = i;
        while (i < source.length && /[\w$]/.test(source[i])) i += 1;
        previous = source.slice(start, i);
        out += previous;
      } else {
        if (char === "{") depth += 1;
        if (char === "}") depth -= 1;
        out += char;
        if (!/\s/.test(char)) previous = char;
        i += 1;
      }
    }
    if (inExpression) throw new UsageError("unterminated template expression");
    return out;
  }

  return code(false);
}

function lineOf(code, index) {
  return code.slice(0, index).split("\n").length;
}

/**
 * Names of the runtime (non-type) exports of an index module. Every statement-level `export`
 * must be understood; any other form throws, so a new form cannot drop a name silently.
 */
export function runtimeExports(indexSource) {
  const code = sanitize(indexSource);
  const names = new Set();
  let depth = 0;
  for (let at = 0; at < code.length; at += 1) {
    if (code[at] === "{") depth += 1;
    else if (code[at] === "}") depth -= 1;
    else if (
      depth === 0 &&
      /^export(?![\w$])/.test(code.slice(at, at + 7)) &&
      !/[\w$.]/.test(code[at - 1] ?? " ")
    ) {
      const fail = () => {
        throw new UsageError(
          `unsupported export form at line ${lineOf(code, at)}: ${code.slice(at, code.indexOf("\n", at) === -1 ? undefined : code.indexOf("\n", at)).trim()}`,
        );
      };
      readExport(code, at + 6, names, fail);
    }
  }
  return [...names];
}

function readExport(code, from, names, fail) {
  const rest = code.slice(from);
  let match = /^\s*\{([^}]*)\}/.exec(rest);
  if (match) {
    for (const specifier of match[1].split(",")) {
      const text = specifier.trim();
      if (text === "" || /^type\s/.test(text)) continue;
      const exported = text.split(/\s+as\s+/).pop();
      if (!/^[\w$]+$/.test(exported)) fail();
      names.add(exported);
    }
    return;
  }
  match = /^\s*(?:declare\s+)?(?:type|interface)\s/.exec(rest);
  if (match) return;
  match =
    /^\s*(?:declare\s+)?(?:(?:async\s+)?function\s*\*?|(?:abstract\s+)?class|(?:const\s+)?enum|namespace|module)\s*([\w$]+)/.exec(
      rest,
    );
  if (match) {
    names.add(match[1]);
    return;
  }
  match = /^\s*(?:declare\s+)?(?:const|let|var)\s+/.exec(rest);
  if (match) {
    readDeclarators(code, from + match[0].length, names, fail);
    return;
  }
  fail();
}

/** Reads `a = 1, b: T = f(x), c` after const, let or var; destructuring is not supported. */
function readDeclarators(code, from, names, fail) {
  let at = from;
  for (;;) {
    const name = /^\s*([\w$]+)/.exec(code.slice(at));
    if (!name) fail();
    names.add(name[1]);
    at += name[0].length;
    let depth = 0;
    let comma = false;
    while (at < code.length) {
      const char = code[at];
      if (char === "=" && code[at + 1] === ">") {
        at += 2;
        continue;
      }
      if ("([{<".includes(char)) depth += 1;
      else if (")]}>".includes(char)) depth -= 1;
      else if (depth <= 0 && char === ",") {
        comma = true;
        at += 1;
        break;
      } else if (depth <= 0 && char === ";") break;
      else if (depth <= 0 && char === "\n") {
        const before = code.slice(from, at).trimEnd().slice(-1);
        const after = code.slice(at).trimStart()[0] ?? "";
        if (!",=+-*/%&|?:.<>(".includes(before) && !".?+-*/%&|:".includes(after)) break;
      }
      at += 1;
    }
    if (!comma) return;
  }
}

/** Names that the test source binds to the namespace of the index module. */
function namespaceNames(testSource, indexTail) {
  const code = sanitize(testSource, true);
  const path = String.raw`(["'])([^"']*)\2`;
  const found = new Set();
  const forms = [
    new RegExp(String.raw`import\s*\*\s*as\s+([\w$]+)\s+from\s*${path}`, "g"),
    new RegExp(
      String.raw`(?:const|let|var)\s+([\w$]+)\s*=\s*(?:await\s+)?import\s*\(\s*${path}\s*\)`,
      "g",
    ),
  ];
  for (const form of forms) {
    for (const match of code.matchAll(form)) {
      if (indexTail.test(match[3])) found.add(match[1]);
    }
  }
  return [...found];
}

/**
 * True if the test source calls the export: a bare call `name(` or `name<T>(`, or a call on a
 * namespace import of the index (`pk.name(`). Another `.name(` (for example a hash `.digest(`)
 * is a different function and does not count.
 */
export function callsName(testSource, name, indexTail = /(?:^|\/)index(?:\.[jt]s)?$/) {
  const code = sanitize(testSource);
  const escaped = name.replace(/\$/g, "\\$");
  const tail = String.raw`\s*(?:<[^()]*?>)?\s*(?:\?\.)?\(`;
  const patterns = [new RegExp(String.raw`(?<![\w$.])${escaped}${tail}`, "g")];
  for (const space of namespaceNames(testSource, indexTail)) {
    const receiver = space.replace(/\$/g, "\\$");
    patterns.push(new RegExp(String.raw`(?<![\w$.])${receiver}\s*\??\.\s*${escaped}${tail}`, "g"));
  }
  for (const pattern of patterns) {
    for (const match of code.matchAll(pattern)) {
      if (!/\bfunction\s*\*?\s*$/.test(code.slice(0, match.index))) return true;
    }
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
  const flags = argv.filter((arg) => arg.startsWith("--"));
  const unknown = flags.find((flag) => flag !== "--strict");
  if (unknown !== undefined) throw new UsageError(`unknown option ${unknown}`);
  const strict = flags.length > 0 || process.env.COST_COVERAGE_STRICT === "1";
  const paths = argv.filter((arg) => !arg.startsWith("--"));
  if (paths.length > 2) throw new UsageError("expected at most two files: index, cost test");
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
