// Bundles an entry that imports every export of the built package root and fails if the bundle
// holds any module outside dist: permitkit has no runtime dependency, and a Worker must not ship
// one by accident. It also fails if package.json lists a runtime dependency, or if the bundle
// holds Zod code. A control bundle that imports a dependency shows that the module check can
// fail. Rolldown comes through vitest's vite; permitkit has no direct bundler dependency.
//
// Hermes (React Native) cannot compile async generator syntax. The check parses every file in
// dist and fails if a file other than the "default" target of `#async-generator-shape` holds an
// async generator. It also bundles every export with the react-native condition, as Metro does,
// and fails if that bundle holds one. Controls show that the parser finds the one in the default
// target and in the default bundle.
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { fileURLToPath, pathToFileURL } from "node:url";

const root = createRequire(import.meta.url);
const vite = createRequire(root.resolve("vitest/package.json")).resolve("vite/package.json");
const { rolldown } = await import(pathToFileURL(createRequire(vite).resolve("rolldown")).href);
const { parseAst } = await import(
  pathToFileURL(createRequire(vite).resolve("rolldown/parseAst")).href
);

const packageRoot = fileURLToPath(new URL("../dist/index.js", import.meta.url));
const distDirectory = fileURLToPath(new URL("../dist/", import.meta.url));
const zodCode = /\b(ZodError|ZodType|ZodObject|ZodString)\b/;

async function bundle(entry, options = {}) {
  // Every module that the bundler loaded, also one whose code the bundle drops after inlining.
  const loaded = [];
  const build = await rolldown({
    input: "entry",
    platform: "node",
    ...options,
    external: [/^node:/],
    logLevel: "silent",
    plugins: [
      {
        name: "entry",
        resolveId: (id) => (id === "entry" ? id : null),
        load: (id) => (id === "entry" ? entry : null),
      },
      {
        name: "record",
        transform: (_code, id) => {
          loaded.push(id);
          return null;
        },
      },
    ],
  });
  const { output } = await build.generate({ format: "esm", minify: true });
  await build.close();
  const chunks = output.filter((item) => item.type === "chunk");
  const code = chunks.map((chunk) => chunk.code).join("\n");
  const modules = chunks.flatMap((chunk) => chunk.moduleIds);
  return { code, modules, loaded, bytes: Buffer.byteLength(code) };
}

const outsideDist = (modules) =>
  modules.filter((id) => id !== "entry" && !id.startsWith(distDirectory));

const manifest = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));
assert.deepEqual(manifest.dependencies ?? {}, {}, "package.json lists runtime dependencies");

const exported = Object.keys(await import(pathToFileURL(packageRoot).href));
assert.ok(exported.includes("decide") && exported.includes("evaluateApprovals"), "no exports");
const all = await bundle(
  `export { ${exported.join(", ")} } from ${JSON.stringify(packageRoot)};\n`,
);
assert.ok(all.modules.length > 10, "the bundle lists too few modules");
assert.deepEqual(outsideDist(all.modules), [], "the bundle includes modules outside dist");
assert.ok(!zodCode.test(all.code), "the bundle contains Zod code");

// Controls: the module check sees a dependency, and the Zod marker matches Zod code.
const dependency = JSON.stringify(root.resolve("fast-check"));
const control = await bundle(`export { assert } from ${dependency};\n`);
assert.ok(outsideDist(control.modules).length > 0, "control: a dependency is not found");
assert.ok(zodCode.test("class ZodObject {}"), "control: the Zod marker matches nothing");

// Async generator syntax, which Hermes cannot compile: only in the default target of
// `#async-generator-shape`, never in another dist file or in a react-native bundle.
/** The start offsets of the async generator functions and methods in the code. */
function asyncGenerators(code) {
  const found = [];
  const visit = (node) => {
    if (Array.isArray(node)) {
      for (const item of node) visit(item);
      return;
    }
    if (node === null || typeof node !== "object") return;
    if (/Function/.test(node.type) && node.async === true && node.generator === true) {
      found.push(node.start);
    }
    for (const key of Object.keys(node)) visit(node[key]);
  };
  visit(parseAst(code));
  return found;
}
const shapeImport = manifest.imports?.["#async-generator-shape"];
assert.ok(shapeImport?.default && shapeImport?.["react-native"], "no #async-generator-shape map");
const shapeFile = fileURLToPath(new URL(`../${shapeImport.default}`, import.meta.url));
const absentFile = fileURLToPath(new URL(`../${shapeImport["react-native"]}`, import.meta.url));
const distFiles = readdirSync(distDirectory, { recursive: true, withFileTypes: true })
  .filter((entry) => entry.isFile() && entry.name.endsWith(".js"))
  .map((entry) => `${entry.parentPath}/${entry.name}`.replace(/\/+/g, "/"));
assert.ok(distFiles.includes(shapeFile), `${shapeFile} is not in dist`);
const withAsyncGenerators = distFiles.filter(
  (file) => asyncGenerators(readFileSync(file, "utf8")).length > 0,
);
assert.ok(
  withAsyncGenerators.includes(shapeFile),
  "the default shape module holds no async generator",
);
assert.deepEqual(withAsyncGenerators, [shapeFile], "async generator syntax outside its module");

const testingRoot = fileURLToPath(new URL("../dist/testing/index.js", import.meta.url));
const testingExported = Object.keys(await import(pathToFileURL(testingRoot).href));
const reactNative = await bundle(
  `export { ${exported.join(", ")} } from ${JSON.stringify(packageRoot)};\n` +
    `export { ${testingExported.join(", ")} } from ${JSON.stringify(testingRoot)};\n`,
  { platform: "neutral", resolve: { conditionNames: ["react-native", "import", "default"] } },
);
assert.deepEqual(asyncGenerators(reactNative.code), [], "react-native bundle: async generator");
assert.ok(reactNative.loaded.includes(absentFile), "react-native bundle: no absent shape");
assert.ok(!reactNative.loaded.includes(shapeFile), "react-native bundle: async generator module");
// Control: a browser bundle takes the real async generator module. A condition other than
// react-native must not pick the absent module, which would drop the check in every web build.
const browser = await bundle(
  `export { ${exported.join(", ")} } from ${JSON.stringify(packageRoot)};\n`,
  { platform: "browser" },
);
assert.ok(browser.loaded.includes(shapeFile), "browser bundle: no async generator module");
assert.ok(!browser.loaded.includes(absentFile), "browser bundle: the absent shape module");
// Controls: the default bundle takes the async generator module, and the parser finds it there.
assert.ok(all.modules.includes(shapeFile), "control: the default bundle has no shape module");
assert.ok(asyncGenerators(all.code).length > 0, "control: no async generator found");

console.log(
  `bundle ok: all ${exported.length} exports ${all.bytes} bytes, ${all.modules.length} modules; ` +
    `react-native bundle without async generators, ${reactNative.bytes} bytes`,
);
