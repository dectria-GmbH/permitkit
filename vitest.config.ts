import { fileURLToPath } from "node:url";

import { defineConfig } from "vitest/config";

export default defineConfig({
  resolve: {
    // package.json maps this import into dist (see "imports"); the tests run on the source.
    alias: {
      "#async-generator-shape": fileURLToPath(
        new URL("./src/async-generator-shape.ts", import.meta.url),
      ),
    },
  },
  test: {
    include: ["test/**/*.test.ts"],
    environment: "node",
    projects: [
      { extends: true, test: { name: "node", provide: { plainDataRuntime: "node" } } },
      {
        // The whole suite again, with src/plain.ts on the path for runtimes without node:util.
        extends: true,
        test: {
          name: "portable",
          setupFiles: ["test/setup/portable-runtime.ts"],
          provide: { plainDataRuntime: "portable" },
        },
      },
    ],
  },
});
