/**
 * An async generator function for src/intrinsics.ts. ECMAScript reaches
 * %AsyncGeneratorFunction.prototype%, %AsyncGeneratorPrototype% and %AsyncIteratorPrototype% only
 * through async generator syntax. Hermes cannot compile that syntax, so under the `react-native`
 * condition the `imports` map in package.json loads src/async-generator-shape-absent.ts instead.
 * Only this module may hold async generator syntax: `pnpm bundle-check` fails on any other.
 */
async function* shape(): AsyncGenerator<number> {
  yield 0;
}

export const asyncGeneratorShape: (() => AsyncGenerator<number>) | undefined = shape;
