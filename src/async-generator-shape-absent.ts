/**
 * The `react-native` variant of src/async-generator-shape.ts, without async generator syntax,
 * which Hermes cannot compile. A runtime without async generators has none of their prototypes,
 * so nothing is left out there.
 */
export const asyncGeneratorShape: (() => AsyncGenerator<number>) | undefined = undefined;
