// The built-in prototypes that capturedPrototypes() in src/intrinsics.ts captured in permitkit
// 0.1.0, rebuilt without permitkit's code, with the same candidates in the same order and the same
// filter. It uses async generator syntax directly. test/captured-prototypes.test.ts and
// scripts/smoke-vm.mjs compare the captured list with it, item by item, so a capture that a change
// drops or adds fails there. The function uses no outer binding: smoke-vm.mjs evaluates its source
// text in a fresh V8 context.

/** @returns {Array<[string, object]>} the name and the prototype of each captured item. */
// The helpers stay inside, so that the source text of this one function is complete.
// oxlint-disable unicorn/consistent-function-scoping
export function expectedBuiltinPrototypes() {
  const ownData = (value, key) => {
    const descriptor = Reflect.getOwnPropertyDescriptor(value, key);
    return descriptor !== undefined && Object.hasOwn(descriptor, "value")
      ? descriptor.value
      : undefined;
  };
  const optional = (name, owner = globalThis) => {
    if ((typeof owner !== "object" || owner === null) && typeof owner !== "function") {
      return undefined;
    }
    const constructor = ownData(owner, name);
    return typeof constructor === "function" ? ownData(constructor, "prototype") : undefined;
  };
  const wrapForValidIterator = () => {
    const iterator = ownData(globalThis, "Iterator");
    const from = typeof iterator === "function" ? ownData(iterator, "from") : undefined;
    if (typeof from !== "function") return undefined;
    const source = Object.create(null);
    source.next = () => Object.create(null);
    const wrapped = Reflect.apply(from, iterator, [source]);
    return typeof wrapped === "object" && wrapped !== null
      ? Object.getPrototypeOf(wrapped)
      : undefined;
  };
  function* generatorShape() {
    yield 0;
  }
  async function* asyncGeneratorShape() {
    yield 0;
  }
  const getPrototypeOf = Object.getPrototypeOf;
  const arrayIterator = getPrototypeOf([].values());
  const iteratorPrototype = getPrototypeOf(arrayIterator);
  const asyncGeneratorPrototype = getPrototypeOf(getPrototypeOf(asyncGeneratorShape()));
  const helperMap =
    typeof iteratorPrototype === "object" && iteratorPrototype !== null
      ? ownData(iteratorPrototype, "map")
      : undefined;
  const intl = ownData(globalThis, "Intl");
  const temporal = ownData(globalThis, "Temporal");
  const candidates = [
    ["Error.prototype", Error.prototype],
    ["EvalError.prototype", EvalError.prototype],
    ["RangeError.prototype", RangeError.prototype],
    ["ReferenceError.prototype", ReferenceError.prototype],
    ["SyntaxError.prototype", SyntaxError.prototype],
    ["TypeError.prototype", TypeError.prototype],
    ["URIError.prototype", URIError.prototype],
    ["AggregateError.prototype", optional("AggregateError")],
    ["SuppressedError.prototype", optional("SuppressedError")],
    ["RegExp.prototype", RegExp.prototype],
    ["Date.prototype", Date.prototype],
    ["Map.prototype", Map.prototype],
    ["Set.prototype", Set.prototype],
    ["WeakMap.prototype", WeakMap.prototype],
    ["WeakSet.prototype", WeakSet.prototype],
    ["WeakRef.prototype", optional("WeakRef")],
    ["FinalizationRegistry.prototype", optional("FinalizationRegistry")],
    ["ArrayBuffer.prototype", ArrayBuffer.prototype],
    ["SharedArrayBuffer.prototype", optional("SharedArrayBuffer")],
    ["DataView.prototype", DataView.prototype],
    ["%TypedArray.prototype%", getPrototypeOf(Int8Array.prototype)],
    ["Int8Array.prototype", Int8Array.prototype],
    ["Uint8Array.prototype", Uint8Array.prototype],
    ["Uint8ClampedArray.prototype", Uint8ClampedArray.prototype],
    ["Int16Array.prototype", Int16Array.prototype],
    ["Uint16Array.prototype", Uint16Array.prototype],
    ["Int32Array.prototype", Int32Array.prototype],
    ["Uint32Array.prototype", Uint32Array.prototype],
    ["Float16Array.prototype", optional("Float16Array")],
    ["Float32Array.prototype", Float32Array.prototype],
    ["Float64Array.prototype", Float64Array.prototype],
    ["BigInt64Array.prototype", BigInt64Array.prototype],
    ["BigUint64Array.prototype", BigUint64Array.prototype],
    ["Boolean.prototype", Boolean.prototype],
    ["Number.prototype", Number.prototype],
    ["String.prototype", String.prototype],
    ["Symbol.prototype", Symbol.prototype],
    ["BigInt.prototype", BigInt.prototype],
    ["DisposableStack.prototype", optional("DisposableStack")],
    ["AsyncDisposableStack.prototype", optional("AsyncDisposableStack")],
    ["%IteratorPrototype%", iteratorPrototype],
    ["%ArrayIteratorPrototype%", arrayIterator],
    ["%MapIteratorPrototype%", getPrototypeOf(new Map().entries())],
    ["%SetIteratorPrototype%", getPrototypeOf(new Set().values())],
    ["%StringIteratorPrototype%", getPrototypeOf(""[Symbol.iterator]())],
    ["%RegExpStringIteratorPrototype%", getPrototypeOf(/a/g[Symbol.matchAll](""))],
    [
      "%IteratorHelperPrototype%",
      typeof helperMap === "function"
        ? getPrototypeOf(Reflect.apply(helperMap, [].values(), [(item) => item]))
        : undefined,
    ],
    ["%WrapForValidIteratorPrototype%", wrapForValidIterator()],
    ["%GeneratorFunction.prototype%", getPrototypeOf(generatorShape)],
    ["%AsyncGeneratorFunction.prototype%", getPrototypeOf(asyncGeneratorShape)],
    ["%AsyncFunction.prototype%", getPrototypeOf(async () => {})],
    ["%GeneratorPrototype%", getPrototypeOf(getPrototypeOf(generatorShape()))],
    ["%AsyncGeneratorPrototype%", asyncGeneratorPrototype],
    ["%AsyncIteratorPrototype%", getPrototypeOf(asyncGeneratorPrototype)],
  ];
  for (const name of [
    "Collator",
    "DateTimeFormat",
    "DisplayNames",
    "DurationFormat",
    "ListFormat",
    "Locale",
    "NumberFormat",
    "PluralRules",
    "RelativeTimeFormat",
    "Segmenter",
  ]) {
    candidates.push([`Intl.${name}.prototype`, optional(name, intl)]);
  }
  for (const name of [
    "Duration",
    "Instant",
    "PlainDate",
    "PlainDateTime",
    "PlainMonthDay",
    "PlainTime",
    "PlainYearMonth",
    "ZonedDateTime",
  ]) {
    candidates.push([`Temporal.${name}.prototype`, optional(name, temporal)]);
  }
  const excluded = [Object.prototype, Array.prototype, Function.prototype, Promise.prototype];
  const found = [];
  for (const [name, candidate] of candidates) {
    if (
      ((typeof candidate === "object" && candidate !== null) || typeof candidate === "function") &&
      !excluded.includes(candidate) &&
      !found.some((entry) => entry[1] === candidate)
    ) {
      found.push([name, candidate]);
    }
  }
  return found;
}
// oxlint-enable unicorn/consistent-function-scoping
