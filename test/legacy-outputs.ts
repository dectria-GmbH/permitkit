// Fixed inputs without list properties, and a hash of every output that permitkit gives for each:
// decide(), explain(), requestDigest(), decideActions(), scopeFilter() and toDecisionRecord().
// test/legacy-outputs/inputs.jsonl holds the inputs. test/legacy-outputs/0.2.0.txt holds the hashes
// that release 0.2.0 (418d6fa) gave for them. The library is a parameter, so the same code ran
// against a build of 0.2.0 and runs against src. Do not change the inputs: the recorded hashes
// cannot be made again without that build.
//
// The inputs are stored, not sampled when the test runs, so a change to a shared arbitrary or to
// fast-check cannot change them. Each line of inputs.jsonl is a group (a catalogue spec and a
// policy input) or a request of the group above it. The groups:
// - "fixture": the catalogue and policy of test/fixtures.ts. 500 requests of the fixture shape
//   (roles, agent grants, scalar properties; few policy version pins) and 150 from the shared
//   request arbitrary of test/request-arbitraries.ts, most without a pin.
// - "work bound": 40 assignments with a one-value scope on a property of 55 characters, plus
//   assignments of roles with many grants, so that scopeFilter() comes near its work bound. It
//   holds the counts where 0.2.0 still gives `any` and the next count, where it turns `per_row`.
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";

import type * as permitkit from "../src/index.js";

type Library = typeof permitkit;

/** A catalogue spec, a policy input and the requests to decide against them. */
export interface LegacyGroup {
  readonly name: string;
  readonly catalog: unknown;
  readonly policy: unknown;
  readonly requests: unknown[];
}

/** The stored inputs, in file order. */
export function legacyGroups(): LegacyGroup[] {
  const text = readFileSync(new URL("./legacy-outputs/inputs.jsonl", import.meta.url), "utf8");
  const groups: LegacyGroup[] = [];
  for (const line of text.split("\n")) {
    if (line === "") continue;
    const record = JSON.parse(line) as {
      group?: string;
      catalog?: unknown;
      policy?: unknown;
      request?: unknown;
    };
    if (record.group !== undefined) {
      groups.push({
        name: record.group,
        catalog: record.catalog,
        policy: record.policy,
        requests: [],
      });
      continue;
    }
    const group = groups.at(-1);
    if (group === undefined) throw new Error("A request comes before its group.");
    group.requests.push(record.request);
  }
  return groups;
}

const hash = (value: unknown): string =>
  createHash("sha256")
    .update(JSON.stringify(value) ?? "undefined")
    .digest("hex")
    .slice(0, 16);

function attempt(run: () => unknown): unknown {
  try {
    return run();
  } catch (error) {
    return { threw: (error as { code?: unknown }).code ?? String(error) };
  }
}

/** A header line per group, then one line per request: the hash of each output, in fixed order. */
export function legacyLines(library: Library, groups: readonly LegacyGroup[]): string[] {
  const lines: string[] = [];
  for (const group of groups) {
    const catalog = library.defineCatalog(group.catalog as Parameters<Library["defineCatalog"]>[0]);
    const policy = library.compilePolicy(catalog, group.policy);
    lines.push(`group ${group.name} catalog ${catalog.digest} policy ${policy.digest}`);
    for (const [index, input] of group.requests.entries()) {
      const request = input as { action?: unknown; resource?: { type?: unknown } };
      const { action: _action, ...withoutAction } = request;
      const query = { ...request, resource: { type: request.resource?.type } };
      const decision = library.decide(policy, input);
      const outputs = [
        decision,
        library.explain(policy, input),
        attempt(() => library.requestDigest(policy, input)),
        library.decideActions(policy, withoutAction),
        library.scopeFilter(policy, query),
        attempt(() => library.toDecisionRecord(input, decision)),
      ];
      lines.push(`${index} ${decision.reason} ${outputs.map(hash).join(" ")}`);
    }
  }
  return lines;
}
