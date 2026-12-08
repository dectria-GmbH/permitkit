// Compiled with `tsc --strict` against the built declarations in dist, as a consumer sees them
// (pnpm consumer-types, after the build). Each line is something consumer code may write.
import {
  decide,
  PermitkitError,
  toDecisionRecord,
  type AccessRequest,
  type ActionDecision,
  type ActionDecisions,
  type CompiledPolicy,
  type Decision,
  type DecisionRecord,
  type DecisionWithoutDigest,
  type DenyRule,
  type FilterCondition,
  type PriorRequest,
  type PropertyValue,
  type ScopeFilter,
  type TraceStep,
} from "../../dist/index.js";

/** A subclass can set its own name. */
export class SubA extends PermitkitError {
  override name = "SubA";
}

/** Code that holds an error can rename it. */
export function rename(error: PermitkitError): void {
  error.name = "Renamed";
}

/** A subclass can assign its name in the constructor. */
export class SubB extends PermitkitError {
  constructor() {
    super("policy_invalid", "m");
    this.name = "SubB";
  }
}

/** The brand check narrows unknown values. */
export function codeOf(value: unknown): string | null {
  return PermitkitError.is(value) ? value.code : null;
}

/** An earlier request, typed with the exported PriorRequest. */
export const earlier: PriorRequest = { principalId: "u-1", permission: "ticket:refund" };

declare const policy: CompiledPolicy;

/** A resource property holds a scalar or, on a list property of the catalogue, a list. */
export const audience: PropertyValue = ["group-a", "group-b"];
export const listedResource: AccessRequest["resource"] = {
  type: "document",
  properties: { audience, state: "released" },
};

/** True only if each type is assignable to the other. */
type Same<A, B> = [A] extends [B] ? ([B] extends [A] ? true : false) : false;

/** decide() without options keeps its signature and its result type, digest included. */
export const decided: Decision = decide(policy, {});
export const digestOfDecided: string | null = decided.requestDigest;
export const sameReturn: Same<ReturnType<typeof decide>, Decision> = true;
export const sameParameters: Same<Parameters<typeof decide>, [CompiledPolicy, unknown]> = true;

/** With { requestDigest: false } the result has no requestDigest field. */
export const skipped = decide(policy, {}, { requestDigest: false });
export const skippedType: Same<typeof skipped, DecisionWithoutDigest> = true;
export const skippedFields: Same<DecisionWithoutDigest, Omit<Decision, "requestDigest">> = true;
// @ts-expect-error The field does not exist, so it cannot be logged as a digest.
export const noDigest: unknown = skipped.requestDigest;
// @ts-expect-error toDecisionRecord needs the digest.
export const noRecord: unknown = toDecisionRecord({}, skipped);
// @ts-expect-error Only the literal false turns the digest off.
export const notBoolean: unknown = decide(policy, {}, { requestDigest: Boolean(policy) });

/** The permissions that a decideActions() result allows. */
export function allowedPermissions(result: ActionDecisions): (string | null)[] {
  return result.actions.filter((entry) => entry.allowed).map((entry) => entry.permission);
}

/** An entry of decideActions() has no request digest, so it cannot become an audit record. */
export function recordOf(request: unknown, entry: ActionDecision): DecisionRecord {
  // @ts-expect-error An ActionDecision is not a Decision.
  return toDecisionRecord(request, entry);
}

/** Nor can it stand where a Decision is expected. */
// @ts-expect-error An ActionDecision is not a Decision.
export const asDecision: (entry: ActionDecision) => Decision = (entry) => entry;

/** A translator narrows every filter kind and condition kind; a new kind fails to compile. */
export function describeFilter(filter: ScopeFilter): string {
  switch (filter.kind) {
    case "all":
      return "all";
    case "none":
      return `none ${filter.reason ?? "mixed"}`;
    case "per_row":
      return `per row ${filter.reason}`;
    case "any":
      return filter.matches.map((match) => match.map(describeCondition).join(" and ")).join(" or ");
    default: {
      const unknown: never = filter;
      return unknown;
    }
  }
}

function describeCondition(condition: FilterCondition): string {
  switch (condition.kind) {
    case "in":
    case "not_in":
    case "overlaps":
    case "not_overlaps":
      return `${condition.property} ${condition.kind} ${condition.values.join(",")}`;
    case "range":
      return `${condition.property} ${String(condition.min)}..${String(condition.max)}`;
    case "below":
      return `${condition.property} < ${condition.value}`;
    default: {
      const unknown: never = condition;
      return unknown;
    }
  }
}

/** A deny rule can name the roles that lift it; without the key it applies to every role. */
export const liftedRule: DenyRule = {
  id: "unreleased",
  permissions: ["document:read"],
  scope: { kind: "match", properties: { release: ["draft"] } },
  exemptRoles: ["preview"],
};
export const strictRule: DenyRule = {
  id: "frozen",
  permissions: ["document:read"],
  scope: { kind: "all" },
};
// @ts-expect-error exemptRoles is a list of role names.
export const oneRole: DenyRule = { ...strictRule, exemptRoles: "preview" };

/** The exempt role that lifted a deny rule step: null if none did, undefined for a plain rule. */
export function exemptionOf(step: TraceStep): string | null | undefined {
  return step.step === "deny_rule" ? step.exemptedBy : undefined;
}
