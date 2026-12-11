// Exempt roles on list properties: an exempt assignment whose scope names a list property covers a
// resource whose list shares at least one value with the scope, as a grant scope does. decide(),
// explain(), scopeFilter() and the approver check of evaluateApprovals() read it the same way.
import { describe, expect, it } from "vitest";

import {
  compilePolicy,
  decide,
  defineCatalog,
  evaluateApprovals,
  explain,
  requestDigest,
  scopeFilter,
  type DenyRule,
  type PolicyInput,
  type Subject,
} from "../src/index.js";
import { accessRequest, everywhere, human, role, within } from "../src/testing/index.js";

const catalog = defineCatalog({
  document: { actions: ["read", "publish"], scopes: ["release"], listScopes: ["audience"] },
});
const unlimited = { kind: "unlimited" as const };

/** A policy where readers read and publishers publish every document, with one deny rule. */
function policyWith(deny: DenyRule) {
  const input: PolicyInput = {
    schema: 2,
    version: "v1",
    roles: {
      reader: {
        grants: [
          { id: "read", permissions: ["document:read"], scope: everywhere, limits: unlimited },
        ],
      },
      publisher: {
        grants: [
          {
            id: "publish",
            permissions: ["document:publish"],
            scope: everywhere,
            limits: unlimited,
          },
        ],
      },
      // Grants nothing; it only lifts the deny rule.
      preview: { grants: [] },
      approver: { grants: [] },
    },
    denies: [deny],
    approvalRules: [
      {
        id: "publish-review",
        permissions: ["document:publish"],
        when: { kind: "always" },
        approvers: 1,
        eligibleApprovers: { kind: "roles", roles: ["approver"] },
        expiresInSeconds: 3600,
        requireProof: false,
      },
    ],
    separationOfDuties: {
      requesterNeverApprovesSameType: false,
      exclusiveRequestAndApproveRoles: false,
    },
  };
  return compilePolicy(catalog, input);
}

// The deny rule scopes the scalar property; the exempt assignment scopes the list property.
const unreleased = policyWith({
  id: "unreleased",
  permissions: ["document:read", "document:publish"],
  scope: within({ release: ["draft"] }),
  exemptRoles: ["preview"],
});
// The deny rule and the exempt assignment both scope the list property.
const internal = policyWith({
  id: "internal",
  permissions: ["document:read"],
  scope: within({ audience: ["internal"] }),
  exemptRoles: ["preview"],
});

const previewer = human(
  "u1",
  role("reader", everywhere),
  role("preview", within({ audience: ["g1"] })),
);
const draftFor = (...audience: string[]) => ({
  id: "d-1",
  properties: { release: "draft", audience },
});
/** The decision of the policy `internal` for the previewer on a document with this audience. */
const readInternal = (...audience: string[]) =>
  decide(
    internal,
    accessRequest(previewer, "document:read", { id: "d-1", properties: { audience } }),
  );
const filterQuery = (subject: Subject) => ({
  subject,
  action: { name: "read" },
  resource: { type: "document" },
  context: { now: "2026-01-15T10:00:00.000Z" },
});

describe("decide() and explain() with an exempt role on a list property", () => {
  it("lift the rule where the resource list shares a value with the exempt scope", () => {
    const request = accessRequest(previewer, "document:read", draftFor("g2", "g1"));
    expect(decide(unreleased, request)).toMatchObject({ outcome: "allow" });
    expect(explain(unreleased, request).steps).toContainEqual({
      step: "deny_rule",
      id: "unreleased",
      matched: false,
      exemptedBy: "preview",
    });
  });

  it("keep the rule where the list shares no value, or is empty", () => {
    for (const resource of [draftFor("g3"), draftFor()]) {
      const request = accessRequest(previewer, "document:read", resource);
      expect(decide(unreleased, request)).toMatchObject({
        outcome: "deny",
        reason: "denied_by_rule",
      });
      expect(explain(unreleased, request).steps).toContainEqual({
        step: "deny_rule",
        id: "unreleased",
        matched: true,
        exemptedBy: null,
      });
    }
  });

  it("lift a deny rule on the list property only where the exempt scope overlaps", () => {
    expect(readInternal("internal", "g1")).toMatchObject({ outcome: "allow" });
    expect(readInternal("internal")).toMatchObject({ outcome: "deny", reason: "denied_by_rule" });
    expect(readInternal("g2")).toMatchObject({ outcome: "allow" });
  });
});

describe("scopeFilter() with an exempt role on a list property", () => {
  it("states the exempt cover as overlaps, next to the not_in escape of the rule", () => {
    const filter = scopeFilter(unreleased, filterQuery(previewer));
    expect(filter.kind).toBe("any");
    if (filter.kind !== "any") return;
    expect(filter.matches).toHaveLength(2);
    expect(filter.matches).toContainEqual([
      { property: "audience", kind: "overlaps", values: ["g1"] },
    ]);
    expect(filter.matches).toContainEqual([
      { property: "release", kind: "not_in", values: ["draft"] },
    ]);
  });

  it("states both ways out of a deny rule on the list property as list conditions", () => {
    const filter = scopeFilter(internal, filterQuery(previewer));
    expect(filter.kind).toBe("any");
    if (filter.kind !== "any") return;
    expect(filter.matches).toHaveLength(2);
    expect(filter.matches).toContainEqual([
      { property: "audience", kind: "not_overlaps", values: ["internal"] },
    ]);
    expect(filter.matches).toContainEqual([
      { property: "audience", kind: "overlaps", values: ["g1"] },
    ]);
  });
});

describe("evaluateApprovals() with an exempt approver on a list property", () => {
  const requester = human("u-req", role("publisher", everywhere), role("preview", everywhere));
  const request = accessRequest(requester, "document:publish", draftFor("g1"));
  const approval = (approver: Subject) => ({
    approver,
    approvedAt: "2026-01-15T10:10:00.000Z",
    requestDigest: requestDigest(unreleased, request),
  });

  it("counts an approver whose exempt scope overlaps the list, and rejects one whose does not", async () => {
    expect(decide(unreleased, request).outcome).toBe("approval_required");
    const covering = human(
      "u-a",
      role("approver", everywhere),
      role("preview", within({ audience: ["g1", "g9"] })),
    );
    const other = human(
      "u-b",
      role("approver", everywhere),
      role("preview", within({ audience: ["g2"] })),
    );
    const result = await evaluateApprovals(unreleased, {
      request,
      now: "2026-01-15T10:30:00.000Z",
      approvals: [approval(other), approval(covering)],
    });
    expect(result).toMatchObject({ outcome: "allow", counted: ["u-a"] });
    expect(result.rejected).toEqual([
      { index: 0, approverId: "u-b", reason: "approver_denied_by_rule", detail: "unreleased" },
    ]);
  });
});
