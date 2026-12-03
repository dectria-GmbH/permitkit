import { describe, expect, it } from "vitest";

import { decide } from "../src/index.js";
import {
  accessRequest,
  everywhere,
  human,
  role,
  unlimited,
  viaAgent,
} from "../src/testing/index.js";
import { policy } from "./fixtures.js";

// The app's own mapping from token scopes to permissions, as in the README.
const tokenScopes: Record<string, string[]> = {
  read: ["ticket:read", "report:read"],
  write: ["ticket:close"],
};

function tokenSubject(
  user: ReturnType<typeof human>,
  token: { id: string; scopes: string[]; expiresAt: string },
) {
  return viaAgent(user, token.id, {
    id: `grant-${token.id}`,
    expiresAt: token.expiresAt,
    entries: token.scopes.map((name) => ({
      permissions: tokenScopes[name] ?? [],
      scope: everywhere,
      limits: unlimited,
    })),
  });
}

const user = human("u-support", role("support", everywhere));
const expiresAt = "2026-03-01T00:00:00.000Z";
const billing = { properties: { queue: "billing" } };
const before = { now: "2026-02-28T23:59:59.999Z" };

describe("personal API token as an agent grant", () => {
  it("allows what both the user's role and the token scope cover", () => {
    const subject = tokenSubject(user, { id: "tok-1", scopes: ["read"], expiresAt });
    const request = accessRequest(subject, "ticket:read", {}, before);
    expect(decide(policy, request)).toMatchObject({ outcome: "allow", reason: "granted" });
  });

  it("denies when the token scope lacks a permission that the user has", () => {
    const subject = tokenSubject(user, { id: "tok-1", scopes: ["read"], expiresAt });
    const request = accessRequest(subject, "ticket:close", billing, before);
    expect(decide(policy, request)).toMatchObject({
      outcome: "deny",
      reason: "agent_grant_insufficient",
    });
  });

  it("denies when the user lacks a permission that the token lists", () => {
    const subject = tokenSubject(user, { id: "tok-1", scopes: ["read"], expiresAt });
    const request = accessRequest(subject, "report:read", {}, before);
    expect(decide(policy, request)).toMatchObject({ outcome: "deny", reason: "no_grant" });
  });

  it("refuses a token entry that lists no permission", () => {
    const subject = tokenSubject(user, { id: "tok-1", scopes: ["unknown"], expiresAt });
    const request = accessRequest(subject, "ticket:read", {}, before);
    expect(decide(policy, request)).toMatchObject({ outcome: "deny", reason: "invalid_request" });
  });

  it("denies at and after the token expiry, and allows just before", () => {
    const subject = tokenSubject(user, { id: "tok-1", scopes: ["read"], expiresAt });
    expect(decide(policy, accessRequest(subject, "ticket:read", {}, before)).outcome).toBe("allow");
    for (const now of [expiresAt, "2026-03-02T00:00:00.000Z"]) {
      const request = accessRequest(subject, "ticket:read", {}, { now });
      expect(decide(policy, request)).toMatchObject({
        outcome: "deny",
        reason: "agent_grant_expired",
      });
    }
  });

  it("denies a token id that does not match the grant's agent", () => {
    const subject = tokenSubject(user, { id: "tok-1", scopes: ["read"], expiresAt });
    const other = { ...subject, act: { ...subject.act!, id: "tok-2" } };
    const request = accessRequest(other, "ticket:read", {}, before);
    expect(decide(policy, request).reason).toBe("agent_grant_actor_mismatch");
  });

  it("works the same for an OAuth grant to an MCP client", () => {
    const subject = tokenSubject(user, {
      id: "oauth-grant-7",
      scopes: ["read", "write"],
      expiresAt,
    });
    expect(decide(policy, accessRequest(subject, "ticket:close", billing, before)).outcome).toBe(
      "allow",
    );
    const revoked = viaAgent(user, "oauth-grant-7", {
      entries: [{ permissions: ["ticket:close"], scope: everywhere, limits: unlimited }],
      revokedAt: "2026-02-20T00:00:00.000Z",
    });
    expect(decide(policy, accessRequest(revoked, "ticket:close", billing, before)).reason).toBe(
      "agent_grant_revoked",
    );
  });

  it("revokes at the revokedAt instant, not before", () => {
    const revokedAt = "2026-02-20T00:00:00.000Z";
    const subject = viaAgent(user, "tok-1", {
      entries: [{ permissions: ["ticket:read"], scope: everywhere, limits: unlimited }],
      revokedAt,
    });
    const justBefore = accessRequest(
      subject,
      "ticket:read",
      {},
      { now: "2026-02-19T23:59:59.999Z" },
    );
    expect(decide(policy, justBefore).outcome).toBe("allow");
    const atRevocation = accessRequest(subject, "ticket:read", {}, { now: revokedAt });
    expect(decide(policy, atRevocation)).toMatchObject({
      outcome: "deny",
      reason: "agent_grant_revoked",
    });
  });

  it("denies the whole request for an empty scope list", () => {
    const subject = tokenSubject(user, { id: "tok-1", scopes: [], expiresAt });
    const request = accessRequest(subject, "ticket:read", {}, before);
    expect(decide(policy, request)).toMatchObject({ outcome: "deny", reason: "invalid_request" });
  });
});
