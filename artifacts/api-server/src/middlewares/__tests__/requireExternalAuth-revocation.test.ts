/**
 * Sign-out marks the external session revoked; a revoked token must stop working immediately
 * instead of staying valid until its 7-day expiry.
 */
import { describe, it, expect, vi, beforeEach } from "vitest";
import jwt from "jsonwebtoken";

let sessions: Array<{ jti: string; isRevoked: string }> = [];

vi.mock("@workspace/db", () => ({
  db: {
    select: () => ({
      from: () => ({
        where: (whereArg: { val: unknown }) => ({
          limit: () => Promise.resolve(sessions.filter((s) => s.jti === whereArg.val)),
        }),
      }),
    }),
  },
  vendorApiKeysTable: {},
  oauthTokensTable: {},
  vendorsTable: {},
  externalUserSessionsTable: { jti: "external_user_sessions.jti", isRevoked: "is_revoked" },
}));

vi.mock("drizzle-orm", () => ({
  eq: (col: unknown, val: unknown) => ({ col, val }),
  and: (...args: unknown[]) => args,
  isNull: (c: unknown) => c,
  or: (...args: unknown[]) => args,
  gt: (c: unknown, v: unknown) => ({ c, v }),
}));

const SECRET = "test-session-secret";

function run(token: string) {
  return new Promise<{ status?: number; nextCalled: boolean }>((resolve) => {
    const out: { status?: number; nextCalled: boolean } = { nextCalled: false };
    const res: any = {
      status(code: number) { out.status = code; return this; },
      json() { resolve(out); return this; },
    };
    const req: any = { headers: { authorization: `Bearer ${token}` } };
    import("../requireExternalAuth").then(({ requireExternalAuth }) =>
      requireExternalAuth(req, res, () => { out.nextCalled = true; resolve(out); }));
  });
}

describe("requireExternalAuth revocation", () => {
  beforeEach(() => {
    process.env.SESSION_SECRET = SECRET;
    sessions = [];
  });

  const token = (jti: string) =>
    jwt.sign({ vendorId: 1, awajimaaUserId: "u1", awajimaaUserType: "business", source: "mobile-app", jti }, SECRET);

  it("accepts a live session", async () => {
    sessions = [{ jti: "live", isRevoked: "false" }];
    expect((await run(token("live"))).nextCalled).toBe(true);
  });

  it("rejects a signed-out session", async () => {
    sessions = [{ jti: "gone", isRevoked: "true" }];
    const out = await run(token("gone"));
    expect(out.nextCalled).toBe(false);
    expect(out.status).toBe(401);
  });
});
