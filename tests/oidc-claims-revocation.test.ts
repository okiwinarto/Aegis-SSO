import { exportJWK, generateKeyPair, jwtVerify } from "jose";
import { beforeEach, describe, expect, it, vi } from "vitest";
import {
  oauthAccessToken,
  oauthRefreshToken,
  session,
  sessionAppGrants,
} from "@/db/schema";
import { OidcAccessDeniedError, buildOidcUserClaims } from "@/lib/auth";
import {
  buildCustomIdTokenClaims,
  hasSuperAdminMfaPrivilege,
  isBlockedOAuthManagementPath,
} from "@/lib/auth/oauth-return";
import {
  BACKCHANNEL_LOGOUT_EVENT_URI,
  revokeUserAppAccess,
  revokeUserCompletely,
} from "@/lib/auth/revocation";

function makeSelectChain(rows: unknown) {
  return {
    from: vi.fn().mockReturnThis(),
    innerJoin: vi.fn().mockReturnThis(),
    leftJoin: vi.fn().mockReturnThis(),
    where: vi.fn().mockReturnThis(),
    orderBy: vi.fn().mockResolvedValue(rows),
    limit: vi.fn().mockResolvedValue(rows),
    then: (
      onFulfilled?: (val: unknown) => unknown,
      onRejected?: (err: unknown) => unknown,
    ) => Promise.resolve(rows).then(onFulfilled, onRejected),
  };
}

describe("buildOidcUserClaims", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it("returns { sso_user_type, app_role, groups } with privacy-scoped groups", async () => {
    const getUserAppAccess = vi.fn().mockResolvedValue({
      user: {
        id: "u-1",
        userType: "external",
        systemRole: "user",
        status: "active",
      },
      app: {
        id: "app-1",
        slug: "client-portal",
        audience: "external_allowed",
        status: "active",
      },
      access: { allowed: true, role: "viewer", source: "group" },
      scopedGroups: ["client-acme"],
    });

    const claims = await buildOidcUserClaims("u-1", "client-id-1", {
      getUserAppAccess,
    });

    expect(getUserAppAccess).toHaveBeenCalledWith("u-1", {
      oauthClientId: "client-id-1",
    });
    expect(claims).toEqual({
      sso_user_type: "external",
      app_role: "viewer",
      groups: ["client-acme"],
    });
  });

  it.each([
    "not_assigned",
    "user_inactive",
    "app_archived",
    "audience_blocked",
    "app_maintenance",
  ] as const)(
    "throws OidcAccessDeniedError when access is denied (%s)",
    async (reason) => {
      const getUserAppAccess = vi.fn().mockResolvedValue({
        user: {
          id: "u-1",
          userType: "internal",
          systemRole: "user",
          status: reason === "user_inactive" ? "suspended" : "active",
        },
        app: {
          id: "app-1",
          slug: "app-a",
          audience: "internal_only",
          status: reason === "app_archived" ? "archived" : "active",
        },
        access: { allowed: false, reason },
        scopedGroups: [],
      });

      await expect(
        buildOidcUserClaims("u-1", "client-id-1", { getUserAppAccess }),
      ).rejects.toBeInstanceOf(OidcAccessDeniedError);
    },
  );
});

describe("revokeUserAppAccess", () => {
  it("deletes ONLY target client OAuth tokens and matching session_app_grants while keeping central SSO session intact", async () => {
    const deletedTables: unknown[] = [];
    const tx = {
      delete: vi.fn((table: unknown) => {
        deletedTables.push(table);
        const rows =
          table === oauthAccessToken
            ? [{ id: "at-1" }, { id: "at-2" }]
            : table === oauthRefreshToken
              ? [{ id: "rt-1" }]
              : [{ id: "grant-1" }];
        return {
          where: vi.fn().mockReturnValue({
            returning: vi.fn().mockResolvedValue(rows),
          }),
        };
      }),
    };

    const fakeDb = {
      select: vi
        .fn()
        // Target app + oauth client lookup
        .mockReturnValueOnce(
          makeSelectChain([
            {
              appId: "app-a",
              oauthClientId: "client-a",
              backchannelLogoutUri: "https://app-a.example.com/logout",
            },
          ]),
        )
        // Existing grants across two concurrent sessions for app-a (plus one duplicate)
        .mockReturnValueOnce(
          makeSelectChain([
            { sessionId: "sess-1" },
            { sessionId: "sess-2" },
            { sessionId: "sess-1" },
          ]),
        ),
      transaction: vi.fn(async (fn: (t: typeof tx) => Promise<unknown>) =>
        fn(tx),
      ),
    };

    const writeAuditLog = vi.fn().mockResolvedValue(undefined);
    const fetchImpl = vi.fn().mockResolvedValue(new Response(null, { status: 200 }));
    const signLogoutToken = vi.fn().mockResolvedValue("signed.logout.jwt");

    const result = await revokeUserAppAccess(
      {
        userId: "u-1",
        appId: "app-a",
        actorUserId: "admin-1",
        reason: "Removed from project",
        reqMeta: { ipAddress: "127.0.0.1", userAgent: "vitest" },
      },
      {
        db: fakeDb as never,
        writeAuditLog,
        fetchImpl,
        signLogoutToken,
        issuer: "https://sso.example.com",
      },
    );

    expect(deletedTables).toContain(oauthAccessToken);
    expect(deletedTables).toContain(oauthRefreshToken);
    expect(deletedTables).toContain(sessionAppGrants);
    expect(deletedTables).not.toContain(session);

    expect(result.revokedTokens).toBe(3);
    expect(result.logoutDelivery).toEqual({
      appId: "app-a",
      oauthClientId: "client-a",
      uri: "https://app-a.example.com/logout",
      delivered: true,
      status: 200,
    });
    expect(result.logoutDeliveries).toHaveLength(2);
    expect(fetchImpl).toHaveBeenCalledTimes(2);
    expect(signLogoutToken).toHaveBeenCalledTimes(2);
    expect(signLogoutToken.mock.calls.map((call) => call[0].sid).sort()).toEqual([
      "sess-1",
      "sess-2",
    ]);
    const [calledUrl, calledInit] = fetchImpl.mock.calls[0]!;
    expect(calledUrl).toBe("https://app-a.example.com/logout");
    expect((calledInit as RequestInit).method).toBe("POST");
    expect((calledInit as RequestInit).redirect).toBe("error");
    expect((calledInit as RequestInit).signal).toBeInstanceOf(AbortSignal);
    expect(writeAuditLog).toHaveBeenCalledWith(
      expect.objectContaining({
        eventType: "oidc.backchannel_logout.sent",
        appId: "app-a",
        targetUserId: "u-1",
        outcome: "success",
      }),
    );
    expect(writeAuditLog).toHaveBeenCalledWith(
      expect.objectContaining({
        eventType: "user.app_access.revoked",
        appId: "app-a",
        targetUserId: "u-1",
        outcome: "success",
      }),
    );
  });

  it("uses preCapturedSessionIds for Back-Channel Logout sid when session_app_grants was already deleted atomically", async () => {
    const tx = {
      delete: vi.fn(() => ({
        where: vi.fn().mockReturnValue({
          returning: vi.fn().mockResolvedValue([]),
        }),
      })),
    };

    const fakeDb = {
      select: vi.fn().mockReturnValueOnce(
        makeSelectChain([
          {
            appId: "app-a",
            oauthClientId: "client-a",
            backchannelLogoutUri: "https://app-a.example.com/logout",
          },
        ]),
      ),
      transaction: vi.fn(async (fn: (t: typeof tx) => Promise<unknown>) =>
        fn(tx),
      ),
    };

    const signLogoutToken = vi.fn().mockResolvedValue("signed.logout.jwt");
    const fetchImpl = vi.fn().mockResolvedValue(new Response(null, { status: 200 }));
    const writeAuditLog = vi.fn().mockResolvedValue(undefined);

    await revokeUserAppAccess(
      {
        userId: "u-1",
        appId: "app-a",
        actorUserId: "admin-1",
        reason: "app_archived",
        preCapturedSessionIds: ["sess-a", "sess-b", "sess-a"],
      },
      {
        db: fakeDb as never,
        writeAuditLog,
        fetchImpl,
        signLogoutToken,
        issuer: "https://sso.example.com",
      },
    );

    expect(fakeDb.select).toHaveBeenCalledTimes(1);
    expect(signLogoutToken).toHaveBeenCalledTimes(2);
    expect(signLogoutToken.mock.calls.map((call) => call[0].sid).sort()).toEqual([
      "sess-a",
      "sess-b",
    ]);
  });
});

describe("revokeUserCompletely (post-TTL & Review Focus #1)", () => {
  it("commits DB deletions FIRST, signs standard OIDC Back-Channel Logout JWTs, and delivers to session_app_grants even with zero active access tokens", async () => {
    const { publicKey, privateKey } = await generateKeyPair("EdDSA", {
      crv: "Ed25519",
      extractable: true,
    });
    const privateJwk = await exportJWK(privateKey);

    const eventsOrder: string[] = [];

    const tx = {
      delete: vi.fn((table: unknown) => ({
        where: vi.fn().mockReturnValue({
          returning: vi.fn().mockImplementation(async () => {
            if (table === oauthAccessToken) {
              eventsOrder.push("delete:access_tokens");
              return []; // Zero active access tokens remaining (post-TTL!)
            }
            if (table === oauthRefreshToken) {
              eventsOrder.push("delete:refresh_tokens");
              return [];
            }
            if (table === sessionAppGrants) {
              eventsOrder.push("delete:session_app_grants");
              return [{ id: "g-1" }];
            }
            if (table === session) {
              eventsOrder.push("delete:sessions");
              return [{ id: "sess-1" }];
            }
            return [];
          }),
        }),
      })),
    };

    const fakeDb = {
      select: vi
        .fn()
        // First read: snapshot session_app_grants BEFORE deleting sessions
        .mockImplementationOnce(() => {
          eventsOrder.push("select:session_app_grants");
          return makeSelectChain([
            {
              appId: "app-1",
              oauthClientId: "client-1",
              sessionId: "sess-1",
              backchannelLogoutUri: "https://app-1.example.com/backchannel-logout",
            },
            {
              appId: "app-1",
              oauthClientId: "client-1",
              sessionId: "sess-2",
              backchannelLogoutUri: "https://app-1.example.com/backchannel-logout",
            },
          ]);
        })
        // Second read: active JWKS signing key
        .mockReturnValueOnce(
          makeSelectChain([
            {
              id: "kid-1",
              alg: "EdDSA",
              privateKey: JSON.stringify(privateJwk),
              createdAt: new Date("2026-12-01T00:00:00Z"),
              expiresAt: null,
            },
          ]),
        ),
      transaction: vi.fn(async (fn: (t: typeof tx) => Promise<unknown>) => {
        const res = await fn(tx);
        eventsOrder.push("tx:committed");
        return res;
      }),
    };

    const capturedTokens: string[] = [];
    const fetchImpl = vi.fn(async (_url: string | URL | Request, init?: RequestInit) => {
      eventsOrder.push("fetch:backchannel_logout");
      const body = new URLSearchParams(String(init?.body ?? ""));
      const token = body.get("logout_token");
      if (token) capturedTokens.push(token);
      return new Response(null, { status: 200 });
    });

    const writeAuditLog = vi.fn().mockResolvedValue(undefined);

    const result = await revokeUserCompletely(
      {
        userId: "u-1",
        actorUserId: "admin-1",
        reason: "Offboarded",
      },
      {
        db: fakeDb as never,
        writeAuditLog,
        fetchImpl: fetchImpl as typeof fetch,
        issuer: "https://sso.example.com",
      },
    );

    // Must read grants BEFORE session deletion, commit tx BEFORE any HTTP fetch
    expect(eventsOrder[0]).toBe("select:session_app_grants");
    const committedIdx = eventsOrder.indexOf("tx:committed");
    const firstFetchIdx = eventsOrder.indexOf("fetch:backchannel_logout");
    expect(committedIdx).toBeGreaterThan(-1);
    expect(firstFetchIdx).toBeGreaterThan(committedIdx);

    // One signed Logout Token per unique (appId, sessionId) pair (sess-1 and sess-2)
    expect(fetchImpl).toHaveBeenCalledTimes(2);
    expect(result.revokedSessions).toBe(1);
    expect(result.revokedTokens).toBe(0);
    expect(result.logoutDeliveries).toEqual([
      {
        appId: "app-1",
        oauthClientId: "client-1",
        uri: "https://app-1.example.com/backchannel-logout",
        delivered: true,
        status: 200,
      },
      {
        appId: "app-1",
        oauthClientId: "client-1",
        uri: "https://app-1.example.com/backchannel-logout",
        delivered: true,
        status: 200,
      },
    ]);

    // Verify every distinct sid gets its own valid OIDC Back-Channel Logout 1.0 §2.4 JWT
    expect(capturedTokens).toHaveLength(2);
    const verifiedPayloads = await Promise.all(
      capturedTokens.map(async (tok) => {
        const verified = await jwtVerify(tok, publicKey, {
          issuer: "https://sso.example.com",
          audience: "client-1",
        });
        expect(verified.protectedHeader.typ).toBe("logout+jwt");
        expect(verified.protectedHeader.kid).toBe("kid-1");
        expect(verified.payload.iss).toBe("https://sso.example.com");
        expect(verified.payload.sub).toBe("u-1");
        expect(verified.payload.aud).toBe("client-1");
        expect(verified.payload.iat).toBeTypeOf("number");
        expect(verified.payload.jti).toBeTypeOf("string");
        expect(verified.payload.events).toEqual({
          [BACKCHANNEL_LOGOUT_EVENT_URI]: {},
        });
        expect(verified.payload).not.toHaveProperty("nonce");
        return verified.payload;
      }),
    );
    expect(verifiedPayloads.map((p) => p.sid).sort()).toEqual([
      "sess-1",
      "sess-2",
    ]);
    expect(new Set(verifiedPayloads.map((p) => p.jti)).size).toBe(2);
  });

  it("Review Focus #1: isolates unreachable/slow/500 backchannel_logout_uri endpoints, commits DB first, delivers to healthy apps, and logs failed outcomes", async () => {
    const eventsOrder: string[] = [];
    const tx = {
      delete: vi.fn((table: unknown) => ({
        where: vi.fn().mockReturnValue({
          returning: vi.fn().mockImplementation(async () => {
            if (table === session) return [{ id: "sess-1" }];
            if (table === oauthAccessToken) return [{ id: "at-1" }];
            if (table === oauthRefreshToken) return [];
            return [{ id: "g-1" }];
          }),
        }),
      })),
    };

    const fakeDb = {
      select: vi.fn().mockReturnValueOnce(
        makeSelectChain([
          {
            appId: "app-timeout",
            oauthClientId: "client-timeout",
            sessionId: "sess-1",
            backchannelLogoutUri: "https://timeout.example.com/logout",
          },
          {
            appId: "app-ok",
            oauthClientId: "client-ok",
            sessionId: "sess-1",
            backchannelLogoutUri: "https://ok.example.com/logout",
          },
          {
            appId: "app-500",
            oauthClientId: "client-500",
            sessionId: "sess-1",
            backchannelLogoutUri: "https://err.example.com/logout",
          },
        ]),
      ),
      transaction: vi.fn(async (fn: (t: typeof tx) => Promise<unknown>) => {
        const res = await fn(tx);
        eventsOrder.push("tx:committed");
        return res;
      }),
    };

    const fetchImpl = vi.fn(
      async (url: string | URL | Request, init?: RequestInit) => {
        eventsOrder.push(`fetch:${String(url)}`);
        expect(init?.redirect).toBe("error");
        expect(init?.signal).toBeInstanceOf(AbortSignal);

        if (String(url).includes("timeout.example.com")) {
          return new Promise<Response>((_resolve, reject) => {
            init?.signal?.addEventListener("abort", () => {
              reject(new DOMException("The operation was aborted.", "TimeoutError"));
            });
          });
        }
        if (String(url).includes("err.example.com")) {
          return new Response("boom", { status: 500 });
        }
        return new Response(null, { status: 200 });
      },
    );

    const writeAuditLog = vi.fn().mockResolvedValue(undefined);

    const result = await revokeUserCompletely(
      {
        userId: "u-1",
        actorUserId: "sa-1",
        reason: "Compromised credentials",
      },
      {
        db: fakeDb as never,
        writeAuditLog,
        fetchImpl: fetchImpl as typeof fetch,
        signLogoutToken: async () => "signed.logout.jwt",
        issuer: "https://sso.example.com",
        timeoutMs: 50,
      },
    );

    expect(eventsOrder[0]).toBe("tx:committed");
    expect(result.revokedSessions).toBe(1);
    expect(result.revokedTokens).toBe(1);
    expect(result.logoutDeliveries).toHaveLength(3);

    const byApp = new Map(result.logoutDeliveries.map((d) => [d.appId, d]));
    expect(byApp.get("app-ok")?.delivered).toBe(true);
    expect(byApp.get("app-ok")?.status).toBe(200);
    expect(byApp.get("app-timeout")?.delivered).toBe(false);
    expect(byApp.get("app-500")?.delivered).toBe(false);
    expect(byApp.get("app-500")?.status).toBe(500);

    expect(writeAuditLog).toHaveBeenCalledWith(
      expect.objectContaining({
        eventType: "oidc.backchannel_logout.sent",
        appId: "app-timeout",
        outcome: "failed",
      }),
    );
    expect(writeAuditLog).toHaveBeenCalledWith(
      expect.objectContaining({
        eventType: "oidc.backchannel_logout.sent",
        appId: "app-500",
        outcome: "failed",
      }),
    );
    expect(writeAuditLog).toHaveBeenCalledWith(
      expect.objectContaining({
        eventType: "oidc.backchannel_logout.sent",
        appId: "app-ok",
        outcome: "success",
      }),
    );
  });
});

describe("customIdTokenClaims and OAuth management guards", () => {
  it("emits email, email_verified, and name strictly according to requested scopes", () => {
    const tokenUser = {
      email: "oki@team.id",
      emailVerified: true,
      name: "Oki Winarto",
    };

    expect(
      buildCustomIdTokenClaims({
        user: tokenUser,
        scopes: ["openid", "email", "profile"],
      }),
    ).toEqual({
      email: "oki@team.id",
      email_verified: true,
      name: "Oki Winarto",
    });

    expect(
      buildCustomIdTokenClaims({
        user: { ...tokenUser, emailVerified: false },
        scopes: ["openid", "email"],
      }),
    ).toEqual({
      email: "oki@team.id",
      email_verified: false,
    });

    expect(
      buildCustomIdTokenClaims({
        user: tokenUser,
        scopes: ["openid", "profile"],
      }),
    ).toEqual({
      name: "Oki Winarto",
    });

    expect(
      buildCustomIdTokenClaims({
        user: tokenUser,
        scopes: ["openid"],
      }),
    ).toEqual({});
  });

  it("blocks raw Better Auth client/resource/consent endpoints while allowing core OIDC and server-only admin paths", () => {
    for (const blocked of [
      "/oauth2/create-client",
      "/oauth2/update-client",
      "/oauth2/delete-client",
      "/oauth2/client/rotate-secret",
      "/oauth2/client/rotate-keys",
      "/oauth2/get-client",
      "/oauth2/get-clients",
      "/oauth2/public-client",
      "/oauth2/public-client-prelogin",
      "/oauth2/register",
      "/oauth2/consent",
      "/oauth2/resource/my-api",
      "/oauth2/client-resource/link",
    ]) {
      expect(isBlockedOAuthManagementPath(blocked)).toBe(true);
    }

    for (const allowed of [
      "/oauth2/authorize",
      "/oauth2/token",
      "/oauth2/userinfo",
      "/oauth2/introspect",
      "/oauth2/revoke",
      "/oauth2/end-session",
      "/admin/oauth2/create-client",
      "/admin/oauth2/update-client",
    ]) {
      expect(isBlockedOAuthManagementPath(allowed)).toBe(false);
    }
  });

  it("hasSuperAdminMfaPrivilege allows only active internal super_admin with verified MFA", () => {
    const validUser = {
      status: "active",
      userType: "internal",
      systemRole: "super_admin",
      twoFactorEnabled: true,
    };
    const validSession = { mfaVerifiedAt: new Date() };

    expect(
      hasSuperAdminMfaPrivilege({ user: validUser, session: validSession }),
    ).toBe(true);
    expect(
      hasSuperAdminMfaPrivilege({
        user: { ...validUser, systemRole: "admin" },
        session: validSession,
      }),
    ).toBe(false);
    expect(
      hasSuperAdminMfaPrivilege({
        user: { ...validUser, userType: "external" },
        session: validSession,
      }),
    ).toBe(false);
    expect(
      hasSuperAdminMfaPrivilege({
        user: { ...validUser, status: "suspended" },
        session: validSession,
      }),
    ).toBe(false);
    expect(
      hasSuperAdminMfaPrivilege({
        user: { ...validUser, twoFactorEnabled: false },
        session: validSession,
      }),
    ).toBe(false);
    expect(
      hasSuperAdminMfaPrivilege({
        user: validUser,
        session: { mfaVerifiedAt: null },
      }),
    ).toBe(false);
  });
});
