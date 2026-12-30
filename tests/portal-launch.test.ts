import { beforeEach, describe, expect, it, vi } from "vitest";
import { NextRequest } from "next/server";

const mockGetUserAppAccess = vi.hoisted(() => vi.fn());
const mockGetVerifiedSession = vi.hoisted(() => vi.fn());
const mockRevokeUserCompletely = vi.hoisted(() => vi.fn());
const mockWriteAuditLog = vi.hoisted(() => vi.fn());
const mockGetEnv = vi.hoisted(() =>
  vi.fn(() => ({
    NODE_ENV: "test",
    APP_URL: "https://sso.oki.local",
    DATABASE_URL: "postgres://user:pass@localhost:5432/test",
    BETTER_AUTH_SECRET: "a".repeat(32),
    SSO_BRAND_NAME: "SSO Oki",
    ACCESS_TOKEN_TTL_SECONDS: 900,
    SESSION_IDLE_SECONDS: 86400,
    SESSION_MAX_AGE_SECONDS: 604800,
    MAIL_TRANSPORT: "smtp",
    MAIL_FROM: "SSO Oki <noreply@sso.oki.local>",
    SMTP_PORT: 587,
    SMTP_SECURE: false,
    RP_ID: "sso.oki.local",
    RP_NAME: "SSO Oki",
  })),
);

const mockDb = vi.hoisted(() => ({
  select: vi.fn(),
  delete: vi.fn(),
  transaction: vi.fn(),
}));

vi.mock("@/lib/access/service", () => ({
  getUserAppAccess: mockGetUserAppAccess,
}));

vi.mock("@/lib/auth/mfa-gate", () => ({
  getVerifiedSession: mockGetVerifiedSession,
}));

vi.mock("@/lib/auth/revocation", () => ({
  revokeUserCompletely: mockRevokeUserCompletely,
}));

vi.mock("@/lib/audit", () => ({
  getRequestMeta: vi.fn(() => ({
    ipAddress: "203.0.113.5",
    userAgent: "Vitest Browser",
  })),
  writeAuditLog: mockWriteAuditLog,
}));

vi.mock("@/lib/env", () => ({
  getEnv: mockGetEnv,
}));

vi.mock("@/db", () => ({
  db: mockDb,
}));

import { loadLaunchTarget } from "@/lib/portal/launch";
import {
  DELETE as deleteSessions,
  GET as getSessions,
} from "@/app/api/account/sessions/route";
import { POST as signOutAllPost } from "@/app/api/account/sign-out-all/route";

function makeUser(overrides: Record<string, unknown> = {}) {
  return {
    id: "usr_1",
    email: "oki@team.id",
    name: "Oki Winarto",
    userType: "internal",
    systemRole: "user",
    status: "active",
    twoFactorEnabled: true,
    ...overrides,
  };
}

function makeApp(overrides: Record<string, unknown> = {}) {
  return {
    id: "app_1",
    slug: "crm-oki",
    name: "CRM Internal",
    description: "Kelola prospek tim.",
    category: "Operasional",
    stackLabel: "Next.js",
    iconText: "CR",
    iconUrl: null,
    accentColor: "#0f5132",
    mode: "sso",
    audience: "internal_only",
    launchUrl: "https://crm.oki.local",
    status: "active",
    ...overrides,
  };
}

function makeAuthenticatedSession(
  sessionId = "sess_current",
  userOverrides: Record<string, unknown> = {},
) {
  return {
    state: "authenticated" as const,
    session: {
      id: sessionId,
      userId: "usr_1",
      token: "secret-session-token-do-not-expose",
      expiresAt: new Date("2026-12-31T00:00:00.000Z"),
      mfaVerifiedAt: new Date("2026-12-30T00:00:00.000Z"),
      authMethod: "totp",
    },
    user: makeUser(userOverrides),
  };
}

function makeRequest(
  path: string,
  init: {
    method?: string;
    origin?: string | null;
    body?: Record<string, unknown>;
    cookie?: string;
  } = {},
): NextRequest {
  const headers = new Headers();
  if (init.origin !== null) {
    headers.set("origin", init.origin ?? "https://sso.oki.local");
  }
  if (init.body) {
    headers.set("content-type", "application/json");
  }
  if (init.cookie) {
    headers.set("cookie", init.cookie);
  }
  return new NextRequest(`https://sso.oki.local${path}`, {
    method: init.method ?? "GET",
    headers,
    body: init.body ? JSON.stringify(init.body) : undefined,
  });
}

describe("loadLaunchTarget", () => {
  beforeEach(() => {
    mockGetUserAppAccess.mockReset();
  });

  it("allows assigned active SSO app with isManual: false", async () => {
    mockGetUserAppAccess.mockResolvedValueOnce({
      user: makeUser(),
      app: makeApp({ mode: "sso", stackLabel: "Next.js" }),
      access: { allowed: true, role: "editor", source: "group" },
      scopedGroups: ["tim-inti"],
    });

    const result = await loadLaunchTarget("usr_1", "crm-oki");
    expect(result).toMatchObject({
      outcome: "allow",
      role: "editor",
      isManual: false,
      isMaintenanceBypass: false,
      app: {
        slug: "crm-oki",
        mode: "sso",
        stackLabel: "Next.js",
        launchUrl: "https://crm.oki.local",
      },
    });
    expect(mockGetUserAppAccess).toHaveBeenCalledWith("usr_1", {
      slug: "crm-oki",
    });
  });

  it("allows assigned bookmark app with isManual: true and strips stackLabel for external user", async () => {
    mockGetUserAppAccess.mockResolvedValueOnce({
      user: makeUser({ userType: "external" }),
      app: makeApp({
        slug: "portal-mitra",
        mode: "bookmark",
        audience: "shared",
        stackLabel: "WordPress Internal v6",
        launchUrl: "https://mitra.oki.local/login",
      }),
      access: { allowed: true, role: "client_viewer", source: "direct" },
      scopedGroups: ["mitra-a"],
    });

    const result = await loadLaunchTarget("usr_1", "portal-mitra");
    expect(result).toMatchObject({
      outcome: "allow",
      role: "client_viewer",
      isManual: true,
      app: {
        slug: "portal-mitra",
        stackLabel: null,
      },
    });
  });

  it("denies unassigned user", async () => {
    mockGetUserAppAccess.mockResolvedValueOnce({
      user: makeUser(),
      app: makeApp(),
      access: { allowed: false, reason: "not_assigned" },
      scopedGroups: [],
    });

    const result = await loadLaunchTarget("usr_1", "crm-oki");
    expect(result).toEqual({
      outcome: "denied",
      reason: "not_assigned",
      appSlug: "crm-oki",
    });
  });

  it("denies external user targeting internal_only app", async () => {
    mockGetUserAppAccess.mockResolvedValueOnce({
      user: makeUser({ userType: "external" }),
      app: makeApp({ audience: "internal_only" }),
      access: { allowed: false, reason: "audience_mismatch" },
      scopedGroups: [],
    });

    const result = await loadLaunchTarget("usr_1", "crm-oki");
    expect(result).toEqual({
      outcome: "denied",
      reason: "audience_mismatch",
      appSlug: "crm-oki",
    });
  });

  it("denies archived app", async () => {
    mockGetUserAppAccess.mockResolvedValueOnce({
      user: makeUser(),
      app: makeApp({ status: "archived" }),
      access: { allowed: false, reason: "app_archived" },
      scopedGroups: [],
    });

    const result = await loadLaunchTarget("usr_1", "crm-oki");
    expect(result).toEqual({
      outcome: "denied",
      reason: "app_archived",
      appSlug: "crm-oki",
    });
  });

  it("denies unsafe launchUrl scheme such as javascript:", async () => {
    mockGetUserAppAccess.mockResolvedValueOnce({
      user: makeUser(),
      app: makeApp({ launchUrl: "javascript:alert(1)" }),
      access: { allowed: true, role: "member", source: "direct" },
      scopedGroups: [],
    });

    const result = await loadLaunchTarget("usr_1", "crm-oki");
    expect(result).toEqual({
      outcome: "denied",
      reason: "unsafe_launch_url",
      appSlug: "crm-oki",
    });
  });

  it("returns maintenance for regular member on maintenance app", async () => {
    mockGetUserAppAccess.mockResolvedValueOnce({
      user: makeUser(),
      app: makeApp({ status: "maintenance" }),
      access: { allowed: false, reason: "app_maintenance" },
      scopedGroups: [],
    });

    const result = await loadLaunchTarget("usr_1", "crm-oki");
    expect(result).toEqual({
      outcome: "maintenance",
      app: {
        slug: "crm-oki",
        name: "CRM Internal",
      },
    });
  });

  it("allows assigned app admin to bypass maintenance", async () => {
    mockGetUserAppAccess.mockResolvedValueOnce({
      user: makeUser(),
      app: makeApp({ status: "maintenance" }),
      access: { allowed: true, role: "admin", source: "direct" },
      scopedGroups: [],
    });

    const result = await loadLaunchTarget("usr_1", "crm-oki");
    expect(result).toMatchObject({
      outcome: "allow",
      role: "admin",
      isManual: false,
      isMaintenanceBypass: true,
    });
  });
});

describe("/api/account/sessions", () => {
  beforeEach(() => {
    mockGetVerifiedSession.mockReset();
    mockWriteAuditLog.mockReset();
    mockDb.select.mockReset();
    mockDb.delete.mockReset();
    mockDb.transaction.mockReset();
  });

  it("GET rejects unauthenticated and unverified-MFA sessions with 401", async () => {
    for (const state of [
      "unauthenticated",
      "needs_mfa_setup",
      "needs_mfa_verify",
      "suspended",
    ] as const) {
      mockGetVerifiedSession.mockResolvedValueOnce({ state });
      const res = await getSessions(makeRequest("/api/account/sessions"));
      expect(res.status).toBe(401);
      expect(res.headers.get("cache-control")).toBe("no-store");
    }
  });

  it("GET returns sanitized active sessions without exposing tokens", async () => {
    mockGetVerifiedSession.mockResolvedValueOnce(
      makeAuthenticatedSession("sess_current"),
    );

    const rows = [
      {
        id: "sess_current",
        ipAddress: "203.0.113.5",
        userAgent: "Mozilla/5.0 Chrome/130",
        createdAt: new Date("2026-12-30T01:00:00.000Z"),
        updatedAt: new Date("2026-12-30T03:00:00.000Z"),
        expiresAt: new Date("2026-12-31T03:00:00.000Z"),
        authMethod: "totp",
        mfaVerifiedAt: new Date("2026-12-30T01:00:00.000Z"),
      },
      {
        id: "sess_other",
        ipAddress: "198.51.100.9",
        userAgent: "Mozilla/5.0 Firefox/135",
        createdAt: new Date("2026-12-29T01:00:00.000Z"),
        updatedAt: new Date("2026-12-29T08:00:00.000Z"),
        expiresAt: new Date("2026-12-30T08:00:00.000Z"),
        authMethod: "passkey",
        mfaVerifiedAt: new Date("2026-12-29T01:00:00.000Z"),
      },
    ];

    const mockOrderBy = vi.fn().mockResolvedValueOnce(rows);
    const mockWhere = vi.fn(() => ({ orderBy: mockOrderBy }));
    const mockFrom = vi.fn(() => ({ where: mockWhere }));
    mockDb.select.mockReturnValueOnce({ from: mockFrom });

    const res = await getSessions(makeRequest("/api/account/sessions"));
    expect(res.status).toBe(200);
    expect(res.headers.get("cache-control")).toBe("no-store");
    const json = await res.json();
    expect(json.sessions).toHaveLength(2);
    expect(json.sessions[0]).toMatchObject({
      id: "sess_current",
      isCurrent: true,
      authMethod: "totp",
    });
    expect(json.sessions[1]).toMatchObject({
      id: "sess_other",
      isCurrent: false,
      authMethod: "passkey",
    });
    expect(JSON.stringify(json)).not.toContain("secret-session-token");
  });

  it("DELETE rejects mismatched Origin with 403", async () => {
    const res = await deleteSessions(
      makeRequest("/api/account/sessions", {
        method: "DELETE",
        origin: "https://evil.example",
        body: { revokeOthers: true },
      }),
    );
    expect(res.status).toBe(403);
    expect(mockGetVerifiedSession).not.toHaveBeenCalled();
  });

  it("DELETE rejects unauthenticated or unverified-MFA sessions with 401", async () => {
    mockGetVerifiedSession.mockResolvedValueOnce({ state: "needs_mfa_verify" });
    const res = await deleteSessions(
      makeRequest("/api/account/sessions", {
        method: "DELETE",
        body: { revokeOthers: true },
      }),
    );
    expect(res.status).toBe(401);
  });

  it("DELETE rejects revoking current session directly with 400", async () => {
    mockGetVerifiedSession.mockResolvedValueOnce(
      makeAuthenticatedSession("sess_current"),
    );

    const res = await deleteSessions(
      makeRequest("/api/account/sessions", {
        method: "DELETE",
        body: { sessionId: "sess_current" },
      }),
    );
    expect(res.status).toBe(400);
    expect(mockDb.transaction).not.toHaveBeenCalled();
  });

  it("DELETE revokes only other sessions when revokeOthers is true", async () => {
    mockGetVerifiedSession.mockResolvedValueOnce(
      makeAuthenticatedSession("sess_current"),
    );

    const selectWhere = vi.fn().mockResolvedValueOnce([{ id: "sess_other_1" }, { id: "sess_other_2" }]);
    const deleteReturning = vi.fn().mockResolvedValueOnce([{ id: "sess_other_1" }, { id: "sess_other_2" }]);
    const deleteWhere = vi.fn(() => ({ returning: deleteReturning }));
    const deleteTokenWhere = vi.fn().mockResolvedValue(undefined);

    const tx = {
      select: vi.fn(() => ({ from: vi.fn(() => ({ where: selectWhere })) })),
      delete: vi.fn()
        .mockImplementationOnce(() => ({ where: deleteTokenWhere }))
        .mockImplementationOnce(() => ({ where: deleteTokenWhere }))
        .mockImplementationOnce(() => ({ where: deleteWhere })),
    };
    mockDb.transaction.mockImplementationOnce(async (cb: (client: typeof tx) => unknown) => cb(tx));

    const res = await deleteSessions(
      makeRequest("/api/account/sessions", {
        method: "DELETE",
        body: { revokeOthers: true },
      }),
    );

    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ ok: true, revokedCount: 2 });
    expect(mockWriteAuditLog).toHaveBeenCalledWith(
      expect.objectContaining({
        eventType: "user.sessions.revoked_others",
        actorUserId: "usr_1",
        targetUserId: "usr_1",
        outcome: "success",
      }),
    );
  });

  it("DELETE revokes a single other session when sessionId is provided", async () => {
    mockGetVerifiedSession.mockResolvedValueOnce(
      makeAuthenticatedSession("sess_current"),
    );

    const deleteTokenWhere = vi.fn().mockResolvedValue(undefined);
    const deleteReturning = vi.fn().mockResolvedValueOnce([{ id: "sess_other_1" }]);
    const deleteWhere = vi.fn(() => ({ returning: deleteReturning }));

    const tx = {
      delete: vi.fn()
        .mockImplementationOnce(() => ({ where: deleteTokenWhere }))
        .mockImplementationOnce(() => ({ where: deleteTokenWhere }))
        .mockImplementationOnce(() => ({ where: deleteWhere })),
    };
    mockDb.transaction.mockImplementationOnce(async (cb: (client: typeof tx) => unknown) => cb(tx));

    const res = await deleteSessions(
      makeRequest("/api/account/sessions", {
        method: "DELETE",
        body: { sessionId: "sess_other_1" },
      }),
    );

    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ ok: true, revokedCount: 1 });
    expect(mockWriteAuditLog).toHaveBeenCalledWith(
      expect.objectContaining({
        eventType: "user.session.revoked",
        actorUserId: "usr_1",
        targetUserId: "usr_1",
        outcome: "success",
      }),
    );
  });
});

describe("POST /api/account/sign-out-all", () => {
  beforeEach(() => {
    mockGetVerifiedSession.mockReset();
    mockRevokeUserCompletely.mockReset();
  });

  it("rejects mismatched Origin with 403", async () => {
    const res = await signOutAllPost(
      makeRequest("/api/account/sign-out-all", {
        method: "POST",
        origin: "https://attacker.example",
      }),
    );
    expect(res.status).toBe(403);
    expect(mockRevokeUserCompletely).not.toHaveBeenCalled();
  });

  it("rejects unauthenticated or unverified-MFA sessions with 401", async () => {
    mockGetVerifiedSession.mockResolvedValueOnce({ state: "needs_mfa_setup" });
    const res = await signOutAllPost(
      makeRequest("/api/account/sign-out-all", { method: "POST" }),
    );
    expect(res.status).toBe(401);
    expect(mockRevokeUserCompletely).not.toHaveBeenCalled();
  });

  it("calls revokeUserCompletely, clears session cookies, and returns 200", async () => {
    mockGetVerifiedSession.mockResolvedValueOnce(
      makeAuthenticatedSession("sess_current"),
    );
    mockRevokeUserCompletely.mockResolvedValueOnce({
      revokedSessions: 3,
      revokedTokens: 5,
      logoutDeliveries: [],
    });

    const res = await signOutAllPost(
      makeRequest("/api/account/sign-out-all", {
        method: "POST",
        cookie: "__Secure-better-auth.session_token=abc.sig",
      }),
    );

    expect(res.status).toBe(200);
    expect(res.headers.get("cache-control")).toBe("no-store");
    expect(mockRevokeUserCompletely).toHaveBeenCalledWith({
      userId: "usr_1",
      actorUserId: "usr_1",
      reason: "user_global_sign_out",
      reqMeta: {
        ipAddress: "203.0.113.5",
        userAgent: "Vitest Browser",
      },
    });
    expect(res.headers.getSetCookie().join("\n")).toContain("Max-Age=0");
    expect(await res.json()).toEqual({
      ok: true,
      revokedSessions: 3,
      revokedTokens: 5,
    });
  });
});
