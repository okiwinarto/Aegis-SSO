import crypto from "node:crypto";
import { symmetricDecrypt, symmetricEncrypt } from "better-auth/crypto";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { NextRequest } from "next/server";

const TEST_SECRET = "a".repeat(32);

const mockGetUserAppAccess = vi.hoisted(() => vi.fn());
const mockGetVerifiedSession = vi.hoisted(() => vi.fn());
const mockRevokeUserCompletely = vi.hoisted(() => vi.fn());
const mockWriteAuditLog = vi.hoisted(() => vi.fn());
const mockVerifyPassword = vi.hoisted(() => vi.fn());
const mockViewBackupCodes = vi.hoisted(() => vi.fn());
const mockGetEnv = vi.hoisted(() =>
  vi.fn(
    (): {
      NODE_ENV: string;
      APP_URL: string;
      DATABASE_URL: string;
      BETTER_AUTH_SECRET: string;
      SSO_BRAND_NAME: string;
      ACCESS_TOKEN_TTL_SECONDS: number;
      SESSION_IDLE_SECONDS: number;
      SESSION_MAX_AGE_SECONDS: number;
      MAIL_TRANSPORT: string;
      MAIL_FROM: string;
      SMTP_HOST?: string;
      SMTP_PORT: number;
      SMTP_SECURE: boolean;
      SMTP_USER?: string;
      SMTP_PASS?: string;
      RP_ID: string;
      RP_NAME: string;
    } => ({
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
    }),
  ),
);

const mockDb = vi.hoisted(() => ({
  select: vi.fn(),
  insert: vi.fn(),
  update: vi.fn(),
  delete: vi.fn(),
  execute: vi.fn(),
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

vi.mock("@/lib/auth", () => ({
  auth: {
    $context: Promise.resolve({
      secretConfig: "a".repeat(32),
    }),
    api: {
      verifyPassword: mockVerifyPassword,
      viewBackupCodes: mockViewBackupCodes,
    },
  },
}));

vi.mock("@/lib/audit", () => ({
  getRequestMeta: vi.fn(() => ({
    ipAddress: "203.0.113.5",
    userAgent: "Vitest Browser",
  })),
  writeAuditLog: mockWriteAuditLog,
}));

const mockSendMail = vi.hoisted(() => vi.fn().mockResolvedValue({ messageId: "m1" }));
const mockCreateTransport = vi.hoisted(() =>
  vi.fn(() => ({
    sendMail: mockSendMail,
  })),
);

vi.mock("nodemailer", () => ({
  default: {
    createTransport: mockCreateTransport,
  },
}));

vi.mock("@/lib/env", () => ({
  getEnv: mockGetEnv,
}));

vi.mock("@/db", () => ({
  db: mockDb,
}));

import { loadLaunchTarget } from "@/lib/portal/launch";
import { sendTransactionalEmail } from "@/lib/mail/mailer";
import { POST as backupCodesPost } from "@/app/api/account/backup-codes/route";
import { POST as rotate2faPost } from "@/app/api/account/rotate-2fa/route";
import {
  DELETE as deleteSessions,
  GET as getSessions,
} from "@/app/api/account/sessions/route";
import { POST as signOutAllPost } from "@/app/api/account/sign-out-all/route";

const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

function testBase32Decode(input: string): Buffer {
  const cleaned = input.replace(/=+$/g, "").toUpperCase();
  let bits = 0;
  let value = 0;
  const bytes: number[] = [];
  for (const char of cleaned) {
    const idx = BASE32_ALPHABET.indexOf(char);
    if (idx === -1) continue;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      bytes.push((value >>> (bits - 8)) & 255);
      bits -= 8;
    }
  }
  return Buffer.from(bytes);
}

function generateTotpFromKey(key: Buffer): string {
  const counter = Math.floor(Date.now() / 30_000);
  const counterBuf = Buffer.alloc(8);
  counterBuf.writeBigUInt64BE(BigInt(counter), 0);
  const digest = crypto.createHmac("sha1", key).update(counterBuf).digest();
  const offset = digest[digest.length - 1]! & 0x0f;
  const binary =
    ((digest[offset]! & 0x7f) << 24) |
    ((digest[offset + 1]! & 0xff) << 16) |
    ((digest[offset + 2]! & 0xff) << 8) |
    (digest[offset + 3]! & 0xff);
  return String(binary % 1_000_000).padStart(6, "0");
}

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

  it("denies external user targeting internal_only app with exact audience_blocked reason", async () => {
    mockGetUserAppAccess.mockResolvedValueOnce({
      user: makeUser({ userType: "external" }),
      app: makeApp({ audience: "internal_only" }),
      access: { allowed: false, reason: "audience_blocked" },
      scopedGroups: [],
    });

    const result = await loadLaunchTarget("usr_1", "crm-oki");
    expect(result).toEqual({
      outcome: "denied",
      reason: "audience_blocked",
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

  it("DELETE rejects mismatched or missing Origin with 403", async () => {
    const mismatchRes = await deleteSessions(
      makeRequest("/api/account/sessions", {
        method: "DELETE",
        origin: "https://evil.example",
        body: { revokeOthers: true },
      }),
    );
    expect(mismatchRes.status).toBe(403);

    const missingRes = await deleteSessions(
      makeRequest("/api/account/sessions", {
        method: "DELETE",
        origin: null,
        body: { revokeOthers: true },
      }),
    );
    expect(missingRes.status).toBe(403);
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

  it("DELETE rejects invalid or conflicting body params with 400", async () => {
    mockGetVerifiedSession.mockResolvedValue(
      makeAuthenticatedSession("sess_current"),
    );

    const bothRes = await deleteSessions(
      makeRequest("/api/account/sessions", {
        method: "DELETE",
        body: { sessionId: "sess_other", revokeOthers: true },
      }),
    );
    expect(bothRes.status).toBe(400);

    const emptyRes = await deleteSessions(
      makeRequest("/api/account/sessions", {
        method: "DELETE",
        body: {},
      }),
    );
    expect(emptyRes.status).toBe(400);
    expect(mockDb.transaction).not.toHaveBeenCalled();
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

  it("DELETE returns 404 when targeting another user's or nonexistent session", async () => {
    mockGetVerifiedSession.mockResolvedValueOnce(
      makeAuthenticatedSession("sess_current"),
    );

    const deleteTokenWhere = vi.fn().mockResolvedValue(undefined);
    const deleteReturning = vi.fn().mockResolvedValueOnce([]);
    const deleteWhere = vi.fn(() => ({ returning: deleteReturning }));

    const tx = {
      delete: vi
        .fn()
        .mockImplementationOnce(() => ({ where: deleteTokenWhere }))
        .mockImplementationOnce(() => ({ where: deleteTokenWhere }))
        .mockImplementationOnce(() => ({ where: deleteWhere })),
    };
    mockDb.transaction.mockImplementationOnce(
      async (cb: (client: typeof tx) => unknown) => cb(tx),
    );

    const res = await deleteSessions(
      makeRequest("/api/account/sessions", {
        method: "DELETE",
        body: { sessionId: "sess_belonging_to_other_user" },
      }),
    );

    expect(res.status).toBe(404);
    expect(mockWriteAuditLog).not.toHaveBeenCalled();
  });

  it("DELETE revokes only other sessions when revokeOthers is true", async () => {
    mockGetVerifiedSession.mockResolvedValueOnce(
      makeAuthenticatedSession("sess_current"),
    );

    const selectWhere = vi
      .fn()
      .mockResolvedValueOnce([{ id: "sess_other_1" }, { id: "sess_other_2" }]);
    const deleteReturning = vi
      .fn()
      .mockResolvedValueOnce([{ id: "sess_other_1" }, { id: "sess_other_2" }]);
    const deleteWhere = vi.fn(() => ({ returning: deleteReturning }));
    const deleteTokenWhere = vi.fn().mockResolvedValue(undefined);

    const tx = {
      select: vi.fn(() => ({ from: vi.fn(() => ({ where: selectWhere })) })),
      delete: vi
        .fn()
        .mockImplementationOnce(() => ({ where: deleteTokenWhere }))
        .mockImplementationOnce(() => ({ where: deleteTokenWhere }))
        .mockImplementationOnce(() => ({ where: deleteWhere })),
    };
    mockDb.transaction.mockImplementationOnce(
      async (cb: (client: typeof tx) => unknown) => cb(tx),
    );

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
    const deleteReturning = vi
      .fn()
      .mockResolvedValueOnce([{ id: "sess_other_1" }]);
    const deleteWhere = vi.fn(() => ({ returning: deleteReturning }));

    const tx = {
      delete: vi
        .fn()
        .mockImplementationOnce(() => ({ where: deleteTokenWhere }))
        .mockImplementationOnce(() => ({ where: deleteTokenWhere }))
        .mockImplementationOnce(() => ({ where: deleteWhere })),
    };
    mockDb.transaction.mockImplementationOnce(
      async (cb: (client: typeof tx) => unknown) => cb(tx),
    );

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

describe("POST /api/account/backup-codes", () => {
  beforeEach(() => {
    mockGetVerifiedSession.mockReset();
    mockWriteAuditLog.mockReset();
    mockVerifyPassword.mockReset();
    mockViewBackupCodes.mockReset();
    mockDb.execute.mockReset();
    mockDb.execute.mockResolvedValue({ rows: [{ count: 1 }] });
  });

  it("returns 429 and writes denied audit log when rate limit is exceeded", async () => {
    mockGetVerifiedSession.mockResolvedValueOnce(makeAuthenticatedSession());
    mockDb.execute.mockResolvedValueOnce({ rows: [{ count: 6 }] });

    const res = await backupCodesPost(
      makeRequest("/api/account/backup-codes", {
        method: "POST",
        body: { password: "ValidPassword123!" },
      }),
    );

    expect(res.status).toBe(429);
    expect(res.headers.get("retry-after")).toBe("60");
    expect(mockVerifyPassword).not.toHaveBeenCalled();
    expect(mockWriteAuditLog).toHaveBeenCalledWith(
      expect.objectContaining({
        eventType: "user.backup_codes.rate_limited",
        outcome: "denied",
      }),
    );
  });

  it("returns 400 and writes failed audit log on wrong password", async () => {
    mockGetVerifiedSession.mockResolvedValueOnce(makeAuthenticatedSession());
    mockVerifyPassword.mockResolvedValueOnce({ status: false });

    const res = await backupCodesPost(
      makeRequest("/api/account/backup-codes", {
        method: "POST",
        body: { password: "WrongPassword123!" },
      }),
    );

    expect(res.status).toBe(400);
    expect(mockViewBackupCodes).not.toHaveBeenCalled();
    expect(mockWriteAuditLog).toHaveBeenCalledWith(
      expect.objectContaining({
        eventType: "user.backup_codes.view_failed",
        outcome: "failed",
      }),
    );
  });

  it("returns 200 with backup codes and writes success audit log", async () => {
    mockGetVerifiedSession.mockResolvedValueOnce(makeAuthenticatedSession());
    mockVerifyPassword.mockResolvedValueOnce({ status: true });
    mockViewBackupCodes.mockResolvedValueOnce({
      backupCodes: ["abcde-12345", "fghij-67890"],
    });

    const res = await backupCodesPost(
      makeRequest("/api/account/backup-codes", {
        method: "POST",
        body: { password: "ValidPassword123!" },
      }),
    );

    expect(res.status).toBe(200);
    expect(res.headers.get("cache-control")).toBe("no-store");
    expect(await res.json()).toEqual({
      ok: true,
      backupCodes: ["abcde-12345", "fghij-67890"],
    });
    expect(mockWriteAuditLog).toHaveBeenCalledWith(
      expect.objectContaining({
        eventType: "user.backup_codes.viewed",
        outcome: "success",
      }),
    );
  });

  it("keys rate limit strictly by userId even when X-Forwarded-For changes", async () => {
    mockGetVerifiedSession
      .mockResolvedValueOnce(makeAuthenticatedSession())
      .mockResolvedValueOnce(makeAuthenticatedSession());
    mockVerifyPassword
      .mockResolvedValueOnce({ status: false })
      .mockResolvedValueOnce({ status: false });

    const req1 = new NextRequest("https://sso.oki.local/api/account/backup-codes", {
      method: "POST",
      headers: {
        origin: "https://sso.oki.local",
        "content-type": "application/json",
        "x-forwarded-for": "198.51.100.1",
      },
      body: JSON.stringify({ password: "WrongPassword1!" }),
    });
    const req2 = new NextRequest("https://sso.oki.local/api/account/backup-codes", {
      method: "POST",
      headers: {
        origin: "https://sso.oki.local",
        "content-type": "application/json",
        "x-forwarded-for": "203.0.113.99",
      },
      body: JSON.stringify({ password: "WrongPassword2!" }),
    });

    await backupCodesPost(req1);
    await backupCodesPost(req2);

    expect(mockDb.execute).toHaveBeenCalledTimes(2);
    const extractParamValues = (sqlObj: { queryChunks: unknown[] }) =>
      sqlObj.queryChunks.flatMap((chunk) => {
        if (typeof chunk === "string" || typeof chunk === "number") {
          return [chunk];
        }
        if (chunk && typeof chunk === "object" && "value" in chunk && "encoder" in chunk) {
          return [(chunk as { value: unknown }).value];
        }
        return [];
      });

    const firstParams = extractParamValues(mockDb.execute.mock.calls[0]![0]);
    const secondParams = extractParamValues(mockDb.execute.mock.calls[1]![0]);
    expect(firstParams).toContain("backup_codes:usr_1");
    expect(secondParams).toContain("backup_codes:usr_1");
    expect(firstParams).not.toContain("198.51.100.1");
    expect(secondParams).not.toContain("203.0.113.99");
  });
});

describe("sendTransactionalEmail SMTP timeouts", () => {
  it("configures connectionTimeout, greetingTimeout, and socketTimeout on nodemailer transport", async () => {
    mockCreateTransport.mockClear();
    mockSendMail.mockClear();
    mockGetEnv.mockReturnValueOnce({
      NODE_ENV: "production",
      APP_URL: "https://sso.oki.local",
      DATABASE_URL: "postgres://user:pass@localhost:5432/test",
      BETTER_AUTH_SECRET: "a".repeat(32),
      SSO_BRAND_NAME: "SSO Oki",
      ACCESS_TOKEN_TTL_SECONDS: 900,
      SESSION_IDLE_SECONDS: 86400,
      SESSION_MAX_AGE_SECONDS: 604800,
      MAIL_TRANSPORT: "smtp",
      MAIL_FROM: "SSO Oki <noreply@sso.oki.local>",
      SMTP_HOST: "smtp.hostinger.com",
      SMTP_PORT: 465,
      SMTP_SECURE: true,
      SMTP_USER: "noreply@sso.oki.local",
      SMTP_PASS: "smtp-pass",
      RP_ID: "sso.oki.local",
      RP_NAME: "SSO Oki",
    });

    await sendTransactionalEmail({
      to: "user@team.id",
      subject: "Test",
      text: "Hello",
      html: "<p>Hello</p>",
    });

    expect(mockCreateTransport).toHaveBeenCalledWith(
      expect.objectContaining({
        host: "smtp.hostinger.com",
        port: 465,
        secure: true,
        connectionTimeout: 10_000,
        greetingTimeout: 10_000,
        socketTimeout: 15_000,
      }),
    );
  });
});

describe("POST /api/account/rotate-2fa", () => {
  beforeEach(() => {
    mockGetVerifiedSession.mockReset();
    mockWriteAuditLog.mockReset();
    mockVerifyPassword.mockReset();
    mockDb.select.mockReset();
    mockDb.insert.mockReset();
    mockDb.update.mockReset();
    mockDb.delete.mockReset();
    mockDb.execute.mockReset();
    mockDb.transaction.mockReset();
    mockDb.execute.mockResolvedValue({ rows: [{ count: 1 }] });
  });

  it("start rejects with 429 when twoFactor account is locked", async () => {
    mockGetVerifiedSession.mockResolvedValueOnce(makeAuthenticatedSession());
    const encryptedSecret = await symmetricEncrypt({
      key: TEST_SECRET,
      data: "existing-raw-secret-32-chars-000",
    });

    mockDb.select.mockReturnValueOnce({
      from: vi.fn(() => ({
        where: vi.fn(() => ({
          limit: vi.fn().mockResolvedValueOnce([
            {
              id: "tf_1",
              secret: encryptedSecret,
              failedVerificationCount: 10,
              lockedUntil: new Date(Date.now() + 600_000),
            },
          ]),
        })),
      })),
    });

    const res = await rotate2faPost(
      makeRequest("/api/account/rotate-2fa", {
        method: "POST",
        body: { action: "start", currentTotpCode: "000000" },
      }),
    );

    expect(res.status).toBe(429);
    expect(res.headers.get("retry-after")).toBeTruthy();
    expect(mockWriteAuditLog).toHaveBeenCalledWith(
      expect.objectContaining({
        eventType: "user.mfa_rotate.locked",
        outcome: "denied",
      }),
    );
  });

  it("start increments failedVerificationCount and locks after 10 wrong TOTP attempts", async () => {
    mockGetVerifiedSession.mockResolvedValueOnce(makeAuthenticatedSession());
    const encryptedSecret = await symmetricEncrypt({
      key: TEST_SECRET,
      data: "existing-raw-secret-32-chars-000",
    });

    mockDb.select.mockReturnValueOnce({
      from: vi.fn(() => ({
        where: vi.fn(() => ({
          limit: vi.fn().mockResolvedValueOnce([
            {
              id: "tf_1",
              secret: encryptedSecret,
              failedVerificationCount: 9,
              lockedUntil: null,
            },
          ]),
        })),
      })),
    });

    let updatePayload: Record<string, unknown> | null = null;
    mockDb.update.mockReturnValueOnce({
      set: vi.fn((vals: Record<string, unknown>) => {
        updatePayload = vals;
        return { where: vi.fn().mockResolvedValueOnce(undefined) };
      }),
    });

    const wrongCode =
      generateTotpFromKey(Buffer.from("existing-raw-secret-32-chars-000", "utf8")) ===
      "111111"
        ? "222222"
        : "111111";

    const res = await rotate2faPost(
      makeRequest("/api/account/rotate-2fa", {
        method: "POST",
        body: { action: "start", currentTotpCode: wrongCode },
      }),
    );

    expect(res.status).toBe(429);
    expect(updatePayload).toMatchObject({
      failedVerificationCount: 10,
    });
    expect((updatePayload as unknown as { lockedUntil: Date }).lockedUntil).toBeInstanceOf(
      Date,
    );
    expect(mockWriteAuditLog).toHaveBeenCalledWith(
      expect.objectContaining({
        eventType: "user.mfa_rotate.start_failed",
        outcome: "failed",
        metadata: expect.objectContaining({
          failedCount: 10,
          locked: true,
        }),
      }),
    );
  });

  it("confirm deletes pending row and returns 429 on 5th failed attempt", async () => {
    mockGetVerifiedSession.mockResolvedValueOnce(makeAuthenticatedSession());
    const pendingRawSecret = "pending-new-secret-32-chars-0000";
    const encryptedPending = await symmetricEncrypt({
      key: TEST_SECRET,
      data: JSON.stringify({ secret: pendingRawSecret, attempts: 4 }),
    });

    mockDb.select.mockReturnValueOnce({
      from: vi.fn(() => ({
        where: vi.fn(() => ({
          limit: vi.fn().mockResolvedValueOnce([
            { id: "ver_1", value: encryptedPending },
          ]),
        })),
      })),
    });

    const deleteWhere = vi.fn().mockResolvedValueOnce(undefined);
    mockDb.delete.mockReturnValueOnce({ where: deleteWhere });

    const wrongCode =
      generateTotpFromKey(Buffer.from(pendingRawSecret, "utf8")) === "000000"
        ? "999999"
        : "000000";

    const res = await rotate2faPost(
      makeRequest("/api/account/rotate-2fa", {
        method: "POST",
        body: { action: "confirm", code: wrongCode },
      }),
    );

    expect(res.status).toBe(429);
    expect(deleteWhere).toHaveBeenCalledTimes(1);
    expect(mockWriteAuditLog).toHaveBeenCalledWith(
      expect.objectContaining({
        eventType: "user.mfa_rotate.confirm_failed",
        outcome: "failed",
        metadata: expect.objectContaining({
          attempts: 5,
          invalidated: true,
        }),
      }),
    );
  });

  it("supports end-to-end TOTP and backup-code crypto interop across start and confirm", async () => {
    mockGetVerifiedSession.mockResolvedValue(makeAuthenticatedSession());

    // START with valid current TOTP -> resets failures & persists encrypted pending secret
    const oldRawSecret = "existing-raw-secret-32-chars-000";
    const oldEncrypted = await symmetricEncrypt({
      key: TEST_SECRET,
      data: oldRawSecret,
    });
    const oldCode = generateTotpFromKey(Buffer.from(oldRawSecret, "utf8"));

    mockDb.select.mockReturnValueOnce({
      from: vi.fn(() => ({
        where: vi.fn(() => ({
          limit: vi.fn().mockResolvedValueOnce([
            {
              id: "tf_1",
              secret: oldEncrypted,
              failedVerificationCount: 3,
              lockedUntil: null,
            },
          ]),
        })),
      })),
    });

    let resetPayload: Record<string, unknown> | null = null;
    mockDb.update.mockReturnValueOnce({
      set: vi.fn((vals: Record<string, unknown>) => {
        resetPayload = vals;
        return { where: vi.fn().mockResolvedValueOnce(undefined) };
      }),
    });

    let storedPendingValue = "";
    const startTx = {
      delete: vi.fn(() => ({ where: vi.fn().mockResolvedValueOnce(undefined) })),
      insert: vi.fn(() => ({
        values: vi.fn((row: { value: string }) => {
          storedPendingValue = row.value;
          return Promise.resolve();
        }),
      })),
    };
    mockDb.transaction.mockImplementationOnce(
      async (cb: (client: typeof startTx) => unknown) => cb(startTx),
    );

    const startRes = await rotate2faPost(
      makeRequest("/api/account/rotate-2fa", {
        method: "POST",
        body: { action: "start", currentTotpCode: oldCode },
      }),
    );
    expect(startRes.status).toBe(200);
    expect(resetPayload).toEqual({
      failedVerificationCount: 0,
      lockedUntil: null,
    });

    const startJson = (await startRes.json()) as {
      totpURI: string;
      manualSecret: string;
    };
    const uri = new URL(startJson.totpURI);
    expect(uri.protocol).toBe("otpauth:");
    expect(uri.searchParams.get("secret")).toBe(startJson.manualSecret);

    // Derive TOTP exactly as Google Authenticator does (Base32 decode URI secret)
    const decodedKey = testBase32Decode(startJson.manualSecret);
    const newCode = generateTotpFromKey(decodedKey);

    // CONFIRM with derived TOTP code
    mockDb.select.mockReturnValueOnce({
      from: vi.fn(() => ({
        where: vi.fn(() => ({
          limit: vi.fn().mockResolvedValueOnce([
            { id: "ver_2", value: storedPendingValue },
          ]),
        })),
      })),
    });

    let updatedTwoFactor: {
      secret: string;
      backupCodes: string;
      verified: boolean;
      failedVerificationCount: number;
      lockedUntil: null;
    } | null = null;
    const confirmTx = {
      update: vi.fn(() => ({
        set: vi.fn((vals: typeof updatedTwoFactor) => {
          updatedTwoFactor = vals;
          return {
            where: vi.fn(() => ({
              returning: vi.fn().mockResolvedValueOnce([{ id: "tf_1" }]),
            })),
          };
        }),
      })),
      insert: vi.fn(),
      delete: vi.fn(() => ({ where: vi.fn().mockResolvedValueOnce(undefined) })),
    };
    mockDb.transaction.mockImplementationOnce(
      async (cb: (client: typeof confirmTx) => unknown) => cb(confirmTx),
    );

    const confirmRes = await rotate2faPost(
      makeRequest("/api/account/rotate-2fa", {
        method: "POST",
        body: { action: "confirm", code: newCode },
      }),
    );

    expect(confirmRes.status).toBe(200);
    const confirmJson = (await confirmRes.json()) as {
      ok: boolean;
      backupCodes: string[];
    };
    expect(confirmJson.ok).toBe(true);
    expect(confirmJson.backupCodes).toHaveLength(10);
    for (const code of confirmJson.backupCodes) {
      expect(code).toMatch(/^[a-zA-Z0-9]{5}-[a-zA-Z0-9]{5}$/);
    }

    // Verify encrypted secret & backup codes decrypt identically to Better Auth format
    const decryptedSecret = await symmetricDecrypt({
      key: TEST_SECRET,
      data: updatedTwoFactor!.secret,
    });
    expect(Buffer.from(decryptedSecret, "utf8")).toEqual(decodedKey);

    const decryptedCodesJson = await symmetricDecrypt({
      key: TEST_SECRET,
      data: updatedTwoFactor!.backupCodes,
    });
    expect(JSON.parse(decryptedCodesJson)).toEqual(confirmJson.backupCodes);

    expect(mockWriteAuditLog).toHaveBeenCalledWith(
      expect.objectContaining({
        eventType: "user.mfa_rotated",
        outcome: "success",
      }),
    );
  });
});
