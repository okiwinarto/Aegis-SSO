import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { NextRequest } from "next/server";

const mockGetVerifiedSession = vi.hoisted(() => vi.fn());
const mockRevokeUserCompletely = vi.hoisted(() => vi.fn());
const mockRevokeUserAppAccess = vi.hoisted(() => vi.fn());
const mockWriteAuditLog = vi.hoisted(() => vi.fn());
const mockCreateInvite = vi.hoisted(() => vi.fn());
const mockSendInviteEmail = vi.hoisted(() => vi.fn());
const mockGetEnv = vi.hoisted(() => vi.fn());

const mockHeaders = vi.hoisted(() => vi.fn());
const mockRedirect = vi.hoisted(() => vi.fn());

const mockDb = vi.hoisted(() => ({
  select: vi.fn(),
  insert: vi.fn(),
  update: vi.fn(),
  delete: vi.fn(),
  execute: vi.fn(),
  transaction: vi.fn(),
}));

vi.mock("next/headers", () => ({
  headers: mockHeaders,
}));

vi.mock("next/navigation", () => ({
  redirect: mockRedirect,
}));

vi.mock("@/lib/auth/mfa-gate", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/auth/mfa-gate")>();
  return {
    ...actual,
    getVerifiedSession: mockGetVerifiedSession,
  };
});

vi.mock("@/lib/auth/revocation", () => ({
  revokeUserCompletely: mockRevokeUserCompletely,
  revokeUserAppAccess: mockRevokeUserAppAccess,
}));

vi.mock("@/lib/audit", () => ({
  writeAuditLog: mockWriteAuditLog,
  getRequestMeta: () => ({ ipAddress: "127.0.0.1", userAgent: "vitest" }),
}));

vi.mock("@/lib/invites/service", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/invites/service")>();
  return {
    ...actual,
    createInvite: mockCreateInvite,
  };
});

vi.mock("@/lib/mail/mailer", () => ({
  sendInviteEmail: mockSendInviteEmail,
}));

vi.mock("@/lib/env", () => ({
  getEnv: mockGetEnv,
}));

vi.mock("@/db", () => ({
  db: mockDb,
}));

import { isRoleDowngrade } from "@/lib/access/role-change";
import {
  AdminGuardError,
  requireAdminApi,
  requireAdminPage,
} from "@/lib/auth/admin-guard";
import { PATCH as patchUser } from "@/app/api/admin/users/[id]/route";
import {
  DELETE as deleteGroup,
  PATCH as patchGroup,
} from "@/app/api/admin/groups/[id]/route";
import {
  DELETE as deleteAccess,
  POST as postAccess,
} from "@/app/api/admin/access/route";
import { POST as postInvite } from "@/app/api/admin/invites/route";
import {
  DELETE as deleteInviteById,
  POST as resendInviteById,
} from "@/app/api/admin/invites/[id]/route";

const APP_URL = "https://sso.example.test";

function makeSelectChain(rows: unknown[]) {
  const chain = {
    from: vi.fn().mockReturnThis(),
    innerJoin: vi.fn().mockReturnThis(),
    leftJoin: vi.fn().mockReturnThis(),
    where: vi.fn().mockReturnThis(),
    orderBy: vi.fn().mockReturnThis(),
    limit: vi.fn().mockResolvedValue(rows),
    then: (
      onFulfilled?: (val: unknown) => unknown,
      onRejected?: (err: unknown) => unknown,
    ) => Promise.resolve(rows).then(onFulfilled, onRejected),
  };
  return chain;
}

function makeMutationChain(returnedRows: unknown[] = []) {
  const chain = {
    set: vi.fn().mockReturnThis(),
    values: vi.fn().mockReturnThis(),
    where: vi.fn().mockReturnThis(),
    onConflictDoNothing: vi.fn().mockResolvedValue(returnedRows),
    onConflictDoUpdate: vi.fn().mockReturnThis(),
    returning: vi.fn().mockResolvedValue(returnedRows),
    then: (
      onFulfilled?: (val: unknown) => unknown,
      onRejected?: (err: unknown) => unknown,
    ) => Promise.resolve(returnedRows).then(onFulfilled, onRejected),
  };
  return chain;
}

function makeSessionResult(
  overrides: Partial<{
    state:
      | "unauthenticated"
      | "suspended"
      | "needs_mfa_setup"
      | "needs_mfa_verify"
      | "authenticated";
    userId: string;
    userType: "internal" | "external";
    systemRole: "super_admin" | "admin" | "user";
    status: "invited" | "active" | "suspended";
    name: string;
  }> = {},
) {
  const state = overrides.state ?? "authenticated";
  if (state === "unauthenticated") {
    return { state };
  }
  return {
    state,
    session: {
      id: "sess-admin",
      userId: overrides.userId ?? "adm-1",
      token: "tok",
      expiresAt: new Date(Date.now() + 3600_000),
      mfaVerifiedAt: state === "authenticated" ? new Date() : null,
    },
    user: {
      id: overrides.userId ?? "adm-1",
      email: "admin@example.test",
      name: overrides.name ?? "Admin One",
      userType: overrides.userType ?? "internal",
      systemRole: overrides.systemRole ?? "admin",
      status: overrides.status ?? "active",
      twoFactorEnabled: true,
    },
  };
}

function makeJsonRequest(
  url: string,
  method: string,
  body?: Record<string, unknown>,
  origin: string | null = APP_URL,
): NextRequest {
  const headers = new Headers();
  if (body !== undefined) {
    headers.set("Content-Type", "application/json");
  }
  if (origin !== null) {
    headers.set("Origin", origin);
  }
  return new NextRequest(url, {
    method,
    headers,
    ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
  });
}

describe("isRoleDowngrade", () => {
  const roles = ["owner", "admin", "editor", "member"];

  it("detects role downgrades based on higher index in availableRoles", () => {
    expect(isRoleDowngrade(roles, "admin", "member")).toBe(true);
    expect(isRoleDowngrade(roles, "owner", "admin")).toBe(true);
    expect(isRoleDowngrade(roles, "admin", "editor")).toBe(true);
  });

  it("returns false for upgrades or unchanged roles", () => {
    expect(isRoleDowngrade(roles, "member", "admin")).toBe(false);
    expect(isRoleDowngrade(roles, "editor", "editor")).toBe(false);
    expect(isRoleDowngrade(roles, null, "member")).toBe(false);
  });

  it("treats role removal or switching to an unknown role as a downgrade", () => {
    expect(isRoleDowngrade(roles, "member", null)).toBe(true);
    expect(isRoleDowngrade(roles, "admin", "removed_role")).toBe(true);
    expect(isRoleDowngrade(roles, "removed_role", "member")).toBe(false);
    expect(isRoleDowngrade(roles, null, null)).toBe(false);
  });
});

describe("requireAdminApi", () => {
  beforeEach(() => {
    vi.resetAllMocks();
    mockGetEnv.mockReturnValue({ APP_URL, SSO_BRAND_NAME: "SSO Test" });
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("rejects unauthenticated and incomplete MFA sessions with 401", async () => {
    for (const state of [
      "unauthenticated",
      "needs_mfa_setup",
      "needs_mfa_verify",
    ] as const) {
      mockGetVerifiedSession.mockResolvedValueOnce(makeSessionResult({ state }));
      const req = new Request(`${APP_URL}/api/admin/users`, { method: "GET" });
      await expect(requireAdminApi(req)).rejects.toMatchObject({
        name: "AdminGuardError",
        status: 401,
      });
    }
  });

  it("rejects non-admin users and external users with 403", async () => {
    mockGetVerifiedSession.mockResolvedValueOnce(
      makeSessionResult({ systemRole: "user", userType: "internal" }),
    );
    await expect(
      requireAdminApi(new Request(`${APP_URL}/api/admin/users`)),
    ).rejects.toMatchObject({ status: 403 });

    mockGetVerifiedSession.mockResolvedValueOnce(
      makeSessionResult({ systemRole: "admin", userType: "external" }),
    );
    await expect(
      requireAdminApi(new Request(`${APP_URL}/api/admin/users`)),
    ).rejects.toMatchObject({ status: 403 });
  });

  it("rejects regular admin when minRole is super_admin", async () => {
    mockGetVerifiedSession.mockResolvedValueOnce(
      makeSessionResult({ systemRole: "admin", userType: "internal" }),
    );
    await expect(
      requireAdminApi(new Request(`${APP_URL}/api/admin/users`), "super_admin"),
    ).rejects.toBeInstanceOf(AdminGuardError);

    mockGetVerifiedSession.mockResolvedValueOnce(
      makeSessionResult({ systemRole: "admin", userType: "internal" }),
    );
    await expect(
      requireAdminApi(new Request(`${APP_URL}/api/admin/users`), "super_admin"),
    ).rejects.toMatchObject({ status: 403 });
  });

  it("rejects mutating requests with missing or mismatched Origin with 403", async () => {
    for (const method of ["POST", "PATCH", "PUT", "DELETE"]) {
      mockGetVerifiedSession.mockResolvedValue(
        makeSessionResult({ systemRole: "super_admin" }),
      );

      await expect(
        requireAdminApi(new Request(`${APP_URL}/api/admin/users`, { method })),
      ).rejects.toMatchObject({ status: 403 });

      await expect(
        requireAdminApi(
          new Request(`${APP_URL}/api/admin/users`, {
            method,
            headers: { Origin: "https://evil.example.test" },
          }),
        ),
      ).rejects.toMatchObject({ status: 403 });
    }
  });

  it("allows GET without Origin and mutating request with exact Origin match", async () => {
    mockGetVerifiedSession.mockResolvedValueOnce(
      makeSessionResult({ systemRole: "admin" }),
    );
    const getCtx = await requireAdminApi(
      new Request(`${APP_URL}/api/admin/users`, { method: "GET" }),
    );
    expect(getCtx.user.id).toBe("adm-1");

    mockGetVerifiedSession.mockResolvedValueOnce(
      makeSessionResult({ systemRole: "admin" }),
    );
    const postCtx = await requireAdminApi(
      new Request(`${APP_URL}/api/admin/users`, {
        method: "POST",
        headers: { Origin: APP_URL },
      }),
    );
    expect(postCtx.user.systemRole).toBe("admin");
  });
});

describe("PATCH /api/admin/users/[id]", () => {
  beforeEach(() => {
    vi.resetAllMocks();
    mockGetEnv.mockReturnValue({ APP_URL, SSO_BRAND_NAME: "SSO Test" });
    mockRevokeUserCompletely.mockResolvedValue({
      revokedSessions: 2,
      revokedTokens: 3,
      logoutDeliveries: [],
    });
    mockWriteAuditLog.mockResolvedValue(undefined);
    mockDb.transaction.mockImplementation(
      async (cb: (tx: typeof mockDb) => Promise<unknown>) => cb(mockDb),
    );
  });

  it("blocks regular admin from suspending, resetting 2FA, or modifying another admin or super_admin", async () => {
    for (const targetRole of ["admin", "super_admin"] as const) {
      for (const body of [
        { action: "suspend" },
        { action: "reset_2fa" },
        { name: "Changed" },
      ]) {
        mockGetVerifiedSession.mockResolvedValueOnce(
          makeSessionResult({ userId: "adm-1", systemRole: "admin" }),
        );
        mockDb.select.mockReturnValueOnce(
          makeSelectChain([
            {
              id: "adm-2",
              name: "Other Admin",
              email: "other@example.test",
              userType: "internal",
              systemRole: targetRole,
              status: "active",
              twoFactorEnabled: true,
            },
          ]),
        );

        const res = await patchUser(
          makeJsonRequest(`${APP_URL}/api/admin/users/adm-2`, "PATCH", body),
          { params: Promise.resolve({ id: "adm-2" }) },
        );
        expect(res.status).toBe(403);
        expect(mockRevokeUserCompletely).not.toHaveBeenCalled();
      }
    }
  });

  it("blocks regular admin from elevating a regular user's systemRole", async () => {
    mockGetVerifiedSession.mockResolvedValueOnce(
      makeSessionResult({ userId: "adm-1", systemRole: "admin" }),
    );
    mockDb.select.mockReturnValueOnce(
      makeSelectChain([
        {
          id: "u-1",
          name: "Regular User",
          email: "user@example.test",
          userType: "internal",
          systemRole: "user",
          status: "active",
          twoFactorEnabled: true,
        },
      ]),
    );

    const res = await patchUser(
      makeJsonRequest(`${APP_URL}/api/admin/users/u-1`, "PATCH", {
        systemRole: "admin",
      }),
      { params: Promise.resolve({ id: "u-1" }) },
    );
    expect(res.status).toBe(403);
    expect(mockDb.update).not.toHaveBeenCalled();
  });

  it("blocks suspending or demoting the last active super_admin", async () => {
    mockGetVerifiedSession.mockResolvedValueOnce(
      makeSessionResult({ userId: "sa-1", systemRole: "super_admin" }),
    );
    mockDb.select
      .mockReturnValueOnce(
        makeSelectChain([
          {
            id: "sa-1",
            name: "Root",
            email: "root@example.test",
            userType: "internal",
            systemRole: "super_admin",
            status: "active",
            twoFactorEnabled: true,
          },
        ]),
      )
      .mockReturnValueOnce(makeSelectChain([{ id: "sa-1" }]));

    const suspendRes = await patchUser(
      makeJsonRequest(`${APP_URL}/api/admin/users/sa-1`, "PATCH", {
        action: "suspend",
      }),
      { params: Promise.resolve({ id: "sa-1" }) },
    );
    expect(suspendRes.status).toBe(409);
    expect(mockRevokeUserCompletely).not.toHaveBeenCalled();

    mockGetVerifiedSession.mockResolvedValueOnce(
      makeSessionResult({ userId: "sa-1", systemRole: "super_admin" }),
    );
    mockDb.select
      .mockReturnValueOnce(
        makeSelectChain([
          {
            id: "sa-1",
            name: "Root",
            email: "root@example.test",
            userType: "internal",
            systemRole: "super_admin",
            status: "active",
            twoFactorEnabled: true,
          },
        ]),
      )
      .mockReturnValueOnce(makeSelectChain([{ id: "sa-1" }]));

    const demoteRes = await patchUser(
      makeJsonRequest(`${APP_URL}/api/admin/users/sa-1`, "PATCH", {
        systemRole: "admin",
      }),
      { params: Promise.resolve({ id: "sa-1" }) },
    );
    expect(demoteRes.status).toBe(409);
  });

  it("allows regular admin to reset 2FA on a regular user, deleting twoFactor, revoking all sessions, and auditing auth.mfa.reset", async () => {
    mockGetVerifiedSession.mockResolvedValueOnce(
      makeSessionResult({ userId: "adm-1", systemRole: "admin" }),
    );
    mockDb.select.mockReturnValueOnce(
      makeSelectChain([
        {
          id: "u-1",
          name: "Staff User",
          email: "staff@example.test",
          userType: "internal",
          systemRole: "user",
          status: "active",
          twoFactorEnabled: true,
        },
      ]),
    );
    const deleteChain = makeMutationChain([{ id: "tf-1" }]);
    const updateChain = makeMutationChain([
      {
        id: "u-1",
        name: "Staff User",
        email: "staff@example.test",
        userType: "internal",
        systemRole: "user",
        status: "active",
        twoFactorEnabled: false,
      },
    ]);
    mockDb.delete.mockReturnValueOnce(deleteChain);
    mockDb.update.mockReturnValueOnce(updateChain);

    const res = await patchUser(
      makeJsonRequest(`${APP_URL}/api/admin/users/u-1`, "PATCH", {
        action: "reset_2fa",
      }),
      { params: Promise.resolve({ id: "u-1" }) },
    );
    expect(res.status).toBe(200);
    expect(mockDb.delete).toHaveBeenCalledTimes(1);
    expect(updateChain.set).toHaveBeenCalledWith(
      expect.objectContaining({ twoFactorEnabled: false }),
    );
    expect(mockRevokeUserCompletely).toHaveBeenCalledWith(
      expect.objectContaining({
        userId: "u-1",
        actorUserId: "adm-1",
      }),
    );
    expect(mockWriteAuditLog).toHaveBeenCalledWith(
      expect.objectContaining({
        eventType: "auth.mfa.reset",
        actorUserId: "adm-1",
        targetUserId: "u-1",
        outcome: "success",
      }),
    );
  });

  it("suspends a regular user, calls revokeUserCompletely, and writes admin.user.suspended", async () => {
    mockGetVerifiedSession.mockResolvedValueOnce(
      makeSessionResult({ userId: "adm-1", systemRole: "admin" }),
    );
    mockDb.select.mockReturnValueOnce(
      makeSelectChain([
        {
          id: "u-1",
          name: "Staff User",
          email: "staff@example.test",
          userType: "internal",
          systemRole: "user",
          status: "active",
          twoFactorEnabled: true,
        },
      ]),
    );
    const updateChain = makeMutationChain([
      {
        id: "u-1",
        name: "Staff User",
        email: "staff@example.test",
        userType: "internal",
        systemRole: "user",
        status: "suspended",
        twoFactorEnabled: true,
      },
    ]);
    mockDb.update.mockReturnValueOnce(updateChain);

    const res = await patchUser(
      makeJsonRequest(`${APP_URL}/api/admin/users/u-1`, "PATCH", {
        action: "suspend",
      }),
      { params: Promise.resolve({ id: "u-1" }) },
    );
    expect(res.status).toBe(200);
    expect(updateChain.set).toHaveBeenCalledWith(
      expect.objectContaining({ status: "suspended" }),
    );
    expect(mockRevokeUserCompletely).toHaveBeenCalledTimes(1);
    expect(mockWriteAuditLog).toHaveBeenCalledWith(
      expect.objectContaining({
        eventType: "admin.user.suspended",
        targetUserId: "u-1",
        outcome: "success",
      }),
    );
  });
});

describe("PATCH /api/admin/groups/[id]", () => {
  beforeEach(() => {
    vi.resetAllMocks();
    mockGetEnv.mockReturnValue({ APP_URL, SSO_BRAND_NAME: "SSO Test" });
    mockRevokeUserAppAccess.mockResolvedValue({
      revokedTokens: 1,
      logoutDelivery: null,
      logoutDeliveries: [],
    });
    mockWriteAuditLog.mockResolvedValue(undefined);
  });

  it("blocks adding an external user to an internal group with 403", async () => {
    mockGetVerifiedSession.mockResolvedValueOnce(
      makeSessionResult({ userId: "adm-1", systemRole: "admin" }),
    );
    mockDb.select
      .mockReturnValueOnce(
        makeSelectChain([
          {
            id: "g-int",
            slug: "staff",
            name: "Staff",
            groupType: "internal",
          },
        ]),
      )
      .mockReturnValueOnce(
        makeSelectChain([
          {
            id: "u-ext",
            name: "Client",
            email: "client@external.test",
            userType: "external",
            systemRole: "user",
            status: "active",
          },
        ]),
      );

    const res = await patchGroup(
      makeJsonRequest(`${APP_URL}/api/admin/groups/g-int`, "PATCH", {
        action: "add_member",
        userId: "u-ext",
      }),
      { params: Promise.resolve({ id: "g-int" }) },
    );
    expect(res.status).toBe(403);
    expect(mockDb.insert).not.toHaveBeenCalled();
  });

  it("removes a group member and calls revokeUserAppAccess for affected apps without calling revokeUserCompletely", async () => {
    mockGetVerifiedSession.mockResolvedValueOnce(
      makeSessionResult({ userId: "adm-1", systemRole: "admin" }),
    );
    mockDb.select
      .mockReturnValueOnce(
        makeSelectChain([
          {
            id: "g-int",
            slug: "ops",
            name: "Operations",
            groupType: "internal",
          },
        ]),
      )
      .mockReturnValueOnce(
        makeSelectChain([
          {
            id: "u-1",
            name: "Operator",
            email: "ops@example.test",
            userType: "internal",
            systemRole: "user",
            status: "active",
          },
        ]),
      )
      .mockReturnValueOnce(
        makeSelectChain([{ appId: "app-1" }, { appId: "app-2" }]),
      );
    mockDb.delete.mockReturnValueOnce(
      makeMutationChain([{ groupId: "g-int", userId: "u-1" }]),
    );

    const res = await patchGroup(
      makeJsonRequest(`${APP_URL}/api/admin/groups/g-int`, "PATCH", {
        action: "remove_member",
        userId: "u-1",
      }),
      { params: Promise.resolve({ id: "g-int" }) },
    );
    expect(res.status).toBe(200);
    expect(mockRevokeUserAppAccess).toHaveBeenCalledTimes(2);
    expect(mockRevokeUserAppAccess).toHaveBeenCalledWith(
      expect.objectContaining({ userId: "u-1", appId: "app-1" }),
    );
    expect(mockRevokeUserAppAccess).toHaveBeenCalledWith(
      expect.objectContaining({ userId: "u-1", appId: "app-2" }),
    );
    expect(mockRevokeUserCompletely).not.toHaveBeenCalled();
  });
});

describe("/api/admin/access", () => {
  beforeEach(() => {
    vi.resetAllMocks();
    mockGetEnv.mockReturnValue({ APP_URL, SSO_BRAND_NAME: "SSO Test" });
    mockRevokeUserAppAccess.mockResolvedValue({
      revokedTokens: 1,
      logoutDelivery: null,
      logoutDeliveries: [],
    });
    mockWriteAuditLog.mockResolvedValue(undefined);
  });

  it("blocks assigning an external user to an internal_only app with 403", async () => {
    mockGetVerifiedSession.mockResolvedValueOnce(
      makeSessionResult({ userId: "adm-1", systemRole: "admin" }),
    );
    mockDb.select
      .mockReturnValueOnce(
        makeSelectChain([
          {
            id: "app-int",
            audience: "internal_only",
            status: "active",
            availableRoles: ["admin", "member"],
            defaultRole: "member",
          },
        ]),
      )
      .mockReturnValueOnce(
        makeSelectChain([
          {
            id: "u-ext",
            userType: "external",
            systemRole: "user",
            status: "active",
          },
        ]),
      );

    const res = await postAccess(
      makeJsonRequest(`${APP_URL}/api/admin/access`, "POST", {
        targetType: "user",
        appId: "app-int",
        userId: "u-ext",
        accessEffect: "allow",
        role: "member",
      }),
    );
    expect(res.status).toBe(403);
    expect(mockDb.insert).not.toHaveBeenCalled();
  });

  it("blocks assigning an external group to an internal_only app with 403", async () => {
    mockGetVerifiedSession.mockResolvedValueOnce(
      makeSessionResult({ userId: "adm-1", systemRole: "admin" }),
    );
    mockDb.select
      .mockReturnValueOnce(
        makeSelectChain([
          {
            id: "app-int",
            audience: "internal_only",
            status: "active",
            availableRoles: ["admin", "member"],
            defaultRole: "member",
          },
        ]),
      )
      .mockReturnValueOnce(
        makeSelectChain([
          {
            id: "g-ext",
            slug: "client-acme",
            name: "Acme",
            groupType: "external",
          },
        ]),
      )
      .mockReturnValueOnce(makeSelectChain([]));

    const res = await postAccess(
      makeJsonRequest(`${APP_URL}/api/admin/access`, "POST", {
        targetType: "group",
        appId: "app-int",
        groupId: "g-ext",
        role: "member",
      }),
    );
    expect(res.status).toBe(403);
    expect(mockDb.insert).not.toHaveBeenCalled();
  });

  it("blocks regular admin from self-assigning app access with 403", async () => {
    mockGetVerifiedSession.mockResolvedValueOnce(
      makeSessionResult({ userId: "adm-1", systemRole: "admin" }),
    );
    mockDb.select
      .mockReturnValueOnce(
        makeSelectChain([
          {
            id: "app-1",
            audience: "internal_only",
            status: "active",
            availableRoles: ["admin", "member"],
            defaultRole: "member",
          },
        ]),
      )
      .mockReturnValueOnce(
        makeSelectChain([
          {
            id: "adm-1",
            userType: "internal",
            systemRole: "admin",
            status: "active",
          },
        ]),
      );

    const res = await postAccess(
      makeJsonRequest(`${APP_URL}/api/admin/access`, "POST", {
        targetType: "user",
        appId: "app-1",
        userId: "adm-1",
        accessEffect: "allow",
        role: "admin",
      }),
    );
    expect(res.status).toBe(403);
    expect(mockDb.insert).not.toHaveBeenCalled();
  });

  it("calls revokeUserAppAccess (not revokeUserCompletely) when switching accessEffect to deny", async () => {
    mockGetVerifiedSession.mockResolvedValueOnce(
      makeSessionResult({ userId: "adm-1", systemRole: "admin" }),
    );
    mockDb.select
      .mockReturnValueOnce(
        makeSelectChain([
          {
            id: "app-1",
            audience: "internal_only",
            status: "active",
            availableRoles: ["admin", "member"],
            defaultRole: "member",
          },
        ]),
      )
      .mockReturnValueOnce(
        makeSelectChain([
          {
            id: "u-1",
            userType: "internal",
            systemRole: "user",
            status: "active",
          },
        ]),
      )
      .mockReturnValueOnce(
        makeSelectChain([{ id: "ua-1", accessEffect: "allow", role: "admin" }]),
      )
      .mockReturnValueOnce(makeSelectChain([]));
    mockDb.insert.mockReturnValueOnce(
      makeMutationChain([
        { id: "ua-1", appId: "app-1", userId: "u-1", accessEffect: "deny", role: null },
      ]),
    );

    const res = await postAccess(
      makeJsonRequest(`${APP_URL}/api/admin/access`, "POST", {
        targetType: "user",
        appId: "app-1",
        userId: "u-1",
        accessEffect: "deny",
      }),
    );
    expect(res.status).toBe(200);
    expect(mockRevokeUserAppAccess).toHaveBeenCalledWith(
      expect.objectContaining({ userId: "u-1", appId: "app-1" }),
    );
    expect(mockRevokeUserCompletely).not.toHaveBeenCalled();
  });

  it("calls revokeUserAppAccess (not revokeUserCompletely) when downgrading app role", async () => {
    mockGetVerifiedSession.mockResolvedValueOnce(
      makeSessionResult({ userId: "adm-1", systemRole: "admin" }),
    );
    mockDb.select
      .mockReturnValueOnce(
        makeSelectChain([
          {
            id: "app-1",
            audience: "internal_only",
            status: "active",
            availableRoles: ["admin", "editor", "member"],
            defaultRole: "member",
          },
        ]),
      )
      .mockReturnValueOnce(
        makeSelectChain([
          {
            id: "u-1",
            userType: "internal",
            systemRole: "user",
            status: "active",
          },
        ]),
      )
      .mockReturnValueOnce(
        makeSelectChain([{ id: "ua-1", accessEffect: "allow", role: "admin" }]),
      )
      .mockReturnValueOnce(makeSelectChain([]));
    mockDb.insert.mockReturnValueOnce(
      makeMutationChain([
        { id: "ua-1", appId: "app-1", userId: "u-1", accessEffect: "allow", role: "member" },
      ]),
    );

    const res = await postAccess(
      makeJsonRequest(`${APP_URL}/api/admin/access`, "POST", {
        targetType: "user",
        appId: "app-1",
        userId: "u-1",
        accessEffect: "allow",
        role: "member",
      }),
    );
    expect(res.status).toBe(200);
    expect(mockRevokeUserAppAccess).toHaveBeenCalledWith(
      expect.objectContaining({ userId: "u-1", appId: "app-1" }),
    );
    expect(mockRevokeUserCompletely).not.toHaveBeenCalled();
  });

  it("does NOT revoke when upgrading app role", async () => {
    mockGetVerifiedSession.mockResolvedValueOnce(
      makeSessionResult({ userId: "adm-1", systemRole: "admin" }),
    );
    mockDb.select
      .mockReturnValueOnce(
        makeSelectChain([
          {
            id: "app-1",
            audience: "internal_only",
            status: "active",
            availableRoles: ["admin", "member"],
            defaultRole: "member",
          },
        ]),
      )
      .mockReturnValueOnce(
        makeSelectChain([
          {
            id: "u-1",
            userType: "internal",
            systemRole: "user",
            status: "active",
          },
        ]),
      )
      .mockReturnValueOnce(
        makeSelectChain([{ id: "ua-1", accessEffect: "allow", role: "member" }]),
      )
      .mockReturnValueOnce(makeSelectChain([]));
    mockDb.insert.mockReturnValueOnce(
      makeMutationChain([
        { id: "ua-1", appId: "app-1", userId: "u-1", accessEffect: "allow", role: "admin" },
      ]),
    );

    const res = await postAccess(
      makeJsonRequest(`${APP_URL}/api/admin/access`, "POST", {
        targetType: "user",
        appId: "app-1",
        userId: "u-1",
        accessEffect: "allow",
        role: "admin",
      }),
    );
    expect(res.status).toBe(200);
    expect(mockRevokeUserAppAccess).not.toHaveBeenCalled();
    expect(mockRevokeUserCompletely).not.toHaveBeenCalled();
  });

  it("calls revokeUserAppAccess (not revokeUserCompletely) when deleting a direct allow assignment", async () => {
    mockGetVerifiedSession.mockResolvedValueOnce(
      makeSessionResult({ userId: "adm-1", systemRole: "admin" }),
    );
    mockDb.select
      .mockReturnValueOnce(
        makeSelectChain([
          {
            id: "app-1",
            audience: "internal_only",
            status: "active",
            availableRoles: ["admin", "member"],
            defaultRole: "member",
          },
        ]),
      )
      .mockReturnValueOnce(
        makeSelectChain([
          {
            id: "u-1",
            userType: "internal",
            systemRole: "user",
            status: "active",
          },
        ]),
      );
    mockDb.delete.mockReturnValueOnce(
      makeMutationChain([
        { id: "ua-1", appId: "app-1", userId: "u-1", accessEffect: "allow", role: "admin" },
      ]),
    );

    const res = await deleteAccess(
      makeJsonRequest(`${APP_URL}/api/admin/access`, "DELETE", {
        targetType: "user",
        appId: "app-1",
        userId: "u-1",
      }),
    );
    expect(res.status).toBe(200);
    expect(mockRevokeUserAppAccess).toHaveBeenCalledWith(
      expect.objectContaining({ userId: "u-1", appId: "app-1" }),
    );
    expect(mockRevokeUserCompletely).not.toHaveBeenCalled();
  });
});

describe("POST /api/admin/invites", () => {
  beforeEach(() => {
    vi.resetAllMocks();
    mockGetEnv.mockReturnValue({ APP_URL, SSO_BRAND_NAME: "SSO Test" });
  });

  it("gracefully returns emailSent: false and copyable inviteUrl when email delivery fails", async () => {
    mockGetVerifiedSession.mockResolvedValueOnce(
      makeSessionResult({ userId: "adm-1", systemRole: "admin" }),
    );
    mockCreateInvite.mockResolvedValueOnce({
      inviteId: "inv-1",
      rawToken: "raw-tok-123",
      inviteUrl: `${APP_URL}/accept-invite?token=raw-tok-123`,
      expiresAt: new Date("2026-12-31T00:00:00.000Z"),
    });
    mockSendInviteEmail.mockRejectedValueOnce(new Error("SMTP_HOST is required"));

    const res = await postInvite(
      makeJsonRequest(`${APP_URL}/api/admin/invites`, "POST", {
        email: "new@example.test",
        name: "Budi Santoso",
        userType: "internal",
        systemRole: "user",
      }),
    );
    expect(res.status).toBe(201);
    const json = (await res.json()) as {
      emailSent: boolean;
      inviteUrl: string;
      inviteId: string;
    };
    expect(json.emailSent).toBe(false);
    expect(json.inviteId).toBe("inv-1");
    expect(json.inviteUrl).toBe(`${APP_URL}/accept-invite?token=raw-tok-123`);
  });
});

describe("Fix Round 1: group RBAC, advisory lock, revocation inspection, invites/[id], requireAdminPage", () => {
  beforeEach(() => {
    vi.resetAllMocks();
    mockGetEnv.mockReturnValue({ APP_URL, SSO_BRAND_NAME: "SSO Test" });
    mockWriteAuditLog.mockResolvedValue(undefined);
    mockRevokeUserCompletely.mockResolvedValue({
      revokedSessions: 1,
      revokedTokens: 1,
      logoutDeliveries: [],
    });
    mockRevokeUserAppAccess.mockResolvedValue({
      revokedTokens: 1,
      logoutDelivery: null,
      logoutDeliveries: [],
    });
    mockDb.execute.mockResolvedValue({ rows: [] });
    mockDb.transaction.mockImplementation(
      async (cb: (tx: typeof mockDb) => Promise<unknown>) => cb(mockDb),
    );
  });

  it("blocks regular admin from POST or DELETE /api/admin/access on groups containing actor or admin/super_admin", async () => {
    for (const members of [
      [{ userId: "adm-1", systemRole: "user" }],
      [{ userId: "adm-2", systemRole: "admin" }],
      [{ userId: "sa-1", systemRole: "super_admin" }],
    ]) {
      mockGetVerifiedSession.mockResolvedValueOnce(
        makeSessionResult({ userId: "adm-1", systemRole: "admin" }),
      );
      mockDb.select
        .mockReturnValueOnce(
          makeSelectChain([
            {
              id: "app-1",
              audience: "internal_only",
              status: "active",
              availableRoles: ["admin", "member"],
              defaultRole: "member",
            },
          ]),
        )
        .mockReturnValueOnce(
          makeSelectChain([
            { id: "g-priv", slug: "priv", name: "Priv", groupType: "internal" },
          ]),
        )
        .mockReturnValueOnce(makeSelectChain(members));

      const postRes = await postAccess(
        makeJsonRequest(`${APP_URL}/api/admin/access`, "POST", {
          targetType: "group",
          appId: "app-1",
          groupId: "g-priv",
          role: "admin",
        }),
      );
      expect(postRes.status).toBe(403);
      await expect(postRes.json()).resolves.toMatchObject({
        code: "SUPER_ADMIN_REQUIRED",
      });
      expect(mockDb.insert).not.toHaveBeenCalled();

      mockGetVerifiedSession.mockResolvedValueOnce(
        makeSessionResult({ userId: "adm-1", systemRole: "admin" }),
      );
      mockDb.select
        .mockReturnValueOnce(
          makeSelectChain([
            { id: "app-1", audience: "internal_only", status: "active" },
          ]),
        )
        .mockReturnValueOnce(makeSelectChain([{ id: "g-priv", slug: "priv" }]))
        .mockReturnValueOnce(makeSelectChain(members));

      const delRes = await deleteAccess(
        makeJsonRequest(`${APP_URL}/api/admin/access`, "DELETE", {
          targetType: "group",
          appId: "app-1",
          groupId: "g-priv",
        }),
      );
      expect(delRes.status).toBe(403);
      await expect(delRes.json()).resolves.toMatchObject({
        code: "SUPER_ADMIN_REQUIRED",
      });
      expect(mockDb.delete).not.toHaveBeenCalled();
    }
  });

  it("downgrading group app role revokes non-overridden members and reports failedRevocationCount on rejection", async () => {
    const errSpy = vi.spyOn(console, "error").mockImplementation(() => {});
    mockGetVerifiedSession.mockResolvedValueOnce(
      makeSessionResult({ userId: "adm-1", systemRole: "admin" }),
    );
    mockDb.select
      .mockReturnValueOnce(
        makeSelectChain([
          {
            id: "app-1",
            audience: "internal_only",
            status: "active",
            availableRoles: ["admin", "member"],
            defaultRole: "member",
          },
        ]),
      )
      .mockReturnValueOnce(
        makeSelectChain([
          { id: "g-ops", slug: "ops", name: "Ops", groupType: "internal" },
        ]),
      )
      .mockReturnValueOnce(
        makeSelectChain([
          { userId: "u-1", systemRole: "user" },
          { userId: "u-2", systemRole: "user" },
          { userId: "u-override", systemRole: "user" },
        ]),
      )
      .mockReturnValueOnce(makeSelectChain([{ id: "aga-1", role: "admin" }]))
      .mockReturnValueOnce(makeSelectChain([{ userId: "u-override" }]));

    mockDb.insert.mockReturnValueOnce(
      makeMutationChain([
        { id: "aga-1", appId: "app-1", groupId: "g-ops", role: "member" },
      ]),
    );
    mockRevokeUserAppAccess
      .mockResolvedValueOnce({ revokedTokens: 1, logoutDelivery: null, logoutDeliveries: [] })
      .mockRejectedValueOnce(new Error("backchannel boom"));

    const res = await postAccess(
      makeJsonRequest(`${APP_URL}/api/admin/access`, "POST", {
        targetType: "group",
        appId: "app-1",
        groupId: "g-ops",
        role: "member",
      }),
    );
    expect(res.status).toBe(200);
    const json = (await res.json()) as {
      revokedUsers: string[];
      failedRevocationCount: number;
    };
    expect(json.revokedUsers).toEqual(["u-1"]);
    expect(json.failedRevocationCount).toBe(1);
    expect(mockRevokeUserAppAccess).toHaveBeenCalledTimes(2);
    expect(mockRevokeUserCompletely).not.toHaveBeenCalled();
    expect(errSpy).toHaveBeenCalledWith(
      expect.stringContaining("admin-access-group-downgraded"),
      { errorName: "Error" },
    );
    expect(mockWriteAuditLog).toHaveBeenCalledWith(
      expect.objectContaining({
        eventType: "admin.access.group_updated",
        metadata: expect.objectContaining({
          revokedUserCount: 1,
          failedRevocationCount: 1,
        }),
      }),
    );
    errSpy.mockRestore();
  });

  it("DELETE /api/admin/access for group revokes all members without calling revokeUserCompletely", async () => {
    mockGetVerifiedSession.mockResolvedValueOnce(
      makeSessionResult({ userId: "sa-1", systemRole: "super_admin" }),
    );
    mockDb.select
      .mockReturnValueOnce(
        makeSelectChain([
          { id: "app-1", audience: "internal_only", status: "active" },
        ]),
      )
      .mockReturnValueOnce(makeSelectChain([{ id: "g-1", slug: "ops" }]))
      .mockReturnValueOnce(
        makeSelectChain([
          { userId: "u-1", systemRole: "user" },
          { userId: "sa-1", systemRole: "super_admin" },
        ]),
      );
    mockDb.delete.mockReturnValueOnce(
      makeMutationChain([{ id: "aga-1", appId: "app-1", groupId: "g-1" }]),
    );

    const res = await deleteAccess(
      makeJsonRequest(`${APP_URL}/api/admin/access`, "DELETE", {
        targetType: "group",
        appId: "app-1",
        groupId: "g-1",
      }),
    );
    expect(res.status).toBe(200);
    const json = (await res.json()) as { revokedUsers: string[] };
    expect(json.revokedUsers).toEqual(["u-1", "sa-1"]);
    expect(mockRevokeUserAppAccess).toHaveBeenCalledTimes(2);
    expect(mockRevokeUserCompletely).not.toHaveBeenCalled();
  });

  it("acquires advisory lock before counting active super_admins on suspend and demotion", async () => {
    mockGetVerifiedSession.mockResolvedValueOnce(
      makeSessionResult({ userId: "sa-1", systemRole: "super_admin" }),
    );
    mockDb.select
      .mockReturnValueOnce(
        makeSelectChain([
          {
            id: "sa-1",
            name: "Root",
            email: "root@example.test",
            userType: "internal",
            systemRole: "super_admin",
            status: "active",
            twoFactorEnabled: true,
          },
        ]),
      )
      .mockReturnValueOnce(makeSelectChain([{ id: "sa-1" }]));

    const suspendRes = await patchUser(
      makeJsonRequest(`${APP_URL}/api/admin/users/sa-1`, "PATCH", {
        action: "suspend",
      }),
      { params: Promise.resolve({ id: "sa-1" }) },
    );
    expect(suspendRes.status).toBe(409);
    expect(mockDb.execute).toHaveBeenCalledTimes(1);

    mockGetVerifiedSession.mockResolvedValueOnce(
      makeSessionResult({ userId: "sa-1", systemRole: "super_admin" }),
    );
    mockDb.select
      .mockReturnValueOnce(
        makeSelectChain([
          {
            id: "sa-1",
            name: "Root",
            email: "root@example.test",
            userType: "internal",
            systemRole: "super_admin",
            status: "active",
            twoFactorEnabled: true,
          },
        ]),
      )
      .mockReturnValueOnce(makeSelectChain([{ id: "sa-1" }]));

    const demoteRes = await patchUser(
      makeJsonRequest(`${APP_URL}/api/admin/users/sa-1`, "PATCH", {
        systemRole: "admin",
      }),
      { params: Promise.resolve({ id: "sa-1" }) },
    );
    expect(demoteRes.status).toBe(409);
    expect(mockDb.execute).toHaveBeenCalledTimes(2);
  });

  it("converting internal user to external revokes external_allowed apps from removed internal groups and active internal_only apps only", async () => {
    const errSpy = vi.spyOn(console, "error").mockImplementation(() => {});
    mockGetVerifiedSession.mockResolvedValueOnce(
      makeSessionResult({ userId: "adm-1", systemRole: "admin" }),
    );
    mockDb.select
      .mockReturnValueOnce(
        makeSelectChain([
          {
            id: "u-1",
            name: "Switching User",
            email: "switch@example.test",
            userType: "internal",
            systemRole: "user",
            status: "active",
            twoFactorEnabled: true,
          },
        ]),
      )
      .mockReturnValueOnce(makeSelectChain([{ id: "g-staff" }]))
      .mockReturnValueOnce(makeSelectChain([{ appId: "app-ext-via-int-group" }]))
      .mockReturnValueOnce(
        makeSelectChain([{ id: "app-int-assigned" }, { id: "app-int-unrelated" }]),
      )
      .mockReturnValueOnce(makeSelectChain([{ appId: "app-int-assigned" }]))
      .mockReturnValueOnce(makeSelectChain([{ appId: "app-int-assigned" }]));

    mockDb.delete
      .mockReturnValueOnce(makeMutationChain([]))
      .mockReturnValueOnce(makeMutationChain([]));
    mockDb.update.mockReturnValueOnce(
      makeMutationChain([
        {
          id: "u-1",
          name: "Switching User",
          email: "switch@example.test",
          userType: "external",
          systemRole: "user",
          status: "active",
          twoFactorEnabled: true,
        },
      ]),
    );
    mockRevokeUserAppAccess
      .mockResolvedValueOnce({ revokedTokens: 1, logoutDelivery: null, logoutDeliveries: [] })
      .mockRejectedValueOnce(new Error("timeout"));

    const res = await patchUser(
      makeJsonRequest(`${APP_URL}/api/admin/users/u-1`, "PATCH", {
        userType: "external",
      }),
      { params: Promise.resolve({ id: "u-1" }) },
    );
    expect(res.status).toBe(200);
    const json = (await res.json()) as { failedRevocationCount: number };
    expect(json.failedRevocationCount).toBe(1);

    const revokedAppIds = mockRevokeUserAppAccess.mock.calls.map(
      (call) => (call[0] as { appId: string }).appId,
    );
    expect(revokedAppIds).toEqual(
      expect.arrayContaining(["app-ext-via-int-group", "app-int-assigned"]),
    );
    expect(revokedAppIds).not.toContain("app-int-unrelated");
    expect(mockWriteAuditLog).toHaveBeenCalledWith(
      expect.objectContaining({
        eventType: "admin.user.updated",
        metadata: expect.objectContaining({
          revokedInternalAppCount: 1,
          failedRevocationCount: 1,
        }),
      }),
    );
    errSpy.mockRestore();
  });

  it("DELETE /api/admin/groups/[id] blocks regular admin on privileged group and revokes affected pairs", async () => {
    mockGetVerifiedSession.mockResolvedValueOnce(
      makeSessionResult({ userId: "adm-1", systemRole: "admin" }),
    );
    mockDb.select
      .mockReturnValueOnce(makeSelectChain([{ id: "g-priv", slug: "priv" }]))
      .mockReturnValueOnce(
        makeSelectChain([{ userId: "sa-1", systemRole: "super_admin" }]),
      )
      .mockReturnValueOnce(makeSelectChain([{ appId: "app-1" }]));

    const blockedRes = await deleteGroup(
      makeJsonRequest(`${APP_URL}/api/admin/groups/g-priv`, "DELETE"),
      { params: Promise.resolve({ id: "g-priv" }) },
    );
    expect(blockedRes.status).toBe(403);
    expect(mockDb.delete).not.toHaveBeenCalled();

    const errSpy = vi.spyOn(console, "error").mockImplementation(() => {});
    mockGetVerifiedSession.mockResolvedValueOnce(
      makeSessionResult({ userId: "adm-1", systemRole: "admin" }),
    );
    mockDb.select
      .mockReturnValueOnce(makeSelectChain([{ id: "g-ops", slug: "ops" }]))
      .mockReturnValueOnce(
        makeSelectChain([
          { userId: "u-1", systemRole: "user" },
          { userId: "u-2", systemRole: "user" },
        ]),
      )
      .mockReturnValueOnce(makeSelectChain([{ appId: "app-1" }]));
    mockDb.delete.mockReturnValueOnce(makeMutationChain([{ id: "g-ops" }]));
    mockRevokeUserAppAccess
      .mockResolvedValueOnce({ revokedTokens: 1, logoutDelivery: null, logoutDeliveries: [] })
      .mockRejectedValueOnce(new Error("boom"));

    const okRes = await deleteGroup(
      makeJsonRequest(`${APP_URL}/api/admin/groups/g-ops`, "DELETE"),
      { params: Promise.resolve({ id: "g-ops" }) },
    );
    expect(okRes.status).toBe(200);
    const json = (await okRes.json()) as {
      revokedPairs: number;
      failedRevocationCount: number;
    };
    expect(json.revokedPairs).toBe(1);
    expect(json.failedRevocationCount).toBe(1);
    expect(mockRevokeUserCompletely).not.toHaveBeenCalled();
    errSpy.mockRestore();
  });

  it("POST / DELETE /api/admin/invites/[id] enforces RBAC, status checks, token rotation, and fallback", async () => {
    const warnSpy = vi.spyOn(console, "warn").mockImplementation(() => {});
    // Regular admin blocked from resending/revoking privileged invite
    for (const call of [
      () =>
        resendInviteById(
          makeJsonRequest(`${APP_URL}/api/admin/invites/inv-priv`, "POST"),
          { params: Promise.resolve({ id: "inv-priv" }) },
        ),
      () =>
        deleteInviteById(
          makeJsonRequest(`${APP_URL}/api/admin/invites/inv-priv`, "DELETE"),
          { params: Promise.resolve({ id: "inv-priv" }) },
        ),
    ]) {
      mockGetVerifiedSession.mockResolvedValueOnce(
        makeSessionResult({ userId: "adm-1", systemRole: "admin" }),
      );
      mockDb.select.mockReturnValueOnce(
        makeSelectChain([
          {
            id: "inv-priv",
            email: "priv@example.test",
            name: "Priv",
            userType: "internal",
            systemRole: "admin",
            acceptedAt: null,
            revokedAt: null,
          },
        ]),
      );
      const res = await call();
      expect(res.status).toBe(403);
    }

    // 409 on accepted invite, 410 on revoked invite
    mockGetVerifiedSession.mockResolvedValueOnce(
      makeSessionResult({ userId: "adm-1", systemRole: "admin" }),
    );
    mockDb.select.mockReturnValueOnce(
      makeSelectChain([
        {
          id: "inv-acc",
          email: "acc@example.test",
          name: "Acc",
          userType: "internal",
          systemRole: "user",
          acceptedAt: new Date(),
          revokedAt: null,
        },
      ]),
    );
    expect(
      (
        await resendInviteById(
          makeJsonRequest(`${APP_URL}/api/admin/invites/inv-acc`, "POST"),
          { params: Promise.resolve({ id: "inv-acc" }) },
        )
      ).status,
    ).toBe(409);

    mockGetVerifiedSession.mockResolvedValueOnce(
      makeSessionResult({ userId: "adm-1", systemRole: "admin" }),
    );
    mockDb.select.mockReturnValueOnce(
      makeSelectChain([
        {
          id: "inv-rev",
          email: "rev@example.test",
          name: "Rev",
          userType: "internal",
          systemRole: "user",
          acceptedAt: null,
          revokedAt: new Date(),
        },
      ]),
    );
    expect(
      (
        await resendInviteById(
          makeJsonRequest(`${APP_URL}/api/admin/invites/inv-rev`, "POST"),
          { params: Promise.resolve({ id: "inv-rev" }) },
        )
      ).status,
    ).toBe(410);

    // Resend rotates token and gracefully returns manual URL on mail error
    const updateChain = makeMutationChain([
      { id: "inv-1", expiresAt: new Date("2027-01-02T00:00:00.000Z") },
    ]);
    mockGetVerifiedSession.mockResolvedValueOnce(
      makeSessionResult({ userId: "adm-1", systemRole: "admin" }),
    );
    mockDb.select.mockReturnValueOnce(
      makeSelectChain([
        {
          id: "inv-1",
          email: "new@example.test",
          name: "New User",
          userType: "internal",
          systemRole: "user",
          acceptedAt: null,
          revokedAt: null,
        },
      ]),
    );
    mockDb.update.mockReturnValueOnce(updateChain);
    mockSendInviteEmail.mockRejectedValueOnce(new Error("SMTP down"));

    const resendRes = await resendInviteById(
      makeJsonRequest(`${APP_URL}/api/admin/invites/inv-1`, "POST"),
      { params: Promise.resolve({ id: "inv-1" }) },
    );
    expect(resendRes.status).toBe(200);
    const resendJson = (await resendRes.json()) as {
      emailSent: boolean;
      inviteUrl: string;
    };
    expect(resendJson.emailSent).toBe(false);
    expect(resendJson.inviteUrl).toContain(`${APP_URL}/accept-invite?token=`);
    expect(updateChain.set).toHaveBeenCalledWith(
      expect.objectContaining({
        tokenHash: expect.any(String),
        expiresAt: expect.any(Date),
      }),
    );

    // DELETE revokes pending invite and audits invite.revoked
    mockGetVerifiedSession.mockResolvedValueOnce(
      makeSessionResult({ userId: "adm-1", systemRole: "admin" }),
    );
    mockDb.select.mockReturnValueOnce(
      makeSelectChain([
        {
          id: "inv-1",
          email: "new@example.test",
          systemRole: "user",
          acceptedAt: null,
          revokedAt: null,
        },
      ]),
    );
    mockDb.update.mockReturnValueOnce(makeMutationChain([{ id: "inv-1" }]));
    const delRes = await deleteInviteById(
      makeJsonRequest(`${APP_URL}/api/admin/invites/inv-1`, "DELETE"),
      { params: Promise.resolve({ id: "inv-1" }) },
    );
    expect(delRes.status).toBe(200);
    expect(mockWriteAuditLog).toHaveBeenCalledWith(
      expect.objectContaining({ eventType: "invite.revoked" }),
    );
    warnSpy.mockRestore();
  });

  it("requireAdminPage redirects unauthenticated, suspended, MFA-incomplete, non-admin, and external users properly", async () => {
    const redirectSentinel = (url: string): never => {
      throw new Error(`REDIRECT:${url}`);
    };
    mockHeaders.mockResolvedValue(new Headers());
    mockRedirect.mockImplementation(redirectSentinel);

    const cases: Array<{
      session: ReturnType<typeof makeSessionResult>;
      minRole?: "admin" | "super_admin";
      expectedRedirect: string;
    }> = [
      {
        session: makeSessionResult({ state: "unauthenticated" }),
        expectedRedirect: "/login?next=%2Fadmin%2Fusers",
      },
      {
        session: makeSessionResult({ state: "suspended" }),
        expectedRedirect: "/access-denied?reason=suspended",
      },
      {
        session: makeSessionResult({ state: "needs_mfa_setup" }),
        expectedRedirect: "/setup-mfa?next=%2Fadmin%2Fusers",
      },
      {
        session: makeSessionResult({ state: "needs_mfa_verify" }),
        expectedRedirect: "/login/verify-2fa?next=%2Fadmin%2Fusers",
      },
      {
        session: makeSessionResult({ systemRole: "user", userType: "internal" }),
        expectedRedirect: "/portal",
      },
      {
        session: makeSessionResult({ systemRole: "admin", userType: "external" }),
        expectedRedirect: "/portal",
      },
      {
        session: makeSessionResult({ systemRole: "admin", userType: "internal" }),
        minRole: "super_admin",
        expectedRedirect: "/portal",
      },
    ];

    for (const testCase of cases) {
      mockGetVerifiedSession.mockResolvedValueOnce(testCase.session);
      await expect(
        requireAdminPage(testCase.minRole ?? "admin", "/admin/users"),
      ).rejects.toThrow(`REDIRECT:${testCase.expectedRedirect}`);
    }

    mockGetVerifiedSession.mockResolvedValueOnce(
      makeSessionResult({ systemRole: "admin", userType: "internal" }),
    );
    const ctx = await requireAdminPage("admin", "/admin/users");
    expect(ctx.user.systemRole).toBe("admin");
  });
});
