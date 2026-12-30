import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { NextRequest } from "next/server";

const mockGetVerifiedSession = vi.hoisted(() => vi.fn());
const mockRevokeUserCompletely = vi.hoisted(() => vi.fn());
const mockRevokeUserAppAccess = vi.hoisted(() => vi.fn());
const mockWriteAuditLog = vi.hoisted(() => vi.fn());
const mockCreateInvite = vi.hoisted(() => vi.fn());
const mockSendInviteEmail = vi.hoisted(() => vi.fn());
const mockGetEnv = vi.hoisted(() => vi.fn());

const mockDb = vi.hoisted(() => ({
  select: vi.fn(),
  insert: vi.fn(),
  update: vi.fn(),
  delete: vi.fn(),
  transaction: vi.fn(),
}));

vi.mock("@/lib/auth/mfa-gate", () => ({
  getVerifiedSession: mockGetVerifiedSession,
}));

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
import { AdminGuardError, requireAdminApi } from "@/lib/auth/admin-guard";
import { PATCH as patchUser } from "@/app/api/admin/users/[id]/route";
import { PATCH as patchGroup } from "@/app/api/admin/groups/[id]/route";
import {
  DELETE as deleteAccess,
  POST as postAccess,
} from "@/app/api/admin/access/route";
import { POST as postInvite } from "@/app/api/admin/invites/route";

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
      );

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
