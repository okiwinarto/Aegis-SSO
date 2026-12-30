import { beforeEach, describe, expect, it, vi } from "vitest";
import {
  PolicyError,
  assertAdminMutationPrivilege,
  assertAudienceConstraint,
  resolveEffectiveAppAccess,
  resolveScopedGroups,
} from "@/lib/access/policy";
import {
  getUserAppAccess,
  listPortalAppsForUser,
  recordSessionAppGrant,
} from "@/lib/access/service";
import { getRequestMeta, writeAuditLog } from "@/lib/audit";

const mockDb = vi.hoisted(() => ({
  select: vi.fn(),
  insert: vi.fn(),
}));

vi.mock("@/db", () => ({
  db: mockDb,
}));

function makeUser(
  overrides: Partial<{
    id: string;
    userType: "internal" | "external";
    systemRole: "super_admin" | "admin" | "user";
    status: "invited" | "active" | "suspended";
  }> = {},
) {
  return {
    id: overrides.id ?? "u-1",
    userType: overrides.userType ?? "internal",
    systemRole: overrides.systemRole ?? "user",
    status: overrides.status ?? "active",
  };
}

function makeApp(
  overrides: Partial<{
    id: string;
    audience: "internal_only" | "external_allowed";
    status: "active" | "maintenance" | "archived";
    availableRoles: string[];
    defaultRole: string;
  }> = {},
) {
  return {
    id: overrides.id ?? "app-1",
    audience: overrides.audience ?? "internal_only",
    status: overrides.status ?? "active",
    availableRoles: overrides.availableRoles ?? ["admin", "editor", "member"],
    defaultRole: overrides.defaultRole ?? "member",
  };
}

function mockSelectChain(result: unknown) {
  const chain = {
    from: vi.fn().mockReturnThis(),
    innerJoin: vi.fn().mockReturnThis(),
    where: vi.fn().mockReturnThis(),
    orderBy: vi.fn().mockResolvedValue(result),
    limit: vi.fn().mockResolvedValue(result),
    then: (onFulfilled?: (val: unknown) => unknown, onRejected?: (err: unknown) => unknown) =>
      Promise.resolve(result).then(onFulfilled, onRejected),
  };
  return chain;
}

describe("resolveEffectiveAppAccess", () => {
  it("supports one account being admin in App A, member in App B, and not_assigned in App C", () => {
    const user = makeUser();
    const appA = makeApp({ id: "app-a" });
    const appB = makeApp({ id: "app-b" });
    const appC = makeApp({ id: "app-c" });

    expect(
      resolveEffectiveAppAccess({
        user,
        app: appA,
        directAssignment: { accessEffect: "allow", role: "admin" },
        groupAssignments: [],
      }),
    ).toEqual({ allowed: true, role: "admin", source: "direct" });

    expect(
      resolveEffectiveAppAccess({
        user,
        app: appB,
        directAssignment: null,
        groupAssignments: [{ role: "member" }],
      }),
    ).toEqual({ allowed: true, role: "member", source: "group" });

    expect(
      resolveEffectiveAppAccess({
        user,
        app: appC,
        directAssignment: null,
        groupAssignments: [],
      }),
    ).toEqual({ allowed: false, reason: "not_assigned" });
  });

  it("does not let SSO systemRole auto-grant access to unassigned apps", () => {
    const superAdmin = makeUser({ systemRole: "super_admin" });
    const admin = makeUser({ systemRole: "admin" });
    const app = makeApp();

    expect(
      resolveEffectiveAppAccess({
        user: superAdmin,
        app,
        directAssignment: null,
        groupAssignments: [],
      }),
    ).toEqual({ allowed: false, reason: "not_assigned" });

    expect(
      resolveEffectiveAppAccess({
        user: admin,
        app,
        directAssignment: null,
        groupAssignments: [],
      }),
    ).toEqual({ allowed: false, reason: "not_assigned" });
  });

  it("denies inactive users (invited or suspended)", () => {
    const app = makeApp();
    expect(
      resolveEffectiveAppAccess({
        user: makeUser({ status: "invited" }),
        app,
        directAssignment: { accessEffect: "allow", role: "admin" },
        groupAssignments: [{ role: "admin" }],
      }),
    ).toEqual({ allowed: false, reason: "user_inactive" });

    expect(
      resolveEffectiveAppAccess({
        user: makeUser({ status: "suspended" }),
        app,
        directAssignment: { accessEffect: "allow", role: "admin" },
        groupAssignments: [],
      }),
    ).toEqual({ allowed: false, reason: "user_inactive" });
  });

  it("hard-blocks external users from internal_only apps even with stray assignments", () => {
    expect(
      resolveEffectiveAppAccess({
        user: makeUser({ userType: "external", systemRole: "user" }),
        app: makeApp({ audience: "internal_only" }),
        directAssignment: { accessEffect: "allow", role: "admin" },
        groupAssignments: [{ role: "admin" }],
      }),
    ).toEqual({ allowed: false, reason: "audience_blocked" });
  });

  it("lets direct deny override group grants", () => {
    expect(
      resolveEffectiveAppAccess({
        user: makeUser(),
        app: makeApp(),
        directAssignment: { accessEffect: "deny", role: null },
        groupAssignments: [{ role: "admin" }, { role: "editor" }],
      }),
    ).toEqual({ allowed: false, reason: "explicit_deny" });
  });

  it("lets direct allow upgrade or downgrade a group role", () => {
    const app = makeApp({ availableRoles: ["admin", "editor", "member"] });

    expect(
      resolveEffectiveAppAccess({
        user: makeUser(),
        app,
        directAssignment: { accessEffect: "allow", role: "admin" },
        groupAssignments: [{ role: "member" }],
      }),
    ).toEqual({ allowed: true, role: "admin", source: "direct" });

    expect(
      resolveEffectiveAppAccess({
        user: makeUser(),
        app,
        directAssignment: { accessEffect: "allow", role: "member" },
        groupAssignments: [{ role: "admin" }],
      }),
    ).toEqual({ allowed: true, role: "member", source: "direct" });
  });

  it("picks the lowest index role in availableRoles across multiple groups", () => {
    const app = makeApp({ availableRoles: ["owner", "manager", "analyst", "viewer"] });

    expect(
      resolveEffectiveAppAccess({
        user: makeUser(),
        app,
        directAssignment: null,
        groupAssignments: [{ role: "viewer" }, { role: "manager" }, { role: "analyst" }],
      }),
    ).toEqual({ allowed: true, role: "manager", source: "group" });
  });

  it("handles maintenance mode: blocks member, allows assigned app admin and assigned super_admin, blocks unassigned super_admin", () => {
    const app = makeApp({ status: "maintenance" });

    expect(
      resolveEffectiveAppAccess({
        user: makeUser({ systemRole: "user" }),
        app,
        directAssignment: null,
        groupAssignments: [{ role: "member" }],
      }),
    ).toEqual({ allowed: false, reason: "app_maintenance" });

    expect(
      resolveEffectiveAppAccess({
        user: makeUser({ systemRole: "admin" }),
        app,
        directAssignment: null,
        groupAssignments: [{ role: "member" }],
      }),
    ).toEqual({ allowed: false, reason: "app_maintenance" });

    expect(
      resolveEffectiveAppAccess({
        user: makeUser({ systemRole: "user" }),
        app,
        directAssignment: { accessEffect: "allow", role: "admin" },
        groupAssignments: [],
      }),
    ).toEqual({ allowed: true, role: "admin", source: "direct" });

    expect(
      resolveEffectiveAppAccess({
        user: makeUser({ systemRole: "super_admin" }),
        app,
        directAssignment: { accessEffect: "allow", role: "member" },
        groupAssignments: [],
      }),
    ).toEqual({ allowed: true, role: "member", source: "direct" });

    expect(
      resolveEffectiveAppAccess({
        user: makeUser({ systemRole: "super_admin" }),
        app,
        directAssignment: null,
        groupAssignments: [],
      }),
    ).toEqual({ allowed: false, reason: "not_assigned" });

    expect(
      resolveEffectiveAppAccess({
        user: makeUser({ systemRole: "super_admin" }),
        app,
        directAssignment: { accessEffect: "deny", role: null },
        groupAssignments: [{ role: "admin" }],
      }),
    ).toEqual({ allowed: false, reason: "explicit_deny" });
  });

  it("blocks archived apps for everyone including assigned super_admin", () => {
    expect(
      resolveEffectiveAppAccess({
        user: makeUser({ systemRole: "super_admin" }),
        app: makeApp({ status: "archived" }),
        directAssignment: { accessEffect: "allow", role: "admin" },
        groupAssignments: [{ role: "admin" }],
      }),
    ).toEqual({ allowed: false, reason: "app_archived" });
  });

  it("Review Focus #4: handles stale/removed roles and empty availableRoles deterministically without crashing or elevating", () => {
    const appWithDefault = makeApp({
      availableRoles: ["admin", "editor", "viewer"],
      defaultRole: "editor",
    });

    // Unknown group role sorts AFTER known availableRoles
    expect(
      resolveEffectiveAppAccess({
        user: makeUser(),
        app: appWithDefault,
        directAssignment: null,
        groupAssignments: [{ role: "removed_super" }, { role: "viewer" }],
      }),
    ).toEqual({ allowed: true, role: "viewer", source: "group" });

    // Only stale group roles -> fail closed (not_assigned), never emit stale role or elevate
    expect(
      resolveEffectiveAppAccess({
        user: makeUser(),
        app: appWithDefault,
        directAssignment: null,
        groupAssignments: [{ role: "removed_role" }],
      }),
    ).toEqual({ allowed: false, reason: "not_assigned" });

    // Direct allow with stale role falls back to defaultRole if valid
    expect(
      resolveEffectiveAppAccess({
        user: makeUser(),
        app: appWithDefault,
        directAssignment: { accessEffect: "allow", role: "deleted_role" },
        groupAssignments: [],
      }),
    ).toEqual({ allowed: true, role: "editor", source: "direct" });

    // Direct allow with null role falls back to defaultRole if valid
    expect(
      resolveEffectiveAppAccess({
        user: makeUser(),
        app: appWithDefault,
        directAssignment: { accessEffect: "allow", role: null },
        groupAssignments: [],
      }),
    ).toEqual({ allowed: true, role: "editor", source: "direct" });

    // Direct allow with stale role when defaultRole is also invalid falls back to lowest-privilege role
    const appBadDefault = makeApp({
      availableRoles: ["admin", "editor", "viewer"],
      defaultRole: "nonexistent_default",
    });
    expect(
      resolveEffectiveAppAccess({
        user: makeUser(),
        app: appBadDefault,
        directAssignment: { accessEffect: "allow", role: "deleted_role" },
        groupAssignments: [],
      }),
    ).toEqual({ allowed: true, role: "viewer", source: "direct" });

    // Empty availableRoles returns not_assigned without throwing
    const appEmptyRoles = makeApp({
      availableRoles: [],
      defaultRole: "member",
    });
    expect(
      resolveEffectiveAppAccess({
        user: makeUser({ systemRole: "super_admin" }),
        app: appEmptyRoles,
        directAssignment: { accessEffect: "allow", role: "admin" },
        groupAssignments: [{ role: "member" }],
      }),
    ).toEqual({ allowed: false, reason: "not_assigned" });
  });
});

describe("resolveScopedGroups", () => {
  const userGroups = [
    { id: "g-staff", slug: "staff-internal", groupType: "internal" as const },
    { id: "g-fin", slug: "finance", groupType: "internal" as const },
    { id: "g-acme", slug: "client-acme", groupType: "external" as const },
    { id: "g-globex", slug: "client-globex", groupType: "external" as const },
  ];

  it("returns ONLY user's groups explicitly assigned to an external_allowed app", () => {
    expect(
      resolveScopedGroups({
        appAudience: "external_allowed",
        userGroups,
        appAssignedGroupIds: ["g-acme", "g-other-not-member"],
      }),
    ).toEqual(["client-acme"]);
  });

  it("returns union of user's internal groups and app-assigned groups for internal_only apps without leaking unrelated external groups", () => {
    expect(
      resolveScopedGroups({
        appAudience: "internal_only",
        userGroups: [
          ...userGroups,
          { id: "g-staff-dup", slug: "staff-internal", groupType: "internal" },
        ],
        appAssignedGroupIds: ["g-globex"],
      }),
    ).toEqual(["client-globex", "finance", "staff-internal"]);
  });
});

describe("assertAudienceConstraint", () => {
  it("allows valid internal and external combinations", () => {
    expect(() =>
      assertAudienceConstraint({
        userType: "internal",
        systemRole: "super_admin",
        groupType: "internal",
        appAudience: "internal_only",
      }),
    ).not.toThrow();

    expect(() =>
      assertAudienceConstraint({
        userType: "internal",
        groupType: "external",
        appAudience: "external_allowed",
      }),
    ).not.toThrow();

    expect(() =>
      assertAudienceConstraint({
        userType: "external",
        systemRole: "user",
        groupType: "external",
        appAudience: "external_allowed",
      }),
    ).not.toThrow();
  });

  it("rejects external user holding admin or super_admin", () => {
    expect(() =>
      assertAudienceConstraint({ userType: "external", systemRole: "admin" }),
    ).toThrow(PolicyError);
    expect(() =>
      assertAudienceConstraint({ userType: "external", systemRole: "super_admin" }),
    ).toThrow(PolicyError);
  });

  it("rejects external user in internal group", () => {
    expect(() =>
      assertAudienceConstraint({ userType: "external", groupType: "internal" }),
    ).toThrow(PolicyError);
  });

  it("rejects external user or external group on internal_only app", () => {
    try {
      assertAudienceConstraint({ userType: "external", appAudience: "internal_only" });
      expect.fail("expected PolicyError");
    } catch (err) {
      expect(err).toBeInstanceOf(PolicyError);
      expect((err as PolicyError).status).toBe(403);
    }

    try {
      assertAudienceConstraint({ groupType: "external", appAudience: "internal_only" });
      expect.fail("expected PolicyError");
    } catch (err) {
      expect(err).toBeInstanceOf(PolicyError);
      expect((err as PolicyError).status).toBe(403);
    }
  });
});

describe("assertAdminMutationPrivilege", () => {
  it("rejects non-admin users for any mutation", () => {
    expect(() =>
      assertAdminMutationPrivilege({
        actorUserId: "u-1",
        actorSystemRole: "user",
        action: "manage_user",
        targetUserId: "u-2",
        targetCurrentSystemRole: "user",
      }),
    ).toThrow(PolicyError);
  });

  it("allows super_admin for all exclusive actions", () => {
    expect(() =>
      assertAdminMutationPrivilege({
        actorUserId: "sa-1",
        actorSystemRole: "super_admin",
        action: "create_sso_app",
      }),
    ).not.toThrow();
    expect(() =>
      assertAdminMutationPrivilege({
        actorUserId: "sa-1",
        actorSystemRole: "super_admin",
        action: "update_app",
        changedFields: ["redirect_uris", "audience", "allow_offline_access"],
      }),
    ).not.toThrow();
    expect(() =>
      assertAdminMutationPrivilege({
        actorUserId: "sa-1",
        actorSystemRole: "super_admin",
        action: "rotate_client_secret",
      }),
    ).not.toThrow();
  });

  it("rejects regular admin editing security-critical OIDC fields (snake_case and camelCase)", () => {
    for (const field of [
      "redirect_uris",
      "post_logout_redirect_uris",
      "backchannel_logout_uri",
      "allow_offline_access",
      "audience",
      "redirectUris",
      "postLogoutRedirectUris",
      "backchannelLogoutUri",
      "allowOfflineAccess",
    ]) {
      expect(() =>
        assertAdminMutationPrivilege({
          actorUserId: "adm-1",
          actorSystemRole: "admin",
          action: "update_app",
          changedFields: [field],
        }),
      ).toThrow(PolicyError);
    }

    // Non-security cosmetic fields are allowed for regular admin
    expect(() =>
      assertAdminMutationPrivilege({
        actorUserId: "adm-1",
        actorSystemRole: "admin",
        action: "update_app",
        changedFields: ["name", "description", "accentColor"],
      }),
    ).not.toThrow();
  });

  it("rejects regular admin creating/archiving SSO apps or rotating client_secret", () => {
    for (const action of [
      "create_sso_app",
      "archive_sso_app",
      "rotate_client_secret",
      "change_system_role",
    ] as const) {
      expect(() =>
        assertAdminMutationPrivilege({
          actorUserId: "adm-1",
          actorSystemRole: "admin",
          action,
        }),
      ).toThrow(PolicyError);
    }
  });

  it("rejects regular admin self-assigning to apps or modifying/suspending/resetting-2FA on admin or super_admin", () => {
    expect(() =>
      assertAdminMutationPrivilege({
        actorUserId: "adm-1",
        actorSystemRole: "admin",
        action: "assign_app_access",
        targetUserId: "adm-1",
        targetCurrentSystemRole: "admin",
      }),
    ).toThrow(PolicyError);

    expect(() =>
      assertAdminMutationPrivilege({
        actorUserId: "adm-1",
        actorSystemRole: "admin",
        action: "assign_app_access",
        targetUserId: "u-2",
        targetCurrentSystemRole: "user",
      }),
    ).not.toThrow();

    for (const action of ["manage_user", "suspend_user", "reset_mfa"] as const) {
      for (const targetRole of ["admin", "super_admin"] as const) {
        expect(() =>
          assertAdminMutationPrivilege({
            actorUserId: "adm-1",
            actorSystemRole: "admin",
            action,
            targetUserId: "other-priv",
            targetCurrentSystemRole: targetRole,
          }),
        ).toThrow(PolicyError);
      }
    }

    expect(() =>
      assertAdminMutationPrivilege({
        actorUserId: "adm-1",
        actorSystemRole: "admin",
        action: "create_user",
        targetNewSystemRole: "admin",
      }),
    ).toThrow(PolicyError);

    expect(() =>
      assertAdminMutationPrivilege({
        actorUserId: "adm-1",
        actorSystemRole: "admin",
        action: "manage_user",
        targetUserId: "u-2",
        targetCurrentSystemRole: "user",
        targetNewSystemRole: "admin",
      }),
    ).toThrow(PolicyError);
  });

  it("fails closed when regular admin omits required changedFields, targetUserId, or targetCurrentSystemRole", () => {
    expect(() =>
      assertAdminMutationPrivilege({
        actorUserId: "adm-1",
        actorSystemRole: "admin",
        action: "update_app",
      }),
    ).toThrow(PolicyError);

    expect(() =>
      assertAdminMutationPrivilege({
        actorUserId: "adm-1",
        actorSystemRole: "admin",
        action: "assign_app_access",
        targetCurrentSystemRole: "user",
      }),
    ).toThrow(PolicyError);

    expect(() =>
      assertAdminMutationPrivilege({
        actorUserId: "adm-1",
        actorSystemRole: "admin",
        action: "assign_app_access",
        targetUserId: "u-2",
      }),
    ).toThrow(PolicyError);

    for (const action of ["manage_user", "suspend_user", "reset_mfa"] as const) {
      expect(() =>
        assertAdminMutationPrivilege({
          actorUserId: "adm-1",
          actorSystemRole: "admin",
          action,
          targetCurrentSystemRole: "user",
        }),
      ).toThrow(PolicyError);

      expect(() =>
        assertAdminMutationPrivilege({
          actorUserId: "adm-1",
          actorSystemRole: "admin",
          action,
          targetUserId: "u-2",
        }),
      ).toThrow(PolicyError);
    }
  });

  it("supports assign_group_access for admins and super_admins without target user fields, while rejecting regular users", () => {
    expect(() =>
      assertAdminMutationPrivilege({
        actorUserId: "adm-1",
        actorSystemRole: "admin",
        action: "assign_group_access",
      }),
    ).not.toThrow();

    expect(() =>
      assertAdminMutationPrivilege({
        actorUserId: "sa-1",
        actorSystemRole: "super_admin",
        action: "assign_group_access",
      }),
    ).not.toThrow();

    expect(() =>
      assertAdminMutationPrivilege({
        actorUserId: "u-1",
        actorSystemRole: "user",
        action: "assign_group_access",
      }),
    ).toThrow(PolicyError);
  });
});

describe("access service", () => {
  beforeEach(() => {
    vi.resetAllMocks();
  });

  it("getUserAppAccess throws PolicyError(400) when no app identifier is provided", async () => {
    await expect(getUserAppAccess("u-1", {})).rejects.toMatchObject({
      name: "PolicyError",
      status: 400,
    });
  });

  it("getUserAppAccess returns empty scopedGroups when access is denied", async () => {
    mockDb.select
      .mockReturnValueOnce(
        mockSelectChain([
          {
            id: "u-ext",
            userType: "external",
            systemRole: "user",
            status: "active",
          },
        ]),
      )
      .mockReturnValueOnce(
        mockSelectChain([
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
        mockSelectChain([{ accessEffect: "allow", role: "admin" }]),
      )
      .mockReturnValueOnce(
        mockSelectChain([{ id: "g-ext", slug: "client-a", groupType: "external" }]),
      )
      .mockReturnValueOnce(mockSelectChain([{ groupId: "g-ext", role: "admin" }]));

    const result = await getUserAppAccess("u-ext", { appId: "app-int" });
    expect(result.access).toEqual({ allowed: false, reason: "audience_blocked" });
    expect(result.scopedGroups).toEqual([]);
  });

  it("getUserAppAccess resolves role and scopedGroups from database rows", async () => {
    mockDb.select
      .mockReturnValueOnce(
        mockSelectChain([
          {
            id: "u-1",
            userType: "internal",
            systemRole: "user",
            status: "active",
          },
        ]),
      )
      .mockReturnValueOnce(
        mockSelectChain([
          {
            id: "app-1",
            audience: "external_allowed",
            status: "active",
            availableRoles: ["admin", "member"],
            defaultRole: "member",
          },
        ]),
      )
      .mockReturnValueOnce(mockSelectChain([]))
      .mockReturnValueOnce(
        mockSelectChain([
          { id: "g-int", slug: "staff", groupType: "internal" },
          { id: "g-ext", slug: "client-a", groupType: "external" },
        ]),
      )
      .mockReturnValueOnce(mockSelectChain([{ groupId: "g-ext", role: "member" }]));

    const result = await getUserAppAccess("u-1", { oauthClientId: "client-1" });
    expect(result.access).toEqual({ allowed: true, role: "member", source: "group" });
    expect(result.scopedGroups).toEqual(["client-a"]);
  });

  it("listPortalAppsForUser omits archived/unauthorized apps, keeps assigned maintenance apps with canBypassMaintenance, and strips stackLabel for external users", async () => {
    mockDb.select
      .mockReturnValueOnce(
        mockSelectChain([
          {
            id: "u-ext",
            userType: "external",
            systemRole: "user",
            status: "active",
          },
        ]),
      )
      .mockReturnValueOnce(
        mockSelectChain([
          {
            id: "app-active",
            slug: "portal-a",
            name: "Portal A",
            description: null,
            category: "Client",
            stackLabel: "Next.js 16",
            iconText: "PA",
            iconUrl: null,
            accentColor: "#0F5132",
            mode: "sso",
            audience: "external_allowed",
            launchUrl: "https://a.example.com",
            status: "active",
            availableRoles: ["admin", "member"],
            defaultRole: "member",
            sortOrder: 1,
          },
          {
            id: "app-maint-member",
            slug: "portal-b",
            name: "Portal B",
            description: null,
            category: "Client",
            stackLabel: "Laravel",
            iconText: "PB",
            iconUrl: null,
            accentColor: "#0F5132",
            mode: "sso",
            audience: "external_allowed",
            launchUrl: "https://b.example.com",
            status: "maintenance",
            availableRoles: ["admin", "member"],
            defaultRole: "member",
            sortOrder: 2,
          },
          {
            id: "app-maint-admin",
            slug: "portal-c",
            name: "Portal C",
            description: null,
            category: "Client",
            stackLabel: "Go",
            iconText: "PC",
            iconUrl: null,
            accentColor: "#0F5132",
            mode: "sso",
            audience: "external_allowed",
            launchUrl: "https://c.example.com",
            status: "maintenance",
            availableRoles: ["admin", "member"],
            defaultRole: "member",
            sortOrder: 3,
          },
          {
            id: "app-archived",
            slug: "portal-d",
            name: "Portal D",
            description: null,
            category: "Client",
            stackLabel: "Legacy",
            iconText: "PD",
            iconUrl: null,
            accentColor: "#0F5132",
            mode: "sso",
            audience: "external_allowed",
            launchUrl: "https://d.example.com",
            status: "archived",
            availableRoles: ["admin", "member"],
            defaultRole: "member",
            sortOrder: 4,
          },
        ]),
      )
      .mockReturnValueOnce(
        mockSelectChain([
          { appId: "app-active", accessEffect: "allow", role: "member" },
          { appId: "app-maint-member", accessEffect: "allow", role: "member" },
          { appId: "app-archived", accessEffect: "allow", role: "admin" },
        ]),
      )
      .mockReturnValueOnce(
        mockSelectChain([{ id: "g-client-admin", groupType: "external" }]),
      )
      .mockReturnValueOnce(
        mockSelectChain([{ appId: "app-maint-admin", role: "admin" }]),
      );

    const apps = await listPortalAppsForUser("u-ext");
    expect(apps).toHaveLength(3);
    expect(apps.map((a) => a.slug)).toEqual(["portal-a", "portal-b", "portal-c"]);
    expect(apps[0]?.stackLabel).toBeNull();
    expect(apps[0]?.source).toBe("direct");
    expect(apps[0]?.canBypassMaintenance).toBe(false);
    expect(apps[1]?.status).toBe("maintenance");
    expect(apps[1]?.role).toBe("member");
    expect(apps[1]?.canBypassMaintenance).toBe(false);
    expect(apps[2]?.status).toBe("maintenance");
    expect(apps[2]?.role).toBe("admin");
    expect(apps[2]?.source).toBe("group");
    expect(apps[2]?.canBypassMaintenance).toBe(true);
  });

  it("listPortalAppsForUser preserves stackLabel for internal users and skips group assignment query when user has no groups", async () => {
    mockDb.select
      .mockReturnValueOnce(
        mockSelectChain([
          {
            id: "u-int",
            userType: "internal",
            systemRole: "user",
            status: "active",
          },
        ]),
      )
      .mockReturnValueOnce(
        mockSelectChain([
          {
            id: "app-int",
            slug: "internal-tool",
            name: "Internal Tool",
            description: null,
            category: "Ops",
            stackLabel: "Next.js 16",
            iconText: "IT",
            iconUrl: null,
            accentColor: "#0F5132",
            mode: "sso",
            audience: "internal_only",
            launchUrl: "https://internal.example.com",
            status: "active",
            availableRoles: ["admin", "member"],
            defaultRole: "member",
            sortOrder: 1,
          },
        ]),
      )
      .mockReturnValueOnce(
        mockSelectChain([
          { appId: "app-int", accessEffect: "allow", role: "member" },
        ]),
      )
      .mockReturnValueOnce(mockSelectChain([]));

    const apps = await listPortalAppsForUser("u-int");
    expect(apps).toHaveLength(1);
    expect(apps[0]?.stackLabel).toBe("Next.js 16");
    expect(mockDb.select).toHaveBeenCalledTimes(4);
  });

  it("getUserAppAccess excludes stray internal group memberships for external users (no role grant, no slug leak)", async () => {
    // Case 1: Only grant is via stray internal group -> denied (not_assigned), empty scopedGroups
    mockDb.select
      .mockReturnValueOnce(
        mockSelectChain([
          {
            id: "u-ext",
            userType: "external",
            systemRole: "user",
            status: "active",
          },
        ]),
      )
      .mockReturnValueOnce(
        mockSelectChain([
          {
            id: "app-ext",
            audience: "external_allowed",
            status: "active",
            availableRoles: ["admin", "member"],
            defaultRole: "member",
          },
        ]),
      )
      .mockReturnValueOnce(mockSelectChain([]))
      .mockReturnValueOnce(
        mockSelectChain([
          { id: "g-int-stray", slug: "internal-staff", groupType: "internal" },
        ]),
      )
      .mockReturnValueOnce(
        mockSelectChain([{ groupId: "g-int-stray", role: "admin" }]),
      );

    const denied = await getUserAppAccess("u-ext", { appId: "app-ext" });
    expect(denied.access).toEqual({ allowed: false, reason: "not_assigned" });
    expect(denied.scopedGroups).toEqual([]);

    // Case 2: Valid external group grant alongside stray internal group -> internal slug excluded
    mockDb.select
      .mockReturnValueOnce(
        mockSelectChain([
          {
            id: "u-ext",
            userType: "external",
            systemRole: "user",
            status: "active",
          },
        ]),
      )
      .mockReturnValueOnce(
        mockSelectChain([
          {
            id: "app-ext",
            audience: "external_allowed",
            status: "active",
            availableRoles: ["admin", "member"],
            defaultRole: "member",
          },
        ]),
      )
      .mockReturnValueOnce(mockSelectChain([]))
      .mockReturnValueOnce(
        mockSelectChain([
          { id: "g-int-stray", slug: "internal-staff", groupType: "internal" },
          { id: "g-ext-ok", slug: "client-acme", groupType: "external" },
        ]),
      )
      .mockReturnValueOnce(
        mockSelectChain([
          { groupId: "g-int-stray", role: "admin" },
          { groupId: "g-ext-ok", role: "member" },
        ]),
      );

    const allowed = await getUserAppAccess("u-ext", { appId: "app-ext" });
    expect(allowed.access).toEqual({
      allowed: true,
      role: "member",
      source: "group",
    });
    expect(allowed.scopedGroups).toEqual(["client-acme"]);
  });

  it("listPortalAppsForUser excludes stray internal group memberships for external users", async () => {
    mockDb.select
      .mockReturnValueOnce(
        mockSelectChain([
          {
            id: "u-ext",
            userType: "external",
            systemRole: "user",
            status: "active",
          },
        ]),
      )
      .mockReturnValueOnce(
        mockSelectChain([
          {
            id: "app-ext",
            slug: "client-portal",
            name: "Client Portal",
            description: null,
            category: "Client",
            stackLabel: "Next.js 16",
            iconText: "CP",
            iconUrl: null,
            accentColor: "#0F5132",
            mode: "sso",
            audience: "external_allowed",
            launchUrl: "https://client.example.com",
            status: "active",
            availableRoles: ["admin", "member"],
            defaultRole: "member",
            sortOrder: 1,
          },
        ]),
      )
      .mockReturnValueOnce(mockSelectChain([]))
      .mockReturnValueOnce(
        mockSelectChain([
          { id: "g-int-stray", groupType: "internal" },
        ]),
      );

    const apps = await listPortalAppsForUser("u-ext");
    expect(apps).toEqual([]);
    // Stray internal group filtered out, so group assignment query is skipped
    expect(mockDb.select).toHaveBeenCalledTimes(4);
  });

  it("recordSessionAppGrant executes an idempotent upsert on (sessionId, appId)", async () => {
    const onConflictDoUpdate = vi.fn().mockResolvedValue(undefined);
    const values = vi.fn().mockReturnValue({ onConflictDoUpdate });
    mockDb.insert.mockReturnValueOnce({ values });

    await recordSessionAppGrant({
      sessionId: "sess-1",
      userId: "u-1",
      appId: "app-1",
      oauthClientId: "client-1",
    });

    expect(mockDb.insert).toHaveBeenCalledTimes(1);
    expect(values).toHaveBeenCalledWith(
      expect.objectContaining({
        sessionId: "sess-1",
        userId: "u-1",
        appId: "app-1",
        oauthClientId: "client-1",
      }),
    );
    expect(onConflictDoUpdate).toHaveBeenCalledTimes(1);
  });
});

describe("audit logger", () => {
  beforeEach(() => {
    vi.resetAllMocks();
  });

  it("getRequestMeta extracts first valid IP from x-forwarded-for / x-real-ip and sanitizes user-agent", () => {
    const headers1 = new Headers({
      "x-forwarded-for": "invalid-ip, 203.0.113.10, 10.0.0.1",
      "x-real-ip": "198.51.100.7",
      "user-agent": `  Mozilla/5.0\tTestAgent ${"x".repeat(600)}`,
    });
    const meta1 = getRequestMeta(headers1);
    expect(meta1.ipAddress).toBe("203.0.113.10");
    expect(meta1.userAgent?.startsWith("Mozilla/5.0 TestAgent ")).toBe(true);
    expect(meta1.userAgent?.length).toBe(512);

    const headersWithControl = {
      get: (name: string) =>
        name.toLowerCase() === "user-agent" ? "Mozilla/5.0\r\nTestAgent" : null,
    } as Headers;
    expect(getRequestMeta(headersWithControl)).toEqual({
      ipAddress: null,
      userAgent: "Mozilla/5.0 TestAgent",
    });

    const headers2 = new Headers({
      "x-forwarded-for": "bad-value",
      "x-real-ip": "2001:db8::1",
    });
    expect(getRequestMeta(headers2)).toEqual({
      ipAddress: "2001:db8::1",
      userAgent: null,
    });

    expect(getRequestMeta(new Headers())).toEqual({
      ipAddress: null,
      userAgent: null,
    });
  });

  it("writeAuditLog inserts an audit row and swallows DB failures with a sanitized stderr warning", async () => {
    const values = vi.fn().mockResolvedValueOnce(undefined);
    mockDb.insert.mockReturnValueOnce({ values });

    await writeAuditLog({
      eventType: "auth.login",
      actorUserId: "u-1",
      outcome: "success",
      metadata: { method: "passkey" },
    });

    expect(values).toHaveBeenCalledWith(
      expect.objectContaining({
        id: expect.any(String),
        eventType: "auth.login",
        actorUserId: "u-1",
        outcome: "success",
        metadata: { method: "passkey" },
      }),
    );

    const warnSpy = vi.spyOn(console, "error").mockImplementation(() => {});
    mockDb.insert.mockReturnValueOnce({
      values: vi.fn().mockRejectedValueOnce(new Error("connection refused: secret-token")),
    });

    await expect(
      writeAuditLog({
        eventType: "auth.login",
        outcome: "failed",
        metadata: { secret: "do-not-log" },
      }),
    ).resolves.toBeUndefined();

    expect(warnSpy).toHaveBeenCalledTimes(1);
    const logged = JSON.stringify(warnSpy.mock.calls[0]);
    expect(logged).not.toContain("secret-token");
    expect(logged).not.toContain("do-not-log");
  });
});
