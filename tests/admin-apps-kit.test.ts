import crypto from "node:crypto";
import { NextRequest } from "next/server";
import { beforeEach, describe, expect, it, vi } from "vitest";
import {
  appGroupAssignments,
  appUserAssignments,
  oauthAccessToken,
  oauthClient,
  oauthRefreshToken,
  portalApps,
  sessionAppGrants,
  type PortalAppRow,
} from "@/db/schema";

const mockGetVerifiedSession = vi.hoisted(() => vi.fn());
const mockWriteAuditLog = vi.hoisted(() => vi.fn());
const mockRevokeUserAppAccess = vi.hoisted(() => vi.fn());
const mockAdminCreateOAuthClient = vi.hoisted(() => vi.fn());
const mockAdminUpdateOAuthClient = vi.hoisted(() => vi.fn());
const mockGetEnv = vi.hoisted(() => vi.fn());
const mockDb = vi.hoisted(() => ({
  select: vi.fn(),
  insert: vi.fn(),
  update: vi.fn(),
  delete: vi.fn(),
  transaction: vi.fn(),
}));

vi.mock("@/lib/auth/mfa-gate", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/auth/mfa-gate")>();
  return {
    ...actual,
    getVerifiedSession: mockGetVerifiedSession,
  };
});

vi.mock("@/lib/audit", () => ({
  writeAuditLog: mockWriteAuditLog,
  getRequestMeta: () => ({ ipAddress: "127.0.0.1", userAgent: "vitest" }),
}));

vi.mock("@/lib/auth/revocation", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/auth/revocation")>();
  return {
    ...actual,
    revokeUserAppAccess: mockRevokeUserAppAccess,
  };
});

vi.mock("@/lib/auth", () => ({
  auth: {
    api: {
      adminCreateOAuthClient: mockAdminCreateOAuthClient,
      adminUpdateOAuthClient: mockAdminUpdateOAuthClient,
    },
  },
}));

vi.mock("@/lib/env", () => ({
  getEnv: mockGetEnv,
}));

vi.mock("@/db", () => ({
  db: mockDb,
}));

import {
  AppServiceError,
  createPortalApp,
  hashClientSecret,
  rotateAppClientSecret,
  updatePortalApp,
} from "@/lib/apps/service";
import { assertSafeBackchannelUrl } from "@/lib/auth/revocation";
import { generateIntegrationKit } from "@/lib/integration/kit-generator";
import {
  GET as getAppsRoute,
  POST as postAppsRoute,
} from "@/app/api/admin/apps/route";
import {
  GET as getAppByIdRoute,
  PATCH as patchAppByIdRoute,
} from "@/app/api/admin/apps/[id]/route";
import { POST as rotateSecretRoute } from "@/app/api/admin/apps/[id]/rotate-secret/route";

const APP_URL = "https://sso.example.test";

function makePortalApp(overrides: Partial<PortalAppRow> = {}): PortalAppRow {
  const now = new Date("2026-12-30T04:00:00.000Z");
  return {
    id: "app-1",
    slug: "erp-core",
    name: "ERP Core",
    description: "Internal ERP",
    category: "Operasional",
    stackLabel: "Laravel 12",
    iconText: "ERP",
    iconUrl: null,
    accentColor: "#0F5132",
    mode: "sso",
    audience: "external_allowed",
    launchUrl: "https://erp.example.test",
    oauthClientId: "oidc-client-1",
    allowOfflineAccess: false,
    availableRoles: ["admin", "editor", "viewer"],
    defaultRole: "viewer",
    status: "active",
    sortOrder: 10,
    createdAt: now,
    updatedAt: now,
    ...overrides,
  };
}

function makeSelectChain(rows: unknown[]) {
  return {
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
}

function makeMutationChain(returnedRows: unknown[] = []) {
  return {
    set: vi.fn().mockReturnThis(),
    values: vi.fn().mockReturnThis(),
    where: vi.fn().mockReturnThis(),
    returning: vi.fn().mockResolvedValue(returnedRows),
    then: (
      onFulfilled?: (val: unknown) => unknown,
      onRejected?: (err: unknown) => unknown,
    ) => Promise.resolve(returnedRows).then(onFulfilled, onRejected),
  };
}

function makeSessionResult(systemRole: "admin" | "super_admin", userId = "adm-1") {
  return {
    state: "authenticated" as const,
    session: {
      id: "sess-1",
      userId,
      token: "tok",
      expiresAt: new Date(Date.now() + 3600_000),
      mfaVerifiedAt: new Date(),
    },
    user: {
      id: userId,
      email: `${systemRole}@example.test`,
      name: systemRole === "super_admin" ? "Super Admin" : "Regular Admin",
      userType: "internal" as const,
      systemRole,
      status: "active" as const,
      twoFactorEnabled: true,
    },
  };
}

function jsonRequest(url: string, method: string, body?: unknown): NextRequest {
  return new NextRequest(url, {
    method,
    headers: {
      origin: APP_URL,
      host: "sso.example.test",
      "content-type": "application/json",
    },
    ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
  });
}

describe("Task 8: Apps CRUD, OIDC Client Lifecycle & AI Integration Kit", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mockGetEnv.mockReturnValue({
      APP_URL,
      NODE_ENV: "test",
      SSO_BRAND_NAME: "SSO Oki",
      SESSION_MAX_AGE_SECONDS: 604800,
    });
    mockRevokeUserAppAccess.mockResolvedValue({
      revokedTokens: 1,
      logoutDelivery: null,
      logoutDeliveries: [],
    });
    mockWriteAuditLog.mockResolvedValue(undefined);
    mockDb.transaction.mockImplementation(async (cb: (tx: typeof mockDb) => unknown) =>
      cb(mockDb),
    );
  });

  describe("createPortalApp", () => {
    it("blocks regular admin from creating SSO apps with 403", async () => {
      await expect(
        createPortalApp(
          {
            name: "Secret SSO",
            slug: "secret-sso",
            iconText: "SS",
            mode: "sso",
            audience: "internal_only",
            launchUrl: "https://secret.example.test",
            redirectUris: ["https://secret.example.test/callback"],
          },
          { id: "adm-1", systemRole: "admin" },
          new Headers(),
          undefined,
          {
            db: mockDb as never,
            adminCreateOAuthClient: mockAdminCreateOAuthClient,
            writeAuditLog: mockWriteAuditLog,
          },
        ),
      ).rejects.toMatchObject({ status: 403 });

      expect(mockAdminCreateOAuthClient).not.toHaveBeenCalled();
    });

    it("allows regular admin to create bookmark apps without OAuth client", async () => {
      mockDb.select.mockReturnValueOnce(makeSelectChain([]));
      const insertedApp = makePortalApp({
        id: "bm-1",
        slug: "wiki-docs",
        name: "Wiki Docs",
        mode: "bookmark",
        oauthClientId: null,
      });
      mockDb.insert.mockReturnValueOnce(makeMutationChain([insertedApp]));

      const result = await createPortalApp(
        {
          name: "Wiki Docs",
          slug: "wiki-docs",
          iconText: "WK",
          mode: "bookmark",
          audience: "internal_only",
          launchUrl: "https://wiki.example.test",
        },
        { id: "adm-1", systemRole: "admin" },
        new Headers(),
        undefined,
        {
          db: mockDb as never,
          adminCreateOAuthClient: mockAdminCreateOAuthClient,
          writeAuditLog: mockWriteAuditLog,
        },
      );

      expect(result.app.mode).toBe("bookmark");
      expect(result.app.oauthClientId).toBeNull();
      expect(result.oneTimeClientSecret).toBeUndefined();
      expect(mockAdminCreateOAuthClient).not.toHaveBeenCalled();
      expect(mockWriteAuditLog).toHaveBeenCalledWith(
        expect.objectContaining({
          eventType: "admin.app.created",
          actorUserId: "adm-1",
          outcome: "success",
        }),
      );
    });

    it("lets super_admin create confidential SSO app with PKCE, skip_consent, end_session and returns one-time secret", async () => {
      const secret = "one-time-super-secret-value-123";
      mockDb.select.mockReturnValueOnce(makeSelectChain([]));
      mockAdminCreateOAuthClient.mockResolvedValueOnce({
        client_id: "oidc-new-client",
        client_secret: secret,
      });
      const insertedApp = makePortalApp({
        id: "app-new",
        slug: "crm-app",
        name: "CRM App",
        oauthClientId: "oidc-new-client",
      });
      mockDb.insert.mockReturnValueOnce(makeMutationChain([insertedApp]));

      const result = await createPortalApp(
        {
          name: "CRM App",
          slug: "crm-app",
          iconText: "CRM",
          mode: "sso",
          audience: "external_allowed",
          launchUrl: "https://crm.example.test",
          redirectUris: ["https://crm.example.test/auth/callback"],
          postLogoutRedirectUris: ["https://crm.example.test/logged-out"],
          backchannelLogoutUri: "https://crm.example.test/oidc/backchannel-logout",
          allowOfflineAccess: true,
          availableRoles: ["admin", "agent", "viewer"],
          defaultRole: "viewer",
        },
        { id: "sa-1", systemRole: "super_admin" },
        new Headers({ cookie: "better-auth.session_token=abc" }),
        { ipAddress: "10.0.0.1", userAgent: "vitest" },
        {
          db: mockDb as never,
          adminCreateOAuthClient: mockAdminCreateOAuthClient,
          writeAuditLog: mockWriteAuditLog,
        },
      );

      expect(mockAdminCreateOAuthClient).toHaveBeenCalledWith(
        expect.objectContaining({
          body: expect.objectContaining({
            application_type: "web",
            token_endpoint_auth_method: "client_secret_basic",
            require_pkce: true,
            skip_consent: true,
            enable_end_session: true,
            redirect_uris: ["https://crm.example.test/auth/callback"],
            post_logout_redirect_uris: ["https://crm.example.test/logged-out"],
            backchannel_logout_uri:
              "https://crm.example.test/oidc/backchannel-logout",
            grant_types: ["authorization_code", "refresh_token"],
            response_types: ["code"],
            metadata: expect.objectContaining({
              portalAppId: expect.any(String),
            }),
          }),
        }),
      );
      expect(result.oneTimeClientSecret).toBe(secret);
      expect(result.app.oauthClientId).toBe("oidc-new-client");
      const auditArg = mockWriteAuditLog.mock.calls[0]?.[0];
      expect(JSON.stringify(auditArg)).not.toContain(secret);
    });

    it("cleans up orphaned oauth_client row if portal_apps insert fails", async () => {
      mockDb.select.mockReturnValueOnce(makeSelectChain([]));
      mockAdminCreateOAuthClient.mockResolvedValueOnce({
        client_id: "oidc-orphan",
        client_secret: "secret-orphan",
      });
      mockDb.insert.mockImplementationOnce(() => {
        throw new Error("DB insert boom");
      });
      const deleteChain = makeMutationChain([]);
      mockDb.delete.mockReturnValueOnce(deleteChain);

      await expect(
        createPortalApp(
          {
            name: "Orphan App",
            slug: "orphan-app",
            iconText: "OR",
            mode: "sso",
            audience: "internal_only",
            launchUrl: "https://orphan.example.test",
            redirectUris: ["https://orphan.example.test/callback"],
          },
          { id: "sa-1", systemRole: "super_admin" },
          new Headers(),
          undefined,
          {
            db: mockDb as never,
            adminCreateOAuthClient: mockAdminCreateOAuthClient,
            writeAuditLog: mockWriteAuditLog,
          },
        ),
      ).rejects.toThrow("DB insert boom");

      expect(mockDb.delete).toHaveBeenCalledWith(oauthClient);
    });

    it("rejects javascript: and invalid URLs and invalid availableRoles/defaultRole", async () => {
      await expect(
        createPortalApp(
          {
            name: "Bad URL",
            slug: "bad-url",
            iconText: "BU",
            mode: "bookmark",
            audience: "internal_only",
            launchUrl: "javascript:alert(1)",
          },
          { id: "sa-1", systemRole: "super_admin" },
          new Headers(),
          undefined,
          { db: mockDb as never },
        ),
      ).rejects.toBeInstanceOf(AppServiceError);

      await expect(
        createPortalApp(
          {
            name: "Bad Roles",
            slug: "bad-roles",
            iconText: "BR",
            mode: "bookmark",
            audience: "internal_only",
            launchUrl: "https://ok.example.test",
            availableRoles: ["admin", " admin "],
            defaultRole: "admin",
          },
          { id: "sa-1", systemRole: "super_admin" },
          new Headers(),
          undefined,
          { db: mockDb as never },
        ),
      ).rejects.toMatchObject({ status: 400 });

      await expect(
        createPortalApp(
          {
            name: "Bad Default",
            slug: "bad-default",
            iconText: "BD",
            mode: "bookmark",
            audience: "internal_only",
            launchUrl: "https://ok.example.test",
            availableRoles: ["admin", "member"],
            defaultRole: "ghost",
          },
          { id: "sa-1", systemRole: "super_admin" },
          new Headers(),
          undefined,
          { db: mockDb as never },
        ),
      ).rejects.toMatchObject({ status: 400 });

      await expect(
        createPortalApp(
          {
            name: "Bad Icon",
            slug: "bad-icon",
            iconText: "BI",
            iconUrl: "data:image/svg+xml,<svg/>",
            mode: "bookmark",
            audience: "internal_only",
            launchUrl: "https://ok.example.test",
          },
          { id: "sa-1", systemRole: "super_admin" },
          new Headers(),
          undefined,
          { db: mockDb as never },
        ),
      ).rejects.toMatchObject({ status: 400 });
    });
  });

  describe("updatePortalApp", () => {
    it.each([
      { audience: "internal_only" as const },
      { redirectUris: ["https://evil.example.test/cb"] },
      { postLogoutRedirectUris: ["https://evil.example.test/out"] },
      { backchannelLogoutUri: "https://evil.example.test/bcl" },
      { allowOfflineAccess: true },
      { mode: "bookmark" as const },
      { status: "archived" as const },
    ])(
      "blocks regular admin from security-critical SSO field update: %j",
      async (patch) => {
        const existing = makePortalApp();
        mockDb.select
          .mockReturnValueOnce(makeSelectChain([existing]))
          .mockReturnValueOnce(
            makeSelectChain([
              {
                clientId: existing.oauthClientId,
                userId: "sa-1",
                redirectUris: ["https://erp.example.test/cb"],
                postLogoutRedirectUris: null,
                backchannelLogoutUri: null,
                disabled: false,
              },
            ]),
          );

        await expect(
          updatePortalApp(
            existing.id,
            patch,
            { id: "adm-1", systemRole: "admin" },
            new Headers(),
            undefined,
            {
              db: mockDb as never,
              writeAuditLog: mockWriteAuditLog,
              revokeUserAppAccess: mockRevokeUserAppAccess,
            },
          ),
        ).rejects.toMatchObject({ status: 403 });
      },
    );

    it("blocks regular admin from unarchiving an archived SSO app or mutating SSO availableRoles/defaultRole", async () => {
      const archivedSso = makePortalApp({ status: "archived" });
      mockDb.select
        .mockReturnValueOnce(makeSelectChain([archivedSso]))
        .mockReturnValueOnce(
          makeSelectChain([
            {
              clientId: archivedSso.oauthClientId,
              userId: "sa-1",
              redirectUris: ["https://erp.example.test/cb"],
              postLogoutRedirectUris: null,
              backchannelLogoutUri: null,
              disabled: true,
            },
          ]),
        );

      await expect(
        updatePortalApp(
          archivedSso.id,
          { status: "active" },
          { id: "adm-1", systemRole: "admin" },
          new Headers(),
          undefined,
          {
            db: mockDb as never,
            writeAuditLog: mockWriteAuditLog,
            revokeUserAppAccess: mockRevokeUserAppAccess,
          },
        ),
      ).rejects.toMatchObject({ status: 403 });

      const activeSso = makePortalApp({ status: "active" });
      mockDb.select
        .mockReturnValueOnce(makeSelectChain([activeSso]))
        .mockReturnValueOnce(makeSelectChain([]));

      await expect(
        updatePortalApp(
          activeSso.id,
          { availableRoles: ["admin", "viewer"], defaultRole: "viewer" },
          { id: "adm-1", systemRole: "admin" },
          new Headers(),
          undefined,
          {
            db: mockDb as never,
            writeAuditLog: mockWriteAuditLog,
            revokeUserAppAccess: mockRevokeUserAppAccess,
          },
        ),
      ).rejects.toMatchObject({ status: 403 });

      mockDb.select
        .mockReturnValueOnce(makeSelectChain([activeSso]))
        .mockReturnValueOnce(makeSelectChain([]));

      await expect(
        updatePortalApp(
          activeSso.id,
          { defaultRole: "editor" },
          { id: "adm-1", systemRole: "admin" },
          new Headers(),
          undefined,
          {
            db: mockDb as never,
            writeAuditLog: mockWriteAuditLog,
            revokeUserAppAccess: mockRevokeUserAppAccess,
          },
        ),
      ).rejects.toMatchObject({ status: 403 });
    });

    it("enforces SSRF and production https:// checks on updatePortalApp even when clearing nullable fields or editing as another super_admin", async () => {
      const existing = makePortalApp({ iconUrl: "https://cdn.example.test/icon.png" });
      const oauthRow = {
        clientId: existing.oauthClientId,
        userId: "sa-1",
        redirectUris: ["https://erp.example.test/cb"],
        postLogoutRedirectUris: null,
        backchannelLogoutUri: null,
        disabled: false,
      };

      for (const badBcl of [
        "https://169.254.169.254/latest/meta-data",
        "https://[::ffff:169.254.169.254]/bcl",
        "https://10.0.0.5/bcl",
        "https://172.16.0.1/bcl",
        "https://192.168.1.1/bcl",
        "https://[fe80::1]/bcl",
        "https://[fd00::1]/bcl",
      ]) {
        mockDb.select
          .mockReturnValueOnce(makeSelectChain([existing]))
          .mockReturnValueOnce(makeSelectChain([oauthRow]));

        await expect(
          updatePortalApp(
            existing.id,
            { iconUrl: null, backchannelLogoutUri: badBcl },
            { id: "sa-2", systemRole: "super_admin" },
            new Headers(),
            undefined,
            { db: mockDb as never },
          ),
        ).rejects.toMatchObject({ status: 400, code: "INVALID_BACKCHANNEL_URI" });

        expect(() =>
          assertSafeBackchannelUrl(badBcl, { nodeEnv: "test" }),
        ).toThrow();
      }

      mockGetEnv.mockReturnValue({
        APP_URL,
        NODE_ENV: "production",
        SSO_BRAND_NAME: "SSO Oki",
        SESSION_MAX_AGE_SECONDS: 604800,
      });

      for (const badProdBcl of [
        "http://erp.example.test/bcl",
        "https://localhost/bcl",
        "https://127.0.0.1/bcl",
      ]) {
        mockDb.select
          .mockReturnValueOnce(makeSelectChain([existing]))
          .mockReturnValueOnce(makeSelectChain([oauthRow]));

        await expect(
          updatePortalApp(
            existing.id,
            { iconUrl: null, backchannelLogoutUri: badProdBcl },
            { id: "sa-2", systemRole: "super_admin" },
            new Headers(),
            undefined,
            { db: mockDb as never },
          ),
        ).rejects.toMatchObject({ status: 400, code: "INVALID_BACKCHANNEL_URI" });
      }

      mockDb.select
        .mockReturnValueOnce(makeSelectChain([existing]))
        .mockReturnValueOnce(makeSelectChain([oauthRow]));
      await expect(
        updatePortalApp(
          existing.id,
          { redirectUris: ["http://erp.example.test/cb"] },
          { id: "sa-2", systemRole: "super_admin" },
          new Headers(),
          undefined,
          { db: mockDb as never },
        ),
      ).rejects.toMatchObject({ status: 400, code: "INVALID_URL" });

      mockDb.select
        .mockReturnValueOnce(makeSelectChain([existing]))
        .mockReturnValueOnce(makeSelectChain([oauthRow]));
      await expect(
        updatePortalApp(
          existing.id,
          { postLogoutRedirectUris: ["http://localhost:3000/out"] },
          { id: "sa-2", systemRole: "super_admin" },
          new Headers(),
          undefined,
          { db: mockDb as never },
        ),
      ).rejects.toMatchObject({ status: 400, code: "INVALID_URL" });

      expect(mockDb.update).not.toHaveBeenCalled();
    });

    it("allows regular admin to update non-security display fields on an SSO app", async () => {
      const existing = makePortalApp();
      const updated = makePortalApp({
        name: "ERP Core Updated",
        description: "Updated desc",
        status: "maintenance",
      });
      mockDb.select
        .mockReturnValueOnce(makeSelectChain([existing]))
        .mockReturnValueOnce(
          makeSelectChain([
            {
              clientId: existing.oauthClientId,
              userId: "sa-1",
              redirectUris: ["https://erp.example.test/cb"],
              postLogoutRedirectUris: null,
              backchannelLogoutUri: null,
              disabled: false,
            },
          ]),
        );
      mockDb.update
        .mockReturnValueOnce(makeMutationChain([])) // oauth_client name sync
        .mockReturnValueOnce(makeMutationChain([updated])); // portal_apps update

      const result = await updatePortalApp(
        existing.id,
        {
          name: "ERP Core Updated",
          description: "Updated desc",
          status: "maintenance",
        },
        { id: "adm-1", systemRole: "admin" },
        new Headers(),
        undefined,
        {
          db: mockDb as never,
          writeAuditLog: mockWriteAuditLog,
          revokeUserAppAccess: mockRevokeUserAppAccess,
        },
      );

      expect(result.app.name).toBe("ERP Core Updated");
      expect(result.purgedExternalCount).toBe(0);
    });

    it("Review Focus #4: rejects with 409 listing roles still in use by active user or group assignments", async () => {
      const existing = makePortalApp({
        availableRoles: ["admin", "editor", "viewer"],
        defaultRole: "viewer",
      });
      mockDb.select
        .mockReturnValueOnce(makeSelectChain([existing]))
        .mockReturnValueOnce(makeSelectChain([]))
        // active user assignments referencing removed roles
        .mockReturnValueOnce(makeSelectChain([{ role: "editor" }]))
        // group assignments referencing removed roles
        .mockReturnValueOnce(makeSelectChain([{ role: "admin" }]));

      await expect(
        updatePortalApp(
          existing.id,
          {
            availableRoles: ["viewer"],
            defaultRole: "viewer",
          },
          { id: "sa-1", systemRole: "super_admin" },
          new Headers(),
          undefined,
          {
            db: mockDb as never,
            writeAuditLog: mockWriteAuditLog,
            revokeUserAppAccess: mockRevokeUserAppAccess,
          },
        ),
      ).rejects.toMatchObject({
        status: 409,
        code: "ROLE_IN_USE",
        message: expect.stringMatching(/admin.*editor|editor.*admin/),
        details: { rolesInUse: ["admin", "editor"] },
      });

      expect(mockDb.update).not.toHaveBeenCalled();
    });

    it("Review Focus #5: downgrading audience from external_allowed to internal_only atomically purges external assignments, orphaned external tokens & grants inside tx, preserves sid on BCL, and writes admin.access.updated audit log", async () => {
      const existing = makePortalApp({ audience: "external_allowed" });
      const updated = makePortalApp({ audience: "internal_only" });

      mockDb.select
        .mockReturnValueOnce(makeSelectChain([existing]))
        .mockReturnValueOnce(
          makeSelectChain([
            {
              clientId: existing.oauthClientId,
              userId: "sa-1",
              redirectUris: ["https://erp.example.test/cb"],
              postLogoutRedirectUris: null,
              backchannelLogoutUri: "https://erp.example.test/bcl",
              disabled: false,
            },
          ]),
        )
        // external direct user assignments
        .mockReturnValueOnce(
          makeSelectChain([{ id: "ua-ext-1", userId: "ext-u1" }]),
        )
        // external group assignments
        .mockReturnValueOnce(
          makeSelectChain([{ id: "ga-ext-1", groupId: "ext-g1" }]),
        )
        // external users belonging to those external groups
        .mockReturnValueOnce(
          makeSelectChain([{ userId: "ext-u1" }, { userId: "ext-u2" }]),
        )
        // external users holding active session_app_grants for this app
        .mockReturnValueOnce(
          makeSelectChain([
            { id: "sg-ext-1", userId: "ext-u3", sessionId: "sess-ext-3" },
          ]),
        )
        // orphaned external access tokens
        .mockReturnValueOnce(
          makeSelectChain([{ id: "at-ext-1", userId: "ext-orphan" }]),
        )
        // orphaned external refresh tokens
        .mockReturnValueOnce(
          makeSelectChain([{ id: "rt-ext-1", userId: "ext-orphan" }]),
        );

      const deletedTables: unknown[] = [];
      mockDb.delete.mockImplementation((tbl: unknown) => {
        deletedTables.push(tbl);
        return makeMutationChain([{ id: "deleted-row" }]);
      });
      mockDb.update.mockReturnValueOnce(makeMutationChain([updated]));

      const result = await updatePortalApp(
        existing.id,
        { audience: "internal_only" },
        { id: "sa-1", systemRole: "super_admin" },
        new Headers(),
        { ipAddress: "10.0.0.2", userAgent: "vitest" },
        {
          db: mockDb as never,
          writeAuditLog: mockWriteAuditLog,
          revokeUserAppAccess: mockRevokeUserAppAccess,
        },
      );

      expect(result.app.audience).toBe("internal_only");
      expect(result.purgedExternalCount).toBe(2);
      expect(deletedTables).toContain(oauthAccessToken);
      expect(deletedTables).toContain(oauthRefreshToken);
      expect(deletedTables).toContain(sessionAppGrants);
      expect(deletedTables).toContain(appUserAssignments);
      expect(deletedTables).toContain(appGroupAssignments);
      expect(mockRevokeUserAppAccess).toHaveBeenCalledTimes(4);
      expect(mockRevokeUserAppAccess).toHaveBeenCalledWith(
        expect.objectContaining({ userId: "ext-u1", appId: existing.id }),
      );
      expect(mockRevokeUserAppAccess).toHaveBeenCalledWith(
        expect.objectContaining({ userId: "ext-u2", appId: existing.id }),
      );
      expect(mockRevokeUserAppAccess).toHaveBeenCalledWith(
        expect.objectContaining({
          userId: "ext-u3",
          appId: existing.id,
          preCapturedSessionIds: ["sess-ext-3"],
        }),
      );
      expect(mockRevokeUserAppAccess).toHaveBeenCalledWith(
        expect.objectContaining({ userId: "ext-orphan", appId: existing.id }),
      );
      expect(mockWriteAuditLog).toHaveBeenCalledWith(
        expect.objectContaining({
          eventType: "admin.access.updated",
          appId: existing.id,
          outcome: "success",
          metadata: expect.objectContaining({
            purgedExternalCount: 2,
          }),
        }),
      );
    });

    it("archiving an SSO app disables the OAuth client atomically inside tx, revokes tokens & session_app_grants, preserves sid on BCL, and writes admin.app.archived", async () => {
      const existing = makePortalApp({ status: "active" });
      const archived = makePortalApp({ status: "archived" });

      mockDb.select
        .mockReturnValueOnce(makeSelectChain([existing]))
        .mockReturnValueOnce(
          makeSelectChain([
            {
              clientId: existing.oauthClientId,
              userId: "sa-1",
              redirectUris: ["https://erp.example.test/cb"],
              postLogoutRedirectUris: null,
              backchannelLogoutUri: "https://erp.example.test/bcl",
              disabled: false,
            },
          ]),
        )
        // affected users snapshots from grants, access tokens, refresh tokens
        .mockReturnValueOnce(
          makeSelectChain([{ userId: "u-1", sessionId: "sess-u1-a" }]),
        )
        .mockReturnValueOnce(makeSelectChain([{ userId: "u-2" }]))
        .mockReturnValueOnce(makeSelectChain([{ userId: "u-1" }]));

      const deletedTables: unknown[] = [];
      mockDb.delete.mockImplementation((tbl: unknown) => {
        deletedTables.push(tbl);
        return makeMutationChain([{ id: "row-1" }]);
      });
      const updatedTables: Array<{ tbl: unknown; payload: unknown }> = [];
      mockDb.update.mockImplementation((tbl: unknown) => {
        const chain = {
          set: vi.fn((payload: unknown) => {
            updatedTables.push({ tbl, payload });
            return chain;
          }),
          where: vi.fn().mockReturnThis(),
          returning: vi
            .fn()
            .mockResolvedValue(tbl === portalApps ? [archived] : []),
        };
        return chain;
      });

      const result = await updatePortalApp(
        existing.id,
        { status: "archived" },
        { id: "sa-1", systemRole: "super_admin" },
        new Headers(),
        undefined,
        {
          db: mockDb as never,
          writeAuditLog: mockWriteAuditLog,
          revokeUserAppAccess: mockRevokeUserAppAccess,
        },
      );

      expect(result.app.status).toBe("archived");
      expect(mockAdminUpdateOAuthClient).not.toHaveBeenCalled();
      expect(updatedTables).toContainEqual(
        expect.objectContaining({
          tbl: oauthClient,
          payload: expect.objectContaining({ disabled: true }),
        }),
      );
      expect(deletedTables).toContain(oauthAccessToken);
      expect(deletedTables).toContain(oauthRefreshToken);
      expect(deletedTables).toContain(sessionAppGrants);
      expect(mockRevokeUserAppAccess).toHaveBeenCalledTimes(2);
      expect(mockRevokeUserAppAccess).toHaveBeenCalledWith(
        expect.objectContaining({
          userId: "u-1",
          appId: existing.id,
          preCapturedSessionIds: ["sess-u1-a"],
        }),
      );
      expect(mockWriteAuditLog).toHaveBeenCalledWith(
        expect.objectContaining({
          eventType: "admin.app.archived",
          appId: existing.id,
          outcome: "success",
        }),
      );
    });
  });

  describe("rotateAppClientSecret", () => {
    it("blocks regular admin with 403", async () => {
      await expect(
        rotateAppClientSecret(
          "app-1",
          { id: "adm-1", systemRole: "admin" },
          new Headers(),
          undefined,
          { db: mockDb as never, writeAuditLog: mockWriteAuditLog },
        ),
      ).rejects.toMatchObject({ status: 403 });
    });

    it("rotates secret for super_admin using Better Auth SHA-256 base64url hash and never logs secret", async () => {
      const existing = makePortalApp();
      let storedHash: string | undefined;
      mockDb.select
        .mockReturnValueOnce(makeSelectChain([existing]))
        .mockReturnValueOnce(makeSelectChain([{ clientId: existing.oauthClientId }]));
      mockDb.update.mockImplementationOnce(() => ({
        set: vi.fn((vals: { clientSecret?: string }) => {
          storedHash = vals.clientSecret;
          return {
            where: vi.fn().mockReturnThis(),
            returning: vi.fn().mockResolvedValue([{ clientId: existing.oauthClientId }]),
          };
        }),
      }));

      const res = await rotateAppClientSecret(
        existing.id,
        { id: "sa-2", systemRole: "super_admin" },
        new Headers(),
        undefined,
        { db: mockDb as never, writeAuditLog: mockWriteAuditLog },
      );

      expect(res.clientId).toBe(existing.oauthClientId);
      expect(res.oneTimeClientSecret.length).toBeGreaterThanOrEqual(32);

      const expectedHash = crypto
        .createHash("sha256")
        .update(res.oneTimeClientSecret, "utf8")
        .digest("base64url");
      expect(hashClientSecret(res.oneTimeClientSecret)).toBe(expectedHash);
      expect(storedHash).toBe(expectedHash);

      const auditArg = mockWriteAuditLog.mock.calls[0]?.[0];
      expect(auditArg.eventType).toBe("admin.app.secret_rotated");
      expect(JSON.stringify(auditArg)).not.toContain(res.oneTimeClientSecret);
      expect(JSON.stringify(auditArg)).not.toContain(expectedHash);
    });
  });

  describe("generateIntegrationKit", () => {
    it("generates complete Laravel, Next.js, and Golang kits with discovery URL, claim contract, account linking, optional security snippet, and zero real secrets", () => {
      const kit = generateIntegrationKit({
        appName: "Portal Keuangan",
        appSlug: "portal-keuangan",
        issuerUrl: "https://sso.example.test/",
        clientId: "client_abc_123",
        redirectUris: ["https://finance.example.test/auth/callback"],
        postLogoutRedirectUris: ["https://finance.example.test/logged-out"],
        backchannelLogoutUri: "https://finance.example.test/oidc/backchannel-logout",
        allowOfflineAccess: true,
        availableRoles: ["admin", "finance_officer", "viewer"],
        defaultRole: "viewer",
        audience: "internal_only",
      });

      expect(kit.issuerUrl).toBe("https://sso.example.test");
      expect(kit.discoveryUrl).toBe(
        "https://sso.example.test/.well-known/openid-configuration",
      );
      expect(kit.jwksUrl).toBe("https://sso.example.test/api/auth/jwks");
      expect(kit.tokenUrl).toBe("https://sso.example.test/api/auth/oauth2/token");
      expect(kit.userinfoUrl).toBe(
        "https://sso.example.test/api/auth/oauth2/userinfo",
      );
      expect(kit.introspectUrl).toBe(
        "https://sso.example.test/api/auth/oauth2/introspect",
      );
      expect(kit.endSessionUrl).toBe(
        "https://sso.example.test/api/auth/oauth2/end-session",
      );

      const claimNames = kit.claimContract.map((c) => c.claim);
      expect(claimNames).toEqual([
        "sub",
        "email",
        "email_verified",
        "name",
        "sso_user_type",
        "app_role",
        "groups",
      ]);

      for (const stackKey of ["laravel", "nextjs", "golang"] as const) {
        const stack = kit.stacks[stackKey];
        expect(stack.label.length).toBeGreaterThan(0);
        expect(stack.envTemplate).toContain("<PASTE_CLIENT_SECRET_HERE>");
        expect(stack.envTemplate).toContain("client_abc_123");
        expect(stack.envTemplate).toContain(
          "https://sso.example.test/.well-known/openid-configuration",
        );

        expect(stack.aiPrompt).toContain(
          "https://sso.example.test/.well-known/openid-configuration",
        );
        expect(stack.aiPrompt).toContain("client_abc_123");
        expect(stack.aiPrompt).toContain("email_verified");
        expect(stack.aiPrompt).toContain("sso_sub");
        expect(stack.aiPrompt).toContain("app_role");
        expect(stack.aiPrompt).toContain("groups");
        expect(stack.aiPrompt).toContain("<PASTE_CLIENT_SECRET_HERE>");

        expect(stack.codeSnippet.length).toBeGreaterThan(100);
        expect(stack.optionalSecuritySnippet).toContain("introspect");
        expect(stack.optionalSecuritySnippet.toLowerCase()).toContain("backchannel");
        expect(stack.optionalSecuritySnippet).toContain("logout_token");
      }

      expect(kit.stacks.nextjs.codeSnippet).toContain(
        "if (!expectedNonce || payload.nonce !== expectedNonce)",
      );
      expect(kit.stacks.golang.codeSnippet).toContain(
        'expectedNonce == "" || claims.Nonce != expectedNonce',
      );
      expect(kit.stacks.laravel.optionalSecuritySnippet).toContain(
        "logout+jwt",
      );
      expect(kit.stacks.golang.optionalSecuritySnippet).toContain("logout+jwt");
    });

    it("safely escapes quotes, backslashes, and dollar signs in availableRoles/defaultRole across Laravel, Next.js, and Golang snippets", () => {
      const trickyRole = `o'admin"\\role`;
      const dollarRole = `$role_admin`;
      const kit = generateIntegrationKit({
        appName: "Escaped App",
        appSlug: "escaped-app",
        issuerUrl: "https://sso.example.test",
        clientId: "client_esc",
        redirectUris: ["https://esc.example.test/cb"],
        availableRoles: [trickyRole, dollarRole],
        defaultRole: trickyRole,
        audience: "internal_only",
      });

      expect(kit.stacks.laravel.codeSnippet).toContain(`'o\\'admin"\\\\role'`);
      expect(kit.stacks.laravel.codeSnippet).toContain(
        `$allowedRoles = ['o\\'admin"\\\\role', '$role_admin'];`,
      );
      expect(kit.stacks.nextjs.codeSnippet).toContain(JSON.stringify(trickyRole));
      expect(kit.stacks.golang.codeSnippet).toContain(JSON.stringify(trickyRole));
    });
  });

  describe("Admin Apps API routes", () => {
    it("GET /api/admin/apps and GET /api/admin/apps/[id] never leak clientSecret", async () => {
      mockGetVerifiedSession.mockResolvedValue(makeSessionResult("super_admin"));
      const appRow = makePortalApp();
      mockDb.select
        .mockReturnValueOnce(makeSelectChain([appRow]))
        .mockReturnValueOnce(
          makeSelectChain([
            {
              clientId: appRow.oauthClientId,
              disabled: false,
              redirectUris: ["https://erp.example.test/cb"],
              postLogoutRedirectUris: null,
              backchannelLogoutUri: null,
            },
          ]),
        )
        .mockReturnValueOnce(makeSelectChain([]))
        .mockReturnValueOnce(makeSelectChain([]));

      const listRes = await getAppsRoute(
        jsonRequest(`${APP_URL}/api/admin/apps`, "GET"),
      );
      expect(listRes.status).toBe(200);
      const listBody = await listRes.text();
      expect(listBody).not.toContain("clientSecret");
      expect(listBody).not.toContain("client_secret");
      expect(listBody).not.toContain("oneTimeClientSecret");

      mockDb.select
        .mockReturnValueOnce(makeSelectChain([appRow]))
        .mockReturnValueOnce(
          makeSelectChain([
            {
              clientId: appRow.oauthClientId,
              userId: "sa-1",
              disabled: false,
              redirectUris: ["https://erp.example.test/cb"],
              postLogoutRedirectUris: null,
              backchannelLogoutUri: null,
              requirePKCE: true,
              skipConsent: true,
              enableEndSession: true,
              tokenEndpointAuthMethod: "client_secret_basic",
              applicationType: "web",
            },
          ]),
        )
        .mockReturnValueOnce(makeSelectChain([]))
        .mockReturnValueOnce(makeSelectChain([]));

      const detailRes = await getAppByIdRoute(
        jsonRequest(`${APP_URL}/api/admin/apps/${appRow.id}`, "GET"),
        { params: Promise.resolve({ id: appRow.id }) },
      );
      expect(detailRes.status).toBe(200);
      const detailBody = await detailRes.text();
      expect(detailBody).not.toContain("clientSecret");
      expect(detailBody).not.toContain('"client_secret"');
      expect(detailBody).not.toContain("oneTimeClientSecret");
    });

    it("POST /api/admin/apps blocks regular admin creating SSO app with 403", async () => {
      mockGetVerifiedSession.mockResolvedValue(makeSessionResult("admin"));

      const res = await postAppsRoute(
        jsonRequest(`${APP_URL}/api/admin/apps`, "POST", {
          name: "SSO App",
          slug: "sso-app",
          iconText: "SA",
          mode: "sso",
          audience: "internal_only",
          launchUrl: "https://app.example.test",
          redirectUris: ["https://app.example.test/cb"],
        }),
      );
      expect(res.status).toBe(403);
    });

    it("PATCH /api/admin/apps/[id] returns 409 with rolesInUse when removing assigned role", async () => {
      mockGetVerifiedSession.mockResolvedValue(makeSessionResult("super_admin"));
      const appRow = makePortalApp({
        availableRoles: ["admin", "viewer"],
        defaultRole: "viewer",
      });
      mockDb.select
        .mockReturnValueOnce(makeSelectChain([appRow]))
        .mockReturnValueOnce(makeSelectChain([]))
        .mockReturnValueOnce(makeSelectChain([{ role: "admin" }]))
        .mockReturnValueOnce(makeSelectChain([]));

      const res = await patchAppByIdRoute(
        jsonRequest(`${APP_URL}/api/admin/apps/${appRow.id}`, "PATCH", {
          availableRoles: ["viewer"],
          defaultRole: "viewer",
        }),
        { params: Promise.resolve({ id: appRow.id }) },
      );
      expect(res.status).toBe(409);
      const json = (await res.json()) as { code?: string; rolesInUse?: string[] };
      expect(json.code).toBe("ROLE_IN_USE");
      expect(json.rolesInUse).toEqual(["admin"]);
    });

    it("POST /api/admin/apps/[id]/rotate-secret blocks regular admin with 403", async () => {
      mockGetVerifiedSession.mockResolvedValue(makeSessionResult("admin"));

      const res = await rotateSecretRoute(
        jsonRequest(`${APP_URL}/api/admin/apps/app-1/rotate-secret`, "POST"),
        { params: Promise.resolve({ id: "app-1" }) },
      );
      expect(res.status).toBe(403);
    });
  });
});
