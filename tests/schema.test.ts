import { getAuthTables } from "@better-auth/core/db";
import { oauthProvider } from "@better-auth/oauth-provider";
import { passkey } from "@better-auth/passkey";
import { emailOTP } from "better-auth/plugins/email-otp";
import { jwt } from "better-auth/plugins/jwt";
import { magicLink } from "better-auth/plugins/magic-link";
import { twoFactor } from "better-auth/plugins/two-factor";
import { getTableColumns, getTableName } from "drizzle-orm";
import { describe, expect, it } from "vitest";
import * as schema from "@/db/schema";

describe("Drizzle schema", () => {
  it("defines user extensions and session extensions for mandatory MFA", () => {
    const userColumns = getTableColumns(schema.user);
    expect(getTableName(schema.user)).toBe("user");
    expect(userColumns.userType).toBeDefined();
    expect(userColumns.systemRole).toBeDefined();
    expect(userColumns.status).toBeDefined();
    expect(userColumns.twoFactorEnabled).toBeDefined();

    const sessionColumns = getTableColumns(schema.session);
    expect(getTableName(schema.session)).toBe("session");
    expect(sessionColumns.mfaVerifiedAt).toBeDefined();
    expect(sessionColumns.authMethod).toBeDefined();
  });

  it("defines Better Auth plugin tables (twoFactor, passkey, jwks, oauth*, rateLimit)", () => {
    expect(schema.account).toBeDefined();
    expect(schema.verification).toBeDefined();
    expect(schema.twoFactor).toBeDefined();
    expect(schema.passkey).toBeDefined();
    expect(schema.jwks).toBeDefined();
    expect(schema.oauthClient).toBeDefined();
    expect(schema.oauthAccessToken).toBeDefined();
    expect(schema.oauthRefreshToken).toBeDefined();
    expect(schema.oauthConsent).toBeDefined();
    expect(schema.rateLimit).toBeDefined();

    expect(getTableName(schema.rateLimit)).toBe("rate_limits");
  });

  it("defines portal_apps with audience, mode, allowOfflineAccess, availableRoles, defaultRole, status and no per-app TTL column", () => {
    const cols = getTableColumns(schema.portalApps);
    const colKeys = Object.keys(cols);
    const colNames = Object.values(cols).map((c) => c.name);

    expect(getTableName(schema.portalApps)).toBe("portal_apps");
    expect(cols.audience).toBeDefined();
    expect(cols.mode).toBeDefined();
    expect(cols.allowOfflineAccess).toBeDefined();
    expect(cols.availableRoles).toBeDefined();
    expect(cols.defaultRole).toBeDefined();
    expect(cols.status).toBeDefined();
    expect(cols.oauthClientId).toBeDefined();

    expect(colKeys.some((k) => /ttl|expires|tokenLifetime/i.test(k))).toBe(false);
    expect(colNames.some((n) => /ttl|expires|token_lifetime/i.test(n))).toBe(false);
  });

  it("defines groups, app_user_assignments, app_group_assignments, session_app_grants, user_invites, and audit_logs", () => {
    const groupCols = getTableColumns(schema.groups);
    expect(getTableName(schema.groups)).toBe("groups");
    expect(groupCols.groupType).toBeDefined();

    expect(getTableName(schema.groupMembers)).toBe("group_members");

    const userAssignCols = getTableColumns(schema.appUserAssignments);
    expect(getTableName(schema.appUserAssignments)).toBe("app_user_assignments");
    expect(userAssignCols.accessEffect).toBeDefined();
    expect(userAssignCols.role.notNull).toBe(false);
    expect(userAssignCols.accessEffect.default).toBe("allow");

    const groupAssignCols = getTableColumns(schema.appGroupAssignments);
    expect(getTableName(schema.appGroupAssignments)).toBe("app_group_assignments");
    expect(groupAssignCols.role).toBeDefined();

    const grantCols = getTableColumns(schema.sessionAppGrants);
    expect(getTableName(schema.sessionAppGrants)).toBe("session_app_grants");
    expect(grantCols.sessionId).toBeDefined();
    expect(grantCols.userId).toBeDefined();
    expect(grantCols.appId).toBeDefined();
    expect(grantCols.oauthClientId).toBeDefined();

    const inviteCols = getTableColumns(schema.userInvites);
    expect(getTableName(schema.userInvites)).toBe("user_invites");
    expect(inviteCols.tokenHash).toBeDefined();
    expect(inviteCols.presetGroupIds).toBeDefined();
    expect(inviteCols.presetAppRoles).toBeDefined();

    const auditCols = getTableColumns(schema.auditLogs);
    expect(getTableName(schema.auditLogs)).toBe("audit_logs");
    expect(auditCols.eventType).toBeDefined();
    expect(auditCols.actorUserId).toBeDefined();
    expect(auditCols.targetUserId).toBeDefined();
    expect(auditCols.appId).toBeDefined();
    expect(auditCols.outcome).toBeDefined();
    expect(auditCols.metadata).toBeDefined();
    expect(auditCols.createdAt).toBeDefined();
  });

  it("exports typed domain enum value constants matching the spec", () => {
    expect(schema.USER_TYPES).toEqual(["internal", "external"]);
    expect(schema.SYSTEM_ROLES).toEqual(["super_admin", "admin", "user"]);
    expect(schema.USER_STATUSES).toEqual(["invited", "active", "suspended"]);
    expect(schema.APP_MODES).toEqual(["sso", "bookmark"]);
    expect(schema.APP_AUDIENCES).toEqual(["internal_only", "external_allowed"]);
    expect(schema.APP_STATUSES).toEqual(["active", "maintenance", "archived"]);
    expect(schema.GROUP_TYPES).toEqual(["internal", "external"]);
    expect(schema.ACCESS_EFFECTS).toEqual(["allow", "deny"]);
    expect(schema.AUDIT_OUTCOMES).toEqual(["success", "denied", "failed"]);
  });

  it("matches Better Auth 1.7.32 getAuthTables models and columns 1:1", () => {
    const tables = getAuthTables({
      rateLimit: { enabled: true, storage: "database", modelName: "rateLimit" },
      user: {
        additionalFields: {
          userType: { type: "string", required: true, defaultValue: "internal" },
          systemRole: { type: "string", required: true, defaultValue: "user" },
          status: { type: "string", required: true, defaultValue: "invited" },
        },
      },
      session: {
        additionalFields: {
          mfaVerifiedAt: { type: "date", required: false },
          authMethod: { type: "string", required: false },
        },
      },
      plugins: [
        twoFactor(),
        jwt(),
        magicLink({ sendMagicLink: async () => {} }),
        emailOTP({ sendVerificationOTP: async () => {} }),
        passkey({ rpID: "localhost", rpName: "SSO Oki" }),
        oauthProvider({ loginPage: "/login", consentPage: "/access-denied" }),
      ],
    });

    const schemaRecord = schema as Record<string, unknown>;
    const problems: string[] = [];

    for (const [modelKey, tableDef] of Object.entries(tables)) {
      const drizzleTable = schemaRecord[modelKey];
      if (!drizzleTable || typeof drizzleTable !== "object") {
        problems.push(`MISSING TABLE EXPORT: ${modelKey}`);
        continue;
      }
      const columns = getTableColumns(
        drizzleTable as Parameters<typeof getTableColumns>[0],
      );
      for (const fieldKey of Object.keys(tableDef.fields)) {
        if (!(fieldKey in columns)) {
          problems.push(`MISSING COLUMN: ${modelKey}.${fieldKey}`);
        }
      }
    }

    expect(problems).toEqual([]);
  });
});
