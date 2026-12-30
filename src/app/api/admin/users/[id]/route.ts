import { and, eq, inArray, sql } from "drizzle-orm";
import type { NextRequest } from "next/server";
import { z } from "zod";
import { db } from "@/db";
import {
  appGroupAssignments,
  appUserAssignments,
  groupMembers,
  groups,
  portalApps,
  sessionAppGrants,
  SYSTEM_ROLES,
  twoFactor,
  USER_TYPES,
  user,
} from "@/db/schema";
import {
  assertAdminMutationPrivilege,
  assertAudienceConstraint,
} from "@/lib/access/policy";
import { noStoreJson, readJsonBody } from "@/lib/account/api-guard";
import { getAdminUserDetail } from "@/lib/admin/queries";
import { getRequestMeta, writeAuditLog } from "@/lib/audit";
import {
  handleAdminRouteError,
  requireAdminApi,
  runAppRevocations,
} from "@/lib/auth/admin-guard";
import {
  revokeUserAppAccess,
  revokeUserCompletely,
} from "@/lib/auth/revocation";

export const dynamic = "force-dynamic";

const userActionSchema = z.object({
  action: z.enum(["suspend", "reactivate", "revoke_sessions", "reset_2fa"]),
});

const userEditSchema = z
  .object({
    name: z
      .string()
      .trim()
      .min(1, "Nama lengkap wajib diisi.")
      .max(120, "Nama lengkap maksimal 120 karakter.")
      .optional(),
    userType: z.enum(USER_TYPES).optional(),
    systemRole: z.enum(SYSTEM_ROLES).optional(),
  })
  .refine(
    (data) =>
      data.name !== undefined ||
      data.userType !== undefined ||
      data.systemRole !== undefined,
    { message: "Tidak ada perubahan yang dikirim." },
  );

const patchUserSchema = z.union([userActionSchema, userEditSchema]);

interface RouteContext {
  params: Promise<{ id: string }>;
}

const LAST_SUPER_ADMIN_ERROR = {
  error:
    "Tidak dapat menangguhkan atau menurunkan peran Super Admin aktif terakhir.",
  code: "LAST_SUPER_ADMIN",
};

class LastSuperAdminError extends Error {
  constructor() {
    super("Last active super_admin cannot be suspended or demoted");
    this.name = "LastSuperAdminError";
  }
}

export async function GET(request: NextRequest, context: RouteContext) {
  try {
    const actor = await requireAdminApi(request, "admin");
    const { id } = await context.params;
    const targetId = id.trim();
    if (!targetId || targetId.length > 128) {
      return noStoreJson({ error: "ID pengguna tidak valid." }, 400);
    }

    const detail = await getAdminUserDetail(targetId);
    if (!detail) {
      return noStoreJson({ error: "Pengguna tidak ditemukan." }, 404);
    }

    const canManage =
      actor.user.systemRole === "super_admin" ||
      detail.user.systemRole === "user";

    return noStoreJson({ ...detail, canManage });
  } catch (err) {
    return handleAdminRouteError(err, "admin-user-detail-get");
  }
}

export async function PATCH(request: NextRequest, context: RouteContext) {
  try {
    const actor = await requireAdminApi(request, "admin");
    const { id } = await context.params;
    const targetId = id.trim();
    if (!targetId || targetId.length > 128) {
      return noStoreJson({ error: "ID pengguna tidak valid." }, 400);
    }

    const bodyResult = await readJsonBody(request);
    if (!bodyResult.ok) {
      return bodyResult.response;
    }

    const parsed = patchUserSchema.safeParse(bodyResult.data);
    if (!parsed.success) {
      return noStoreJson(
        { error: parsed.error.issues[0]?.message ?? "Data tidak valid." },
        400,
      );
    }

    const [target] = await db
      .select({
        id: user.id,
        name: user.name,
        email: user.email,
        userType: user.userType,
        systemRole: user.systemRole,
        status: user.status,
        twoFactorEnabled: user.twoFactorEnabled,
      })
      .from(user)
      .where(eq(user.id, targetId))
      .limit(1);

    if (!target) {
      return noStoreJson({ error: "Pengguna tidak ditemukan." }, 404);
    }

    const reqMeta = getRequestMeta(request.headers);

    if ("action" in parsed.data) {
      const { action } = parsed.data;

      if (action === "suspend") {
        assertAdminMutationPrivilege({
          actorUserId: actor.user.id,
          actorSystemRole: actor.user.systemRole,
          action: "suspend_user",
          targetUserId: target.id,
          targetCurrentSystemRole: target.systemRole,
        });

        let updated;
        try {
          updated = await db.transaction(async (tx) => {
            if (
              target.systemRole === "super_admin" &&
              target.status === "active"
            ) {
              if (typeof tx.execute === "function") {
                await tx.execute(
                  sql`select pg_advisory_xact_lock(hashtext('sso_oki:super_admin_guard'))`,
                );
              }
              const activeSuperAdmins = await tx
                .select({ id: user.id })
                .from(user)
                .where(
                  and(
                    eq(user.systemRole, "super_admin"),
                    eq(user.status, "active"),
                  ),
                );
              if (activeSuperAdmins.length <= 1) {
                throw new LastSuperAdminError();
              }
            }

            const [row] = await tx
              .update(user)
              .set({ status: "suspended", updatedAt: new Date() })
              .where(eq(user.id, target.id))
              .returning({
                id: user.id,
                name: user.name,
                email: user.email,
                userType: user.userType,
                systemRole: user.systemRole,
                status: user.status,
                twoFactorEnabled: user.twoFactorEnabled,
              });
            return row;
          });
        } catch (err) {
          if (err instanceof LastSuperAdminError) {
            return noStoreJson(LAST_SUPER_ADMIN_ERROR, 409);
          }
          throw err;
        }

        const revocation = await revokeUserCompletely({
          userId: target.id,
          actorUserId: actor.user.id,
          reason: "admin_suspended",
          reqMeta,
        });

        await writeAuditLog({
          eventType: "admin.user.suspended",
          actorUserId: actor.user.id,
          targetUserId: target.id,
          ipAddress: reqMeta.ipAddress,
          userAgent: reqMeta.userAgent,
          outcome: "success",
          metadata: {
            revokedSessions: revocation.revokedSessions,
            revokedTokens: revocation.revokedTokens,
          },
        });

        return noStoreJson({
          ok: true,
          user: updated
            ? { ...updated, twoFactorEnabled: updated.twoFactorEnabled === true }
            : null,
          ...revocation,
        });
      }

      if (action === "reactivate") {
        assertAdminMutationPrivilege({
          actorUserId: actor.user.id,
          actorSystemRole: actor.user.systemRole,
          action: "manage_user",
          targetUserId: target.id,
          targetCurrentSystemRole: target.systemRole,
        });

        const [updated] = await db
          .update(user)
          .set({ status: "active", updatedAt: new Date() })
          .where(eq(user.id, target.id))
          .returning({
            id: user.id,
            name: user.name,
            email: user.email,
            userType: user.userType,
            systemRole: user.systemRole,
            status: user.status,
            twoFactorEnabled: user.twoFactorEnabled,
          });

        await writeAuditLog({
          eventType: "admin.user.reactivated",
          actorUserId: actor.user.id,
          targetUserId: target.id,
          ipAddress: reqMeta.ipAddress,
          userAgent: reqMeta.userAgent,
          outcome: "success",
          metadata: { prevStatus: target.status },
        });

        return noStoreJson({
          ok: true,
          user: updated
            ? { ...updated, twoFactorEnabled: updated.twoFactorEnabled === true }
            : null,
        });
      }

      if (action === "revoke_sessions") {
        assertAdminMutationPrivilege({
          actorUserId: actor.user.id,
          actorSystemRole: actor.user.systemRole,
          action: "suspend_user",
          targetUserId: target.id,
          targetCurrentSystemRole: target.systemRole,
        });

        const revocation = await revokeUserCompletely({
          userId: target.id,
          actorUserId: actor.user.id,
          reason: "admin_revoke_sessions",
          reqMeta,
        });

        await writeAuditLog({
          eventType: "admin.user.sessions_revoked",
          actorUserId: actor.user.id,
          targetUserId: target.id,
          ipAddress: reqMeta.ipAddress,
          userAgent: reqMeta.userAgent,
          outcome: "success",
          metadata: {
            revokedSessions: revocation.revokedSessions,
            revokedTokens: revocation.revokedTokens,
          },
        });

        return noStoreJson({ ok: true, ...revocation });
      }

      // action === "reset_2fa"
      assertAdminMutationPrivilege({
        actorUserId: actor.user.id,
        actorSystemRole: actor.user.systemRole,
        action: "reset_mfa",
        targetUserId: target.id,
        targetCurrentSystemRole: target.systemRole,
      });

      const updated = await db.transaction(async (tx) => {
        await tx.delete(twoFactor).where(eq(twoFactor.userId, target.id));
        const [row] = await tx
          .update(user)
          .set({ twoFactorEnabled: false, updatedAt: new Date() })
          .where(eq(user.id, target.id))
          .returning({
            id: user.id,
            name: user.name,
            email: user.email,
            userType: user.userType,
            systemRole: user.systemRole,
            status: user.status,
            twoFactorEnabled: user.twoFactorEnabled,
          });
        return row;
      });

      const revocation = await revokeUserCompletely({
        userId: target.id,
        actorUserId: actor.user.id,
        reason: "admin_reset_2fa",
        reqMeta,
      });

      await writeAuditLog({
        eventType: "auth.mfa.reset",
        actorUserId: actor.user.id,
        targetUserId: target.id,
        ipAddress: reqMeta.ipAddress,
        userAgent: reqMeta.userAgent,
        outcome: "success",
        metadata: {
          revokedSessions: revocation.revokedSessions,
          revokedTokens: revocation.revokedTokens,
        },
      });

      return noStoreJson({
        ok: true,
        user: updated
          ? { ...updated, twoFactorEnabled: false }
          : null,
        ...revocation,
      });
    }

    // Profile / userType / systemRole edit
    const nextName = parsed.data.name ?? target.name;
    const nextUserType = parsed.data.userType ?? target.userType;
    const nextSystemRole = parsed.data.systemRole ?? target.systemRole;

    assertAdminMutationPrivilege({
      actorUserId: actor.user.id,
      actorSystemRole: actor.user.systemRole,
      action: "manage_user",
      targetUserId: target.id,
      targetCurrentSystemRole: target.systemRole,
      targetNewSystemRole: parsed.data.systemRole,
    });

    if (
      parsed.data.systemRole !== undefined &&
      parsed.data.systemRole !== target.systemRole
    ) {
      assertAdminMutationPrivilege({
        actorUserId: actor.user.id,
        actorSystemRole: actor.user.systemRole,
        action: "change_system_role",
        targetUserId: target.id,
        targetCurrentSystemRole: target.systemRole,
        targetNewSystemRole: parsed.data.systemRole,
      });
    }

    assertAudienceConstraint({
      userType: nextUserType,
      systemRole: nextSystemRole,
    });

    const switchingToExternal =
      target.userType === "internal" && nextUserType === "external";

    let affectedInternalAppIds: string[] = [];
    let updated;

    try {
      updated = await db.transaction(async (tx) => {
        if (
          target.systemRole === "super_admin" &&
          target.status === "active" &&
          nextSystemRole !== "super_admin"
        ) {
          if (typeof tx.execute === "function") {
            await tx.execute(
              sql`select pg_advisory_xact_lock(hashtext('sso_oki:super_admin_guard'))`,
            );
          }
          const activeSuperAdmins = await tx
            .select({ id: user.id })
            .from(user)
            .where(
              and(
                eq(user.systemRole, "super_admin"),
                eq(user.status, "active"),
              ),
            );
          if (activeSuperAdmins.length <= 1) {
            throw new LastSuperAdminError();
          }
        }

        if (switchingToExternal) {
          const affectedAppIdSet = new Set<string>();

          const internalGroups = await tx
            .select({ id: groups.id })
            .from(groupMembers)
            .innerJoin(groups, eq(groupMembers.groupId, groups.id))
            .where(
              and(
                eq(groupMembers.userId, target.id),
                eq(groups.groupType, "internal"),
              ),
            );

          if (internalGroups.length > 0) {
            const internalGroupIds = internalGroups.map((g) => g.id);
            const removedGroupApps = await tx
              .select({ appId: appGroupAssignments.appId })
              .from(appGroupAssignments)
              .where(inArray(appGroupAssignments.groupId, internalGroupIds));
            for (const row of removedGroupApps) {
              affectedAppIdSet.add(row.appId);
            }

            await tx.delete(groupMembers).where(
              and(
                eq(groupMembers.userId, target.id),
                inArray(groupMembers.groupId, internalGroupIds),
              ),
            );
          }

          const internalApps = await tx
            .select({ id: portalApps.id })
            .from(portalApps)
            .where(eq(portalApps.audience, "internal_only"));

          const internalOnlyAppIds = internalApps.map((app) => app.id);

          if (internalOnlyAppIds.length > 0) {
            const [directInternalRows, grantedInternalRows] = await Promise.all([
              tx
                .select({ appId: appUserAssignments.appId })
                .from(appUserAssignments)
                .where(
                  and(
                    eq(appUserAssignments.userId, target.id),
                    inArray(appUserAssignments.appId, internalOnlyAppIds),
                  ),
                ),
              tx
                .select({ appId: sessionAppGrants.appId })
                .from(sessionAppGrants)
                .where(
                  and(
                    eq(sessionAppGrants.userId, target.id),
                    inArray(sessionAppGrants.appId, internalOnlyAppIds),
                  ),
                ),
            ]);

            for (const row of directInternalRows) {
              affectedAppIdSet.add(row.appId);
            }
            for (const row of grantedInternalRows) {
              affectedAppIdSet.add(row.appId);
            }

            await tx.delete(appUserAssignments).where(
              and(
                eq(appUserAssignments.userId, target.id),
                inArray(appUserAssignments.appId, internalOnlyAppIds),
              ),
            );
          }

          affectedInternalAppIds = Array.from(affectedAppIdSet);
        }

        const [row] = await tx
          .update(user)
          .set({
            name: nextName,
            userType: nextUserType,
            systemRole: nextSystemRole,
            updatedAt: new Date(),
          })
          .where(eq(user.id, target.id))
          .returning({
            id: user.id,
            name: user.name,
            email: user.email,
            userType: user.userType,
            systemRole: user.systemRole,
            status: user.status,
            twoFactorEnabled: user.twoFactorEnabled,
          });
        return row;
      });
    } catch (err) {
      if (err instanceof LastSuperAdminError) {
        return noStoreJson(LAST_SUPER_ADMIN_ERROR, 409);
      }
      throw err;
    }

    let revocationResult = {
      succeeded: [] as string[],
      failedCount: 0,
    };
    if (switchingToExternal && affectedInternalAppIds.length > 0) {
      revocationResult = await runAppRevocations(
        affectedInternalAppIds,
        (appId) =>
          revokeUserAppAccess({
            userId: target.id,
            appId,
            actorUserId: actor.user.id,
            reason: "user_converted_to_external",
            reqMeta,
          }),
        "admin-user-convert-external",
      );
    }

    await writeAuditLog({
      eventType: "admin.user.updated",
      actorUserId: actor.user.id,
      targetUserId: target.id,
      ipAddress: reqMeta.ipAddress,
      userAgent: reqMeta.userAgent,
      outcome: "success",
      metadata: {
        prevName: target.name,
        nextName,
        prevUserType: target.userType,
        nextUserType,
        prevSystemRole: target.systemRole,
        nextSystemRole,
        ...(switchingToExternal
          ? { revokedInternalAppCount: revocationResult.succeeded.length }
          : {}),
        ...(revocationResult.failedCount > 0
          ? { failedRevocationCount: revocationResult.failedCount }
          : {}),
      },
    });

    return noStoreJson({
      ok: true,
      user: updated
        ? { ...updated, twoFactorEnabled: updated.twoFactorEnabled === true }
        : null,
      ...(revocationResult.failedCount > 0
        ? { failedRevocationCount: revocationResult.failedCount }
        : {}),
    });
  } catch (err) {
    return handleAdminRouteError(err, "admin-user-detail-patch");
  }
}
