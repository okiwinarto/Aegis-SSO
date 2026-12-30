import crypto from "node:crypto";
import { and, eq } from "drizzle-orm";
import type { NextRequest } from "next/server";
import { z } from "zod";
import { db } from "@/db";
import {
  ACCESS_EFFECTS,
  appGroupAssignments,
  appUserAssignments,
  groupMembers,
  groups,
  portalApps,
  user,
} from "@/db/schema";
import {
  assertAdminMutationPrivilege,
  assertAudienceConstraint,
  resolveEffectiveAppAccess,
} from "@/lib/access/policy";
import { isRoleDowngrade } from "@/lib/access/role-change";
import { noStoreJson, readJsonBody } from "@/lib/account/api-guard";
import { getRequestMeta, writeAuditLog } from "@/lib/audit";
import {
  handleAdminRouteError,
  requireAdminApi,
  runAppRevocations,
} from "@/lib/auth/admin-guard";
import { revokeUserAppAccess } from "@/lib/auth/revocation";

export const dynamic = "force-dynamic";

const upsertUserAccessSchema = z.object({
  targetType: z.literal("user"),
  appId: z.string().trim().min(1, "Aplikasi wajib dipilih.").max(128),
  userId: z.string().trim().min(1, "Pengguna wajib dipilih.").max(128),
  accessEffect: z.enum(ACCESS_EFFECTS),
  role: z.string().trim().min(1).max(64).optional().nullable(),
});

const upsertGroupAccessSchema = z.object({
  targetType: z.literal("group"),
  appId: z.string().trim().min(1, "Aplikasi wajib dipilih.").max(128),
  groupId: z.string().trim().min(1, "Grup wajib dipilih.").max(128),
  role: z.string().trim().min(1, "Peran aplikasi wajib dipilih.").max(64),
});

const upsertAccessSchema = z.discriminatedUnion("targetType", [
  upsertUserAccessSchema,
  upsertGroupAccessSchema,
]);

const deleteUserAccessSchema = z.object({
  targetType: z.literal("user"),
  appId: z.string().trim().min(1, "Aplikasi wajib dipilih.").max(128),
  userId: z.string().trim().min(1, "Pengguna wajib dipilih.").max(128),
});

const deleteGroupAccessSchema = z.object({
  targetType: z.literal("group"),
  appId: z.string().trim().min(1, "Aplikasi wajib dipilih.").max(128),
  groupId: z.string().trim().min(1, "Grup wajib dipilih.").max(128),
});

const deleteAccessSchema = z.discriminatedUnion("targetType", [
  deleteUserAccessSchema,
  deleteGroupAccessSchema,
]);

export async function POST(request: NextRequest) {
  try {
    const actor = await requireAdminApi(request, "admin");

    const bodyResult = await readJsonBody(request);
    if (!bodyResult.ok) {
      return bodyResult.response;
    }

    const parsed = upsertAccessSchema.safeParse(bodyResult.data);
    if (!parsed.success) {
      return noStoreJson(
        { error: parsed.error.issues[0]?.message ?? "Data akses tidak valid." },
        400,
      );
    }

    const [app] = await db
      .select({
        id: portalApps.id,
        audience: portalApps.audience,
        status: portalApps.status,
        availableRoles: portalApps.availableRoles,
        defaultRole: portalApps.defaultRole,
      })
      .from(portalApps)
      .where(eq(portalApps.id, parsed.data.appId))
      .limit(1);

    if (!app) {
      return noStoreJson({ error: "Aplikasi tidak ditemukan." }, 404);
    }

    if (app.status === "archived") {
      return noStoreJson(
        {
          error: "Aplikasi yang diarsipkan tidak dapat diubah penetapan aksesnya.",
          code: "APP_ARCHIVED",
        },
        400,
      );
    }

    const reqMeta = getRequestMeta(request.headers);

    if (parsed.data.targetType === "user") {
      const [targetUser] = await db
        .select({
          id: user.id,
          userType: user.userType,
          systemRole: user.systemRole,
          status: user.status,
        })
        .from(user)
        .where(eq(user.id, parsed.data.userId))
        .limit(1);

      if (!targetUser) {
        return noStoreJson({ error: "Pengguna tidak ditemukan." }, 404);
      }

      assertAdminMutationPrivilege({
        actorUserId: actor.user.id,
        actorSystemRole: actor.user.systemRole,
        action: "assign_app_access",
        targetUserId: targetUser.id,
        targetCurrentSystemRole: targetUser.systemRole,
      });

      const isDeny = parsed.data.accessEffect === "deny";
      let storedRole: string | null = null;

      if (!isDeny) {
        assertAudienceConstraint({
          userType: targetUser.userType,
          appAudience: app.audience,
        });

        const candidateRole = parsed.data.role ?? app.defaultRole;
        if (!app.availableRoles.includes(candidateRole)) {
          return noStoreJson(
            {
              error: "Peran yang dipilih tidak tersedia pada aplikasi ini.",
              code: "INVALID_APP_ROLE",
            },
            400,
          );
        }
        storedRole = candidateRole;
      }

      const [prevDirectRows, groupAssignRows] = await Promise.all([
        db
          .select({
            id: appUserAssignments.id,
            accessEffect: appUserAssignments.accessEffect,
            role: appUserAssignments.role,
          })
          .from(appUserAssignments)
          .where(
            and(
              eq(appUserAssignments.appId, app.id),
              eq(appUserAssignments.userId, targetUser.id),
            ),
          )
          .limit(1),
        db
          .select({
            role: appGroupAssignments.role,
            groupType: groups.groupType,
          })
          .from(groupMembers)
          .innerJoin(groups, eq(groupMembers.groupId, groups.id))
          .innerJoin(
            appGroupAssignments,
            and(
              eq(appGroupAssignments.groupId, groups.id),
              eq(appGroupAssignments.appId, app.id),
            ),
          )
          .where(eq(groupMembers.userId, targetUser.id)),
      ]);

      const prevDirect = prevDirectRows[0] ?? null;
      const eligibleGroupAssignments = (
        targetUser.userType === "external"
          ? groupAssignRows.filter((row) => row.groupType === "external")
          : groupAssignRows
      ).map((row) => ({ role: row.role }));

      const prevEffective = resolveEffectiveAppAccess({
        user: targetUser,
        app: { ...app, status: "active" },
        directAssignment: prevDirect
          ? { accessEffect: prevDirect.accessEffect, role: prevDirect.role }
          : null,
        groupAssignments: eligibleGroupAssignments,
      });
      const prevRole = prevEffective.allowed ? prevEffective.role : null;

      const [saved] = await db
        .insert(appUserAssignments)
        .values({
          id: crypto.randomUUID(),
          appId: app.id,
          userId: targetUser.id,
          accessEffect: parsed.data.accessEffect,
          role: storedRole,
          assignedBy: actor.user.id,
        })
        .onConflictDoUpdate({
          target: [appUserAssignments.appId, appUserAssignments.userId],
          set: {
            accessEffect: parsed.data.accessEffect,
            role: storedRole,
            assignedBy: actor.user.id,
            updatedAt: new Date(),
          },
        })
        .returning();

      const shouldRevoke =
        isDeny || isRoleDowngrade(app.availableRoles, prevRole, storedRole);

      let revocation = null;
      if (shouldRevoke) {
        revocation = await revokeUserAppAccess({
          userId: targetUser.id,
          appId: app.id,
          actorUserId: actor.user.id,
          reason: isDeny ? "explicit_deny" : "app_role_downgraded",
          reqMeta,
        });
      }

      await writeAuditLog({
        eventType: "admin.access.user_updated",
        actorUserId: actor.user.id,
        targetUserId: targetUser.id,
        appId: app.id,
        ipAddress: reqMeta.ipAddress,
        userAgent: reqMeta.userAgent,
        outcome: "success",
        metadata: {
          accessEffect: parsed.data.accessEffect,
          prevRole,
          nextRole: storedRole,
          revoked: shouldRevoke,
        },
      });

      return noStoreJson({
        ok: true,
        assignment: saved,
        revoked: shouldRevoke,
        revocation,
      });
    }

    // targetType === "group"
    const [group] = await db
      .select({
        id: groups.id,
        slug: groups.slug,
        name: groups.name,
        groupType: groups.groupType,
      })
      .from(groups)
      .where(eq(groups.id, parsed.data.groupId))
      .limit(1);

    if (!group) {
      return noStoreJson({ error: "Grup tidak ditemukan." }, 404);
    }

    assertAdminMutationPrivilege({
      actorUserId: actor.user.id,
      actorSystemRole: actor.user.systemRole,
      action: "assign_group_access",
    });

    const memberRows = await db
      .select({
        userId: groupMembers.userId,
        systemRole: user.systemRole,
      })
      .from(groupMembers)
      .innerJoin(user, eq(groupMembers.userId, user.id))
      .where(eq(groupMembers.groupId, group.id));

    if (actor.user.systemRole === "admin") {
      const hasPrivilegedMember = memberRows.some(
        (row) => row.systemRole !== "user" || row.userId === actor.user.id,
      );
      if (hasPrivilegedMember) {
        return noStoreJson(
          {
            error:
              "Grup ini memiliki anggota Admin/Super Admin. Hanya Super Admin yang dapat mengubah akses aplikasi grup ini.",
            code: "SUPER_ADMIN_REQUIRED",
          },
          403,
        );
      }
    }

    assertAudienceConstraint({
      groupType: group.groupType,
      appAudience: app.audience,
    });

    if (!app.availableRoles.includes(parsed.data.role)) {
      return noStoreJson(
        {
          error: "Peran yang dipilih tidak tersedia pada aplikasi ini.",
          code: "INVALID_APP_ROLE",
        },
        400,
      );
    }

    const [prevGroupRow] = await db
      .select({ id: appGroupAssignments.id, role: appGroupAssignments.role })
      .from(appGroupAssignments)
      .where(
        and(
          eq(appGroupAssignments.appId, app.id),
          eq(appGroupAssignments.groupId, group.id),
        ),
      )
      .limit(1);

    const [saved] = await db
      .insert(appGroupAssignments)
      .values({
        id: crypto.randomUUID(),
        appId: app.id,
        groupId: group.id,
        role: parsed.data.role,
        assignedBy: actor.user.id,
      })
      .onConflictDoUpdate({
        target: [appGroupAssignments.appId, appGroupAssignments.groupId],
        set: {
          role: parsed.data.role,
          assignedBy: actor.user.id,
          updatedAt: new Date(),
        },
      })
      .returning();

    const downgraded =
      Boolean(prevGroupRow) &&
      isRoleDowngrade(app.availableRoles, prevGroupRow!.role, parsed.data.role);

    const revokedUsers: string[] = [];
    let failedRevocationCount = 0;
    if (downgraded) {
      const uniqueUserIds = [...new Set(memberRows.map((m) => m.userId))];
      if (uniqueUserIds.length > 0) {
        const directOverrides = await db
          .select({ userId: appUserAssignments.userId })
          .from(appUserAssignments)
          .where(eq(appUserAssignments.appId, app.id));
        const overriddenIds = new Set(directOverrides.map((d) => d.userId));
        const affectedUserIds = uniqueUserIds.filter(
          (uid) => !overriddenIds.has(uid),
        );

        const revocations = await runAppRevocations(
          affectedUserIds,
          (userId) =>
            revokeUserAppAccess({
              userId,
              appId: app.id,
              actorUserId: actor.user.id,
              reason: "group_role_downgraded",
              reqMeta,
            }),
          "admin-access-group-downgraded",
        );
        revokedUsers.push(...revocations.succeeded);
        failedRevocationCount = revocations.failedCount;
      }
    }

    await writeAuditLog({
      eventType: "admin.access.group_updated",
      actorUserId: actor.user.id,
      appId: app.id,
      ipAddress: reqMeta.ipAddress,
      userAgent: reqMeta.userAgent,
      outcome: "success",
      metadata: {
        groupId: group.id,
        slug: group.slug,
        prevRole: prevGroupRow?.role ?? null,
        nextRole: parsed.data.role,
        downgraded,
        revokedUserCount: revokedUsers.length,
        ...(failedRevocationCount > 0 ? { failedRevocationCount } : {}),
      },
    });

    return noStoreJson({
      ok: true,
      assignment: saved,
      revokedUsers,
      ...(failedRevocationCount > 0 ? { failedRevocationCount } : {}),
    });
  } catch (err) {
    return handleAdminRouteError(err, "admin-access-post");
  }
}

export async function DELETE(request: NextRequest) {
  try {
    const actor = await requireAdminApi(request, "admin");

    const bodyResult = await readJsonBody(request);
    if (!bodyResult.ok) {
      return bodyResult.response;
    }

    const parsed = deleteAccessSchema.safeParse(bodyResult.data);
    if (!parsed.success) {
      return noStoreJson(
        { error: parsed.error.issues[0]?.message ?? "Data akses tidak valid." },
        400,
      );
    }

    const [app] = await db
      .select({
        id: portalApps.id,
        audience: portalApps.audience,
        status: portalApps.status,
      })
      .from(portalApps)
      .where(eq(portalApps.id, parsed.data.appId))
      .limit(1);

    if (!app) {
      return noStoreJson({ error: "Aplikasi tidak ditemukan." }, 404);
    }

    const reqMeta = getRequestMeta(request.headers);

    if (parsed.data.targetType === "user") {
      const [targetUser] = await db
        .select({
          id: user.id,
          userType: user.userType,
          systemRole: user.systemRole,
          status: user.status,
        })
        .from(user)
        .where(eq(user.id, parsed.data.userId))
        .limit(1);

      if (!targetUser) {
        return noStoreJson({ error: "Pengguna tidak ditemukan." }, 404);
      }

      assertAdminMutationPrivilege({
        actorUserId: actor.user.id,
        actorSystemRole: actor.user.systemRole,
        action: "assign_app_access",
        targetUserId: targetUser.id,
        targetCurrentSystemRole: targetUser.systemRole,
      });

      const deletedRows = await db
        .delete(appUserAssignments)
        .where(
          and(
            eq(appUserAssignments.appId, app.id),
            eq(appUserAssignments.userId, targetUser.id),
          ),
        )
        .returning();

      const deleted = deletedRows[0] ?? null;
      let revocation = null;
      if (deleted && deleted.accessEffect === "allow") {
        revocation = await revokeUserAppAccess({
          userId: targetUser.id,
          appId: app.id,
          actorUserId: actor.user.id,
          reason: "direct_assignment_removed",
          reqMeta,
        });
      }

      await writeAuditLog({
        eventType: "admin.access.user_removed",
        actorUserId: actor.user.id,
        targetUserId: targetUser.id,
        appId: app.id,
        ipAddress: reqMeta.ipAddress,
        userAgent: reqMeta.userAgent,
        outcome: "success",
        metadata: {
          removed: Boolean(deleted),
          revoked: Boolean(revocation),
        },
      });

      return noStoreJson({
        ok: true,
        removed: Boolean(deleted),
        revoked: Boolean(revocation),
        revocation,
      });
    }

    // targetType === "group"
    const [group] = await db
      .select({ id: groups.id, slug: groups.slug })
      .from(groups)
      .where(eq(groups.id, parsed.data.groupId))
      .limit(1);

    if (!group) {
      return noStoreJson({ error: "Grup tidak ditemukan." }, 404);
    }

    assertAdminMutationPrivilege({
      actorUserId: actor.user.id,
      actorSystemRole: actor.user.systemRole,
      action: "assign_group_access",
    });

    const memberRows = await db
      .select({
        userId: groupMembers.userId,
        systemRole: user.systemRole,
      })
      .from(groupMembers)
      .innerJoin(user, eq(groupMembers.userId, user.id))
      .where(eq(groupMembers.groupId, group.id));

    if (actor.user.systemRole === "admin") {
      const hasPrivilegedMember = memberRows.some(
        (row) => row.systemRole !== "user" || row.userId === actor.user.id,
      );
      if (hasPrivilegedMember) {
        return noStoreJson(
          {
            error:
              "Grup ini memiliki anggota Admin/Super Admin. Hanya Super Admin yang dapat mencabut akses aplikasi grup ini.",
            code: "SUPER_ADMIN_REQUIRED",
          },
          403,
        );
      }
    }

    const deletedRows = await db
      .delete(appGroupAssignments)
      .where(
        and(
          eq(appGroupAssignments.appId, app.id),
          eq(appGroupAssignments.groupId, group.id),
        ),
      )
      .returning();

    const deleted = deletedRows[0] ?? null;
    const revokedUsers: string[] = [];
    let failedRevocationCount = 0;

    if (deleted && memberRows.length > 0) {
      const uniqueUserIds = [...new Set(memberRows.map((m) => m.userId))];
      const revocations = await runAppRevocations(
        uniqueUserIds,
        (userId) =>
          revokeUserAppAccess({
            userId,
            appId: app.id,
            actorUserId: actor.user.id,
            reason: "group_assignment_removed",
            reqMeta,
          }),
        "admin-access-group-removed",
      );
      revokedUsers.push(...revocations.succeeded);
      failedRevocationCount = revocations.failedCount;
    }

    await writeAuditLog({
      eventType: "admin.access.group_removed",
      actorUserId: actor.user.id,
      appId: app.id,
      ipAddress: reqMeta.ipAddress,
      userAgent: reqMeta.userAgent,
      outcome: "success",
      metadata: {
        groupId: group.id,
        slug: group.slug,
        removed: Boolean(deleted),
        revokedUserCount: revokedUsers.length,
        ...(failedRevocationCount > 0 ? { failedRevocationCount } : {}),
      },
    });

    return noStoreJson({
      ok: true,
      removed: Boolean(deleted),
      revokedUsers,
      ...(failedRevocationCount > 0 ? { failedRevocationCount } : {}),
    });
  } catch (err) {
    return handleAdminRouteError(err, "admin-access-delete");
  }
}
