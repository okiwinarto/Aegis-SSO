import { and, eq } from "drizzle-orm";
import type { NextRequest } from "next/server";
import { z } from "zod";
import { db } from "@/db";
import { appGroupAssignments, groupMembers, groups, user } from "@/db/schema";
import {
  assertAdminMutationPrivilege,
  assertAudienceConstraint,
} from "@/lib/access/policy";
import { noStoreJson, readJsonBody } from "@/lib/account/api-guard";
import { getRequestMeta, writeAuditLog } from "@/lib/audit";
import {
  handleAdminRouteError,
  requireAdminApi,
  runAppRevocations,
} from "@/lib/auth/admin-guard";
import { revokeUserAppAccess } from "@/lib/auth/revocation";

export const dynamic = "force-dynamic";

const memberActionSchema = z.object({
  action: z.enum(["add_member", "remove_member"]),
  userId: z.string().trim().min(1, "Pengguna wajib dipilih.").max(128),
});

const editGroupSchema = z
  .object({
    name: z
      .string()
      .trim()
      .min(1, "Nama grup wajib diisi.")
      .max(80, "Nama grup maksimal 80 karakter.")
      .optional(),
    description: z
      .string()
      .trim()
      .max(300, "Deskripsi maksimal 300 karakter.")
      .optional()
      .nullable(),
  })
  .refine(
    (data) => data.name !== undefined || data.description !== undefined,
    { message: "Tidak ada perubahan grup yang dikirim." },
  );

const patchGroupSchema = z.union([memberActionSchema, editGroupSchema]);

interface RouteContext {
  params: Promise<{ id: string }>;
}

export async function PATCH(request: NextRequest, context: RouteContext) {
  try {
    const actor = await requireAdminApi(request, "admin");
    const { id } = await context.params;
    const groupId = id.trim();
    if (!groupId || groupId.length > 128) {
      return noStoreJson({ error: "ID grup tidak valid." }, 400);
    }

    const bodyResult = await readJsonBody(request);
    if (!bodyResult.ok) {
      return bodyResult.response;
    }

    const parsed = patchGroupSchema.safeParse(bodyResult.data);
    if (!parsed.success) {
      return noStoreJson(
        { error: parsed.error.issues[0]?.message ?? "Data grup tidak valid." },
        400,
      );
    }

    const [group] = await db
      .select({
        id: groups.id,
        slug: groups.slug,
        name: groups.name,
        description: groups.description,
        groupType: groups.groupType,
      })
      .from(groups)
      .where(eq(groups.id, groupId))
      .limit(1);

    if (!group) {
      return noStoreJson({ error: "Grup tidak ditemukan." }, 404);
    }

    const reqMeta = getRequestMeta(request.headers);

    if ("action" in parsed.data) {
      const { action, userId } = parsed.data;
      const [targetUser] = await db
        .select({
          id: user.id,
          name: user.name,
          email: user.email,
          userType: user.userType,
          systemRole: user.systemRole,
          status: user.status,
        })
        .from(user)
        .where(eq(user.id, userId))
        .limit(1);

      if (!targetUser) {
        return noStoreJson({ error: "Pengguna tidak ditemukan." }, 404);
      }

      if (action === "add_member") {
        assertAudienceConstraint({
          userType: targetUser.userType,
          groupType: group.groupType,
        });

        assertAdminMutationPrivilege({
          actorUserId: actor.user.id,
          actorSystemRole: actor.user.systemRole,
          action: "assign_app_access",
          targetUserId: targetUser.id,
          targetCurrentSystemRole: targetUser.systemRole,
        });

        await db
          .insert(groupMembers)
          .values({
            groupId: group.id,
            userId: targetUser.id,
            addedBy: actor.user.id,
          })
          .onConflictDoNothing();

        await writeAuditLog({
          eventType: "admin.group.member_added",
          actorUserId: actor.user.id,
          targetUserId: targetUser.id,
          ipAddress: reqMeta.ipAddress,
          userAgent: reqMeta.userAgent,
          outcome: "success",
          metadata: { groupId: group.id, slug: group.slug },
        });

        return noStoreJson({ ok: true, groupId: group.id, userId: targetUser.id });
      }

      // action === "remove_member"
      assertAdminMutationPrivilege({
        actorUserId: actor.user.id,
        actorSystemRole: actor.user.systemRole,
        action: "assign_app_access",
        targetUserId: targetUser.id,
        targetCurrentSystemRole: targetUser.systemRole,
      });

      const affectedApps = await db
        .select({ appId: appGroupAssignments.appId })
        .from(appGroupAssignments)
        .where(eq(appGroupAssignments.groupId, group.id));

      const deleted = await db
        .delete(groupMembers)
        .where(
          and(
            eq(groupMembers.groupId, group.id),
            eq(groupMembers.userId, targetUser.id),
          ),
        )
        .returning({ groupId: groupMembers.groupId, userId: groupMembers.userId });

      const revokedApps: string[] = [];
      let failedRevocationCount = 0;
      if (deleted.length > 0 && affectedApps.length > 0) {
        const uniqueAppIds = [...new Set(affectedApps.map((a) => a.appId))];
        const revocations = await runAppRevocations(
          uniqueAppIds,
          (appId) =>
            revokeUserAppAccess({
              userId: targetUser.id,
              appId,
              actorUserId: actor.user.id,
              reason: "group_member_removed",
              reqMeta,
            }),
          "admin-group-member-removed",
        );
        revokedApps.push(...revocations.succeeded);
        failedRevocationCount = revocations.failedCount;
      }

      await writeAuditLog({
        eventType: "admin.group.member_removed",
        actorUserId: actor.user.id,
        targetUserId: targetUser.id,
        ipAddress: reqMeta.ipAddress,
        userAgent: reqMeta.userAgent,
        outcome: "success",
        metadata: {
          groupId: group.id,
          slug: group.slug,
          revokedAppCount: revokedApps.length,
          ...(failedRevocationCount > 0 ? { failedRevocationCount } : {}),
        },
      });

      return noStoreJson({
        ok: true,
        groupId: group.id,
        userId: targetUser.id,
        revokedApps,
        ...(failedRevocationCount > 0 ? { failedRevocationCount } : {}),
      });
    }

    const nextName = parsed.data.name ?? group.name;
    const nextDescription =
      parsed.data.description === undefined
        ? group.description
        : parsed.data.description?.trim() || null;

    const [updated] = await db
      .update(groups)
      .set({
        name: nextName,
        description: nextDescription,
        updatedAt: new Date(),
      })
      .where(eq(groups.id, group.id))
      .returning();

    await writeAuditLog({
      eventType: "admin.group.updated",
      actorUserId: actor.user.id,
      ipAddress: reqMeta.ipAddress,
      userAgent: reqMeta.userAgent,
      outcome: "success",
      metadata: { groupId: group.id, slug: group.slug, nextName },
    });

    return noStoreJson({ ok: true, group: updated });
  } catch (err) {
    return handleAdminRouteError(err, "admin-group-patch");
  }
}

export async function DELETE(request: NextRequest, context: RouteContext) {
  try {
    const actor = await requireAdminApi(request, "admin");
    const { id } = await context.params;
    const groupId = id.trim();
    if (!groupId || groupId.length > 128) {
      return noStoreJson({ error: "ID grup tidak valid." }, 400);
    }

    const [group] = await db
      .select({ id: groups.id, slug: groups.slug })
      .from(groups)
      .where(eq(groups.id, groupId))
      .limit(1);

    if (!group) {
      return noStoreJson({ error: "Grup tidak ditemukan." }, 404);
    }

    const [memberRows, appRows] = await Promise.all([
      db
        .select({
          userId: groupMembers.userId,
          systemRole: user.systemRole,
        })
        .from(groupMembers)
        .innerJoin(user, eq(groupMembers.userId, user.id))
        .where(eq(groupMembers.groupId, group.id)),
      db
        .select({ appId: appGroupAssignments.appId })
        .from(appGroupAssignments)
        .where(eq(appGroupAssignments.groupId, group.id)),
    ]);

    if (actor.user.systemRole === "admin") {
      const hasPrivilegedMember = memberRows.some(
        (row) => row.systemRole !== "user" || row.userId === actor.user.id,
      );
      if (hasPrivilegedMember) {
        return noStoreJson(
          {
            error:
              "Grup ini memiliki anggota Admin/Super Admin. Hanya Super Admin yang dapat menghapusnya.",
            code: "SUPER_ADMIN_REQUIRED",
          },
          403,
        );
      }
    }

    await db.delete(groups).where(eq(groups.id, group.id));

    const reqMeta = getRequestMeta(request.headers);
    const uniqueUserIds = [...new Set(memberRows.map((m) => m.userId))];
    const uniqueAppIds = [...new Set(appRows.map((a) => a.appId))];

    const pairs: Array<{ userId: string; appId: string }> = [];
    for (const userId of uniqueUserIds) {
      for (const appId of uniqueAppIds) {
        pairs.push({ userId, appId });
      }
    }

    const revocations = await runAppRevocations(
      pairs,
      (pair) =>
        revokeUserAppAccess({
          userId: pair.userId,
          appId: pair.appId,
          actorUserId: actor.user.id,
          reason: "group_deleted",
          reqMeta,
        }),
      "admin-group-deleted",
    );

    await writeAuditLog({
      eventType: "admin.group.deleted",
      actorUserId: actor.user.id,
      ipAddress: reqMeta.ipAddress,
      userAgent: reqMeta.userAgent,
      outcome: "success",
      metadata: {
        groupId: group.id,
        slug: group.slug,
        affectedUsers: uniqueUserIds.length,
        affectedApps: uniqueAppIds.length,
        revokedPairs: revocations.succeeded.length,
        ...(revocations.failedCount > 0
          ? { failedRevocationCount: revocations.failedCount }
          : {}),
      },
    });

    return noStoreJson({
      ok: true,
      groupId: group.id,
      revokedPairs: revocations.succeeded.length,
      ...(revocations.failedCount > 0
        ? { failedRevocationCount: revocations.failedCount }
        : {}),
    });
  } catch (err) {
    return handleAdminRouteError(err, "admin-group-delete");
  }
}
