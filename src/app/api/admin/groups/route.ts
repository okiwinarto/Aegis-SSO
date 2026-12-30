import crypto from "node:crypto";
import { eq } from "drizzle-orm";
import type { NextRequest } from "next/server";
import { z } from "zod";
import { db } from "@/db";
import { GROUP_TYPES, groups } from "@/db/schema";
import { noStoreJson, readJsonBody } from "@/lib/account/api-guard";
import { listAdminGroups } from "@/lib/admin/queries";
import { getRequestMeta, writeAuditLog } from "@/lib/audit";
import { handleAdminRouteError, requireAdminApi } from "@/lib/auth/admin-guard";

export const dynamic = "force-dynamic";

const SLUG_RE = /^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$/;

const createGroupSchema = z.object({
  name: z
    .string()
    .trim()
    .min(1, "Nama grup wajib diisi.")
    .max(80, "Nama grup maksimal 80 karakter."),
  slug: z
    .string()
    .trim()
    .toLowerCase()
    .regex(
      SLUG_RE,
      "Slug hanya boleh huruf kecil, angka, dan tanda hubung (maksimal 64 karakter).",
    ),
  description: z
    .string()
    .trim()
    .max(300, "Deskripsi maksimal 300 karakter.")
    .optional()
    .nullable(),
  groupType: z.enum(GROUP_TYPES),
});

export async function GET(request: NextRequest) {
  try {
    await requireAdminApi(request, "admin");
    const items = await listAdminGroups();
    return noStoreJson({ groups: items });
  } catch (err) {
    return handleAdminRouteError(err, "admin-groups-get");
  }
}

export async function POST(request: NextRequest) {
  try {
    const actor = await requireAdminApi(request, "admin");

    const bodyResult = await readJsonBody(request);
    if (!bodyResult.ok) {
      return bodyResult.response;
    }

    const parsed = createGroupSchema.safeParse(bodyResult.data);
    if (!parsed.success) {
      return noStoreJson(
        { error: parsed.error.issues[0]?.message ?? "Data grup tidak valid." },
        400,
      );
    }

    const [existing] = await db
      .select({ id: groups.id })
      .from(groups)
      .where(eq(groups.slug, parsed.data.slug))
      .limit(1);

    if (existing) {
      return noStoreJson(
        { error: "Slug grup sudah digunakan.", code: "GROUP_SLUG_EXISTS" },
        409,
      );
    }

    const groupId = crypto.randomUUID();
    const [created] = await db
      .insert(groups)
      .values({
        id: groupId,
        slug: parsed.data.slug,
        name: parsed.data.name,
        description: parsed.data.description?.trim() || null,
        groupType: parsed.data.groupType,
      })
      .returning();

    const reqMeta = getRequestMeta(request.headers);
    await writeAuditLog({
      eventType: "admin.group.created",
      actorUserId: actor.user.id,
      ipAddress: reqMeta.ipAddress,
      userAgent: reqMeta.userAgent,
      outcome: "success",
      metadata: {
        groupId,
        slug: parsed.data.slug,
        groupType: parsed.data.groupType,
      },
    });

    return noStoreJson({ ok: true, group: created }, 201);
  } catch (err) {
    return handleAdminRouteError(err, "admin-groups-post");
  }
}
