import type { NextRequest } from "next/server";
import { z } from "zod";
import { SYSTEM_ROLES, USER_TYPES } from "@/db/schema";
import { noStoreJson, readJsonBody } from "@/lib/account/api-guard";
import { listAdminInvites } from "@/lib/admin/queries";
import { getRequestMeta } from "@/lib/audit";
import { handleAdminRouteError, requireAdminApi } from "@/lib/auth/admin-guard";
import { createInvite } from "@/lib/invites/service";
import { sendInviteEmail } from "@/lib/mail/mailer";

export const dynamic = "force-dynamic";

const createInviteSchema = z.object({
  email: z.email("Alamat email tidak valid."),
  name: z
    .string()
    .trim()
    .min(1, "Nama lengkap wajib diisi.")
    .max(120, "Nama lengkap maksimal 120 karakter."),
  userType: z.enum(USER_TYPES),
  systemRole: z.enum(SYSTEM_ROLES).optional(),
  presetGroupIds: z.array(z.string().trim().min(1).max(128)).max(50).optional(),
  presetAppRoles: z
    .array(
      z.object({
        appId: z.string().trim().min(1).max(128),
        role: z.string().trim().min(1).max(64),
      }),
    )
    .max(50)
    .optional(),
});

export async function GET(request: NextRequest) {
  try {
    await requireAdminApi(request, "admin");
    const invites = await listAdminInvites();
    return noStoreJson({ invites });
  } catch (err) {
    return handleAdminRouteError(err, "admin-invites-get");
  }
}

export async function POST(request: NextRequest) {
  try {
    const actor = await requireAdminApi(request, "admin");

    const bodyResult = await readJsonBody(request);
    if (!bodyResult.ok) {
      return bodyResult.response;
    }

    const parsed = createInviteSchema.safeParse(bodyResult.data);
    if (!parsed.success) {
      return noStoreJson(
        { error: parsed.error.issues[0]?.message ?? "Data undangan tidak valid." },
        400,
      );
    }

    const reqMeta = getRequestMeta(request.headers);
    const created = await createInvite(
      {
        email: parsed.data.email,
        name: parsed.data.name,
        userType: parsed.data.userType,
        systemRole: parsed.data.systemRole,
        presetGroupIds: parsed.data.presetGroupIds,
        presetAppRoles: parsed.data.presetAppRoles,
      },
      {
        userId: actor.user.id,
        systemRole: actor.user.systemRole,
        name: actor.user.name,
      },
      reqMeta,
    );

    let emailSent = false;
    let emailWarning: string | undefined;

    try {
      await sendInviteEmail({
        to: parsed.data.email.trim().toLowerCase(),
        name: parsed.data.name.trim(),
        inviteUrl: created.inviteUrl,
        expiresAt: created.expiresAt,
        userType: parsed.data.userType,
        invitedByName: actor.user.name,
      });
      emailSent = true;
    } catch (mailErr) {
      console.warn("[admin-invites-post] Email delivery failed; returning manual URL", {
        errorName: mailErr instanceof Error ? mailErr.name : "UnknownError",
      });
      emailWarning =
        "Email undangan tidak dapat dikirim otomatis. Salin tautan undangan di bawah untuk dikirim secara manual.";
    }

    return noStoreJson(
      {
        ok: true,
        inviteId: created.inviteId,
        inviteUrl: created.inviteUrl,
        expiresAt: created.expiresAt.toISOString(),
        emailSent,
        ...(emailWarning ? { emailWarning } : {}),
      },
      201,
    );
  } catch (err) {
    return handleAdminRouteError(err, "admin-invites-post");
  }
}
