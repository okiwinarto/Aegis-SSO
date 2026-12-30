import crypto from "node:crypto";
import { and, eq, isNull } from "drizzle-orm";
import type { NextRequest } from "next/server";
import { db } from "@/db";
import { userInvites } from "@/db/schema";
import { assertAdminMutationPrivilege } from "@/lib/access/policy";
import { noStoreJson } from "@/lib/account/api-guard";
import { getRequestMeta, writeAuditLog } from "@/lib/audit";
import { handleAdminRouteError, requireAdminApi } from "@/lib/auth/admin-guard";
import { getEnv } from "@/lib/env";
import { hashInviteToken, INVITE_TTL_HOURS } from "@/lib/invites/service";
import { sendInviteEmail } from "@/lib/mail/mailer";

export const dynamic = "force-dynamic";

const INVITE_TOKEN_BYTES = 32;

interface RouteContext {
  params: Promise<{ id: string }>;
}

export async function POST(request: NextRequest, context: RouteContext) {
  try {
    const actor = await requireAdminApi(request, "admin");
    const { id } = await context.params;
    const inviteId = id.trim();
    if (!inviteId || inviteId.length > 128) {
      return noStoreJson({ error: "ID undangan tidak valid." }, 400);
    }

    const [invite] = await db
      .select({
        id: userInvites.id,
        email: userInvites.email,
        name: userInvites.name,
        userType: userInvites.userType,
        systemRole: userInvites.systemRole,
        acceptedAt: userInvites.acceptedAt,
        revokedAt: userInvites.revokedAt,
      })
      .from(userInvites)
      .where(eq(userInvites.id, inviteId))
      .limit(1);

    if (!invite) {
      return noStoreJson({ error: "Undangan tidak ditemukan." }, 404);
    }

    assertAdminMutationPrivilege({
      actorUserId: actor.user.id,
      actorSystemRole: actor.user.systemRole,
      action: "create_user",
      targetNewSystemRole: invite.systemRole,
    });

    if (invite.acceptedAt) {
      return noStoreJson(
        { error: "Undangan ini sudah pernah diterima.", code: "INVITE_ALREADY_ACCEPTED" },
        409,
      );
    }
    if (invite.revokedAt) {
      return noStoreJson(
        { error: "Undangan yang sudah dicabut tidak dapat dikirim ulang.", code: "INVITE_REVOKED" },
        410,
      );
    }

    const rawToken = crypto.randomBytes(INVITE_TOKEN_BYTES).toString("base64url");
    const tokenHash = hashInviteToken(rawToken);
    const expiresAt = new Date(Date.now() + INVITE_TTL_HOURS * 60 * 60 * 1000);

    const [updated] = await db
      .update(userInvites)
      .set({ tokenHash, expiresAt })
      .where(
        and(
          eq(userInvites.id, invite.id),
          isNull(userInvites.acceptedAt),
          isNull(userInvites.revokedAt),
        ),
      )
      .returning({ id: userInvites.id, expiresAt: userInvites.expiresAt });

    if (!updated) {
      return noStoreJson(
        { error: "Status undangan telah berubah. Muat ulang halaman." },
        409,
      );
    }

    const inviteUrl = `${getEnv().APP_URL}/accept-invite?token=${encodeURIComponent(rawToken)}`;
    const reqMeta = getRequestMeta(request.headers);

    let emailSent = false;
    let emailWarning: string | undefined;

    try {
      await sendInviteEmail({
        to: invite.email,
        name: invite.name,
        inviteUrl,
        expiresAt: updated.expiresAt,
        userType: invite.userType,
        invitedByName: actor.user.name,
      });
      emailSent = true;
    } catch (mailErr) {
      console.warn("[admin-invites-resend] Email delivery failed; returning manual URL", {
        errorName: mailErr instanceof Error ? mailErr.name : "UnknownError",
      });
      emailWarning =
        "Email undangan tidak dapat dikirim otomatis. Salin tautan undangan terbaru di bawah untuk dikirim secara manual.";
    }

    await writeAuditLog({
      eventType: "invite.resent",
      actorUserId: actor.user.id,
      ipAddress: reqMeta.ipAddress,
      userAgent: reqMeta.userAgent,
      outcome: "success",
      metadata: {
        inviteId: invite.id,
        email: invite.email,
        emailSent,
        expiresAt: updated.expiresAt.toISOString(),
      },
    });

    return noStoreJson({
      ok: true,
      inviteId: invite.id,
      inviteUrl,
      expiresAt: updated.expiresAt.toISOString(),
      emailSent,
      ...(emailWarning ? { emailWarning } : {}),
    });
  } catch (err) {
    return handleAdminRouteError(err, "admin-invites-resend");
  }
}

export async function DELETE(request: NextRequest, context: RouteContext) {
  try {
    const actor = await requireAdminApi(request, "admin");
    const { id } = await context.params;
    const inviteId = id.trim();
    if (!inviteId || inviteId.length > 128) {
      return noStoreJson({ error: "ID undangan tidak valid." }, 400);
    }

    const [invite] = await db
      .select({
        id: userInvites.id,
        email: userInvites.email,
        systemRole: userInvites.systemRole,
        acceptedAt: userInvites.acceptedAt,
        revokedAt: userInvites.revokedAt,
      })
      .from(userInvites)
      .where(eq(userInvites.id, inviteId))
      .limit(1);

    if (!invite) {
      return noStoreJson({ error: "Undangan tidak ditemukan." }, 404);
    }

    assertAdminMutationPrivilege({
      actorUserId: actor.user.id,
      actorSystemRole: actor.user.systemRole,
      action: "create_user",
      targetNewSystemRole: invite.systemRole,
    });

    if (invite.acceptedAt) {
      return noStoreJson(
        { error: "Undangan yang sudah diterima tidak dapat dicabut.", code: "INVITE_ALREADY_ACCEPTED" },
        409,
      );
    }

    if (invite.revokedAt) {
      return noStoreJson({ ok: true, inviteId: invite.id, alreadyRevoked: true });
    }

    const reqMeta = getRequestMeta(request.headers);
    await db
      .update(userInvites)
      .set({ revokedAt: new Date() })
      .where(
        and(
          eq(userInvites.id, invite.id),
          isNull(userInvites.acceptedAt),
          isNull(userInvites.revokedAt),
        ),
      );

    await writeAuditLog({
      eventType: "invite.revoked",
      actorUserId: actor.user.id,
      ipAddress: reqMeta.ipAddress,
      userAgent: reqMeta.userAgent,
      outcome: "success",
      metadata: {
        inviteId: invite.id,
        email: invite.email,
      },
    });

    return noStoreJson({ ok: true, inviteId: invite.id });
  } catch (err) {
    return handleAdminRouteError(err, "admin-invites-delete");
  }
}
