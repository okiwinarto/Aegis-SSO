import { and, desc, eq, gt, inArray, ne } from "drizzle-orm";
import type { NextRequest } from "next/server";
import { z } from "zod";
import { db } from "@/db";
import { oauthAccessToken, oauthRefreshToken, session } from "@/db/schema";
import {
  noStoreJson,
  readJsonBody,
  requireAuthenticatedSession,
  verifySameOrigin,
} from "@/lib/account/api-guard";
import { getRequestMeta, writeAuditLog } from "@/lib/audit";
import { getEnv } from "@/lib/env";

export const dynamic = "force-dynamic";

const deleteSessionsSchema = z
  .object({
    revokeOthers: z.boolean().optional(),
    sessionId: z.string().trim().min(1).max(128).optional(),
  })
  .refine(
    (data) => Boolean(data.revokeOthers) !== Boolean(data.sessionId),
    "Pilih salah satu: sessionId atau revokeOthers.",
  );

export async function GET(request: NextRequest) {
  const authResult = await requireAuthenticatedSession(request);
  if (!authResult.ok) {
    return authResult.response;
  }

  const { verified } = authResult;

  try {
    const now = new Date();
    const maxAgeMs = getEnv().SESSION_MAX_AGE_SECONDS * 1000;
    const maxAgeCutoff = new Date(now.getTime() - maxAgeMs);

    const rows = await db
      .select({
        id: session.id,
        ipAddress: session.ipAddress,
        userAgent: session.userAgent,
        createdAt: session.createdAt,
        updatedAt: session.updatedAt,
        expiresAt: session.expiresAt,
        authMethod: session.authMethod,
        mfaVerifiedAt: session.mfaVerifiedAt,
      })
      .from(session)
      .where(
        and(
          eq(session.userId, verified.user.id),
          gt(session.expiresAt, now),
          gt(session.createdAt, maxAgeCutoff),
        ),
      )
      .orderBy(desc(session.updatedAt));

    return noStoreJson({
      sessions: rows.map((row) => ({
        id: row.id,
        ipAddress: row.ipAddress,
        userAgent: row.userAgent,
        createdAt: row.createdAt,
        updatedAt: row.updatedAt,
        expiresAt: row.expiresAt,
        authMethod: row.authMethod,
        mfaVerifiedAt: row.mfaVerifiedAt,
        isCurrent: row.id === verified.session.id,
      })),
    });
  } catch (err) {
    console.error("[account-sessions] Failed to list sessions", {
      errorName: err instanceof Error ? err.name : "UnknownError",
    });
    return noStoreJson(
      { error: "Gagal memuat daftar sesi aktif." },
      500,
    );
  }
}

export async function DELETE(request: NextRequest) {
  const originError = verifySameOrigin(request);
  if (originError) {
    return originError;
  }

  const authResult = await requireAuthenticatedSession(request);
  if (!authResult.ok) {
    return authResult.response;
  }

  const bodyResult = await readJsonBody(request);
  if (!bodyResult.ok) {
    return bodyResult.response;
  }

  const parsed = deleteSessionsSchema.safeParse(bodyResult.data);
  if (!parsed.success) {
    const msg =
      parsed.error.issues[0]?.message ?? "Permintaan pencabutan sesi tidak valid.";
    return noStoreJson({ error: msg }, 400);
  }

  const { verified } = authResult;
  const reqMeta = getRequestMeta(request.headers);

  try {
    if (parsed.data.revokeOthers) {
      const revokedCount = await db.transaction(async (tx) => {
        const otherSessions = await tx
          .select({ id: session.id })
          .from(session)
          .where(
            and(
              eq(session.userId, verified.user.id),
              ne(session.id, verified.session.id),
            ),
          );

        const otherIds = otherSessions.map((row) => row.id);
        if (otherIds.length === 0) {
          return 0;
        }

        await tx
          .delete(oauthAccessToken)
          .where(
            and(
              eq(oauthAccessToken.userId, verified.user.id),
              inArray(oauthAccessToken.sessionId, otherIds),
            ),
          );
        await tx
          .delete(oauthRefreshToken)
          .where(
            and(
              eq(oauthRefreshToken.userId, verified.user.id),
              inArray(oauthRefreshToken.sessionId, otherIds),
            ),
          );
        const deleted = await tx
          .delete(session)
          .where(
            and(
              eq(session.userId, verified.user.id),
              ne(session.id, verified.session.id),
            ),
          )
          .returning({ id: session.id });

        return deleted.length;
      });

      await writeAuditLog({
        eventType: "user.sessions.revoked_others",
        actorUserId: verified.user.id,
        targetUserId: verified.user.id,
        ipAddress: reqMeta.ipAddress,
        userAgent: reqMeta.userAgent,
        outcome: "success",
        metadata: { revokedCount },
      });

      return noStoreJson({ ok: true, revokedCount });
    }

    const targetSessionId = parsed.data.sessionId!;
    if (targetSessionId === verified.session.id) {
      return noStoreJson(
        {
          error:
            "Gunakan tombol Keluar untuk mengakhiri sesi perangkat yang sedang dipakai.",
        },
        400,
      );
    }

    const revokedCount = await db.transaction(async (tx) => {
      await tx
        .delete(oauthAccessToken)
        .where(
          and(
            eq(oauthAccessToken.userId, verified.user.id),
            eq(oauthAccessToken.sessionId, targetSessionId),
          ),
        );
      await tx
        .delete(oauthRefreshToken)
        .where(
          and(
            eq(oauthRefreshToken.userId, verified.user.id),
            eq(oauthRefreshToken.sessionId, targetSessionId),
          ),
        );
      const deleted = await tx
        .delete(session)
        .where(
          and(
            eq(session.id, targetSessionId),
            eq(session.userId, verified.user.id),
          ),
        )
        .returning({ id: session.id });

      return deleted.length;
    });

    if (revokedCount === 0) {
      return noStoreJson({ error: "Sesi tidak ditemukan." }, 404);
    }

    await writeAuditLog({
      eventType: "user.session.revoked",
      actorUserId: verified.user.id,
      targetUserId: verified.user.id,
      ipAddress: reqMeta.ipAddress,
      userAgent: reqMeta.userAgent,
      outcome: "success",
      metadata: { revokedSessionId: targetSessionId },
    });

    return noStoreJson({ ok: true, revokedCount });
  } catch (err) {
    console.error("[account-sessions] Failed to revoke session", {
      errorName: err instanceof Error ? err.name : "UnknownError",
    });
    return noStoreJson(
      { error: "Gagal mencabut sesi. Silakan coba lagi." },
      500,
    );
  }
}
