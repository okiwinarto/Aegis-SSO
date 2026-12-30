import { APIError } from "better-auth/api";
import type { NextRequest } from "next/server";
import { z } from "zod";
import {
  checkAccountRateLimit,
  noStoreJson,
  readJsonBody,
  requireAuthenticatedSession,
  verifySameOrigin,
} from "@/lib/account/api-guard";
import { getRequestMeta, writeAuditLog } from "@/lib/audit";
import { auth } from "@/lib/auth";

export const dynamic = "force-dynamic";

const RATE_LIMIT_WINDOW_MS = 60_000;
const RATE_LIMIT_MAX_ATTEMPTS = 5;

const viewBackupCodesSchema = z.object({
  password: z
    .string()
    .min(1, "Masukkan kata sandi saat ini untuk melihat kode pemulihan."),
});

export async function POST(request: NextRequest) {
  const originError = verifySameOrigin(request);
  if (originError) {
    return originError;
  }

  const authResult = await requireAuthenticatedSession(request);
  if (!authResult.ok) {
    return authResult.response;
  }

  const { verified } = authResult;
  const reqMeta = getRequestMeta(request.headers);

  try {
    const allowed = await checkAccountRateLimit(
      `backup_codes:${verified.user.id}:${reqMeta.ipAddress ?? "unknown"}`,
      RATE_LIMIT_MAX_ATTEMPTS,
      RATE_LIMIT_WINDOW_MS,
    );
    if (!allowed) {
      await writeAuditLog({
        eventType: "user.backup_codes.rate_limited",
        actorUserId: verified.user.id,
        targetUserId: verified.user.id,
        ipAddress: reqMeta.ipAddress,
        userAgent: reqMeta.userAgent,
        outcome: "denied",
      });
      const res = noStoreJson(
        {
          error:
            "Terlalu banyak percobaan. Silakan tunggu satu menit lalu coba lagi.",
        },
        429,
      );
      res.headers.set("Retry-After", "60");
      return res;
    }
  } catch (err) {
    console.error("[backup-codes] Rate limit check failed", {
      errorName: err instanceof Error ? err.name : "UnknownError",
    });
    return noStoreJson(
      { error: "Layanan sedang sibuk. Silakan coba beberapa saat lagi." },
      503,
    );
  }

  const bodyResult = await readJsonBody(request);
  if (!bodyResult.ok) {
    return bodyResult.response;
  }

  const parsed = viewBackupCodesSchema.safeParse(bodyResult.data);
  if (!parsed.success) {
    return noStoreJson(
      { error: parsed.error.issues[0]?.message ?? "Kata sandi wajib diisi." },
      400,
    );
  }

  try {
    const verifyResult = await auth.api.verifyPassword({
      body: { password: parsed.data.password },
      headers: request.headers,
    });
    if (!verifyResult?.status) {
      await writeAuditLog({
        eventType: "user.backup_codes.view_failed",
        actorUserId: verified.user.id,
        targetUserId: verified.user.id,
        ipAddress: reqMeta.ipAddress,
        userAgent: reqMeta.userAgent,
        outcome: "failed",
        metadata: { reason: "invalid_password" },
      });
      return noStoreJson({ error: "Kata sandi saat ini tidak cocok." }, 400);
    }
  } catch (err) {
    await writeAuditLog({
      eventType: "user.backup_codes.view_failed",
      actorUserId: verified.user.id,
      targetUserId: verified.user.id,
      ipAddress: reqMeta.ipAddress,
      userAgent: reqMeta.userAgent,
      outcome: "failed",
      metadata: {
        reason: err instanceof APIError ? "invalid_password" : "verify_error",
      },
    });
    if (err instanceof APIError && err.statusCode < 500) {
      return noStoreJson({ error: "Kata sandi saat ini tidak cocok." }, 400);
    }
    return noStoreJson(
      { error: "Verifikasi kata sandi gagal. Silakan coba lagi." },
      400,
    );
  }

  try {
    const result = await auth.api.viewBackupCodes({
      body: { userId: verified.user.id },
    });

    await writeAuditLog({
      eventType: "user.backup_codes.viewed",
      actorUserId: verified.user.id,
      targetUserId: verified.user.id,
      ipAddress: reqMeta.ipAddress,
      userAgent: reqMeta.userAgent,
      outcome: "success",
    });

    return noStoreJson({
      ok: true,
      backupCodes: Array.isArray(result.backupCodes) ? result.backupCodes : [],
    });
  } catch (err) {
    console.error("[backup-codes] Failed to decrypt backup codes", {
      errorName: err instanceof Error ? err.name : "UnknownError",
    });
    await writeAuditLog({
      eventType: "user.backup_codes.view_failed",
      actorUserId: verified.user.id,
      targetUserId: verified.user.id,
      ipAddress: reqMeta.ipAddress,
      userAgent: reqMeta.userAgent,
      outcome: "failed",
      metadata: { reason: "not_available" },
    });
    return noStoreJson(
      { error: "Kode pemulihan belum tersedia. Anda dapat membuat kode baru." },
      404,
    );
  }
}
