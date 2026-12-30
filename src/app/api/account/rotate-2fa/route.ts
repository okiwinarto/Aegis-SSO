import crypto from "node:crypto";
import { APIError } from "better-auth/api";
import {
  generateRandomString,
  symmetricDecrypt,
  symmetricEncrypt,
} from "better-auth/crypto";
import { and, eq, gt } from "drizzle-orm";
import type { NextRequest } from "next/server";
import { z } from "zod";
import { db } from "@/db";
import { twoFactor, verification } from "@/db/schema";
import {
  checkAccountRateLimit,
  noStoreJson,
  readJsonBody,
  requireAuthenticatedSession,
  verifySameOrigin,
} from "@/lib/account/api-guard";
import { getRequestMeta, writeAuditLog } from "@/lib/audit";
import { auth } from "@/lib/auth";
import { getEnv } from "@/lib/env";

export const dynamic = "force-dynamic";

const ROTATION_TTL_MS = 10 * 60 * 1000;
const TOTP_PERIOD_SECONDS = 30;
const TOTP_DIGITS = 6;
const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const RATE_LIMIT_WINDOW_MS = 60_000;
const RATE_LIMIT_START_MAX = 5;
const RATE_LIMIT_CONFIRM_MAX = 10;
const MAX_TOTP_FAILED_ATTEMPTS = 10;
const TOTP_LOCKOUT_MS = 900 * 1000;
const MAX_ROTATE_CONFIRM_ATTEMPTS = 5;

const rotateSchema = z.discriminatedUnion("action", [
  z
    .object({
      action: z.literal("start"),
      currentPassword: z.string().min(1).max(256).optional(),
      currentTotpCode: z
        .string()
        .trim()
        .regex(/^\d{6}$/, "Kode Authenticator harus 6 digit.")
        .optional(),
    })
    .refine(
      (data) => Boolean(data.currentPassword || data.currentTotpCode),
      "Masukkan kata sandi saat ini atau kode 6 digit Authenticator lama.",
    ),
  z.object({
    action: z.literal("confirm"),
    code: z
      .string()
      .trim()
      .regex(/^\d{6}$/, "Masukkan 6 digit kode dari Authenticator baru."),
  }),
]);

interface PendingRotationPayload {
  secret: string;
  attempts: number;
}

function base32Encode(input: Buffer): string {
  let bits = 0;
  let value = 0;
  let output = "";

  for (const byte of input) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      output += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    output += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  }
  return output;
}

function base32Decode(input: string): Buffer {
  const cleaned = input.replace(/=+$/g, "").toUpperCase();
  let bits = 0;
  let value = 0;
  const bytes: number[] = [];

  for (const char of cleaned) {
    const idx = BASE32_ALPHABET.indexOf(char);
    if (idx === -1) {
      continue;
    }
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      bytes.push((value >>> (bits - 8)) & 255);
      bits -= 8;
    }
  }
  return Buffer.from(bytes);
}

function generateHotp(key: Buffer, counter: number): string {
  const counterBuf = Buffer.alloc(8);
  counterBuf.writeBigUInt64BE(BigInt(counter), 0);
  const digest = crypto.createHmac("sha1", key).update(counterBuf).digest();
  const offset = digest[digest.length - 1]! & 0x0f;
  const binary =
    ((digest[offset]! & 0x7f) << 24) |
    ((digest[offset + 1]! & 0xff) << 16) |
    ((digest[offset + 2]! & 0xff) << 8) |
    (digest[offset + 3]! & 0xff);
  return String(binary % 10 ** TOTP_DIGITS).padStart(TOTP_DIGITS, "0");
}

function verifyTotpCode(secretString: string, code: string): boolean {
  const key = secretString.startsWith("base32:")
    ? base32Decode(secretString.slice(7))
    : Buffer.from(secretString, "utf8");
  const counter = Math.floor(Date.now() / (TOTP_PERIOD_SECONDS * 1000));
  const codeBuf = Buffer.from(code, "utf8");

  let matched = false;
  for (let delta = -1; delta <= 1; delta += 1) {
    const candidate = Buffer.from(generateHotp(key, counter + delta), "utf8");
    if (
      candidate.length === codeBuf.length &&
      crypto.timingSafeEqual(candidate, codeBuf)
    ) {
      matched = true;
    }
  }
  return matched;
}

function buildTotpUri(issuer: string, email: string, rawSecret: string): {
  totpURI: string;
  manualSecret: string;
} {
  const manualSecret = base32Encode(Buffer.from(rawSecret, "utf8"));
  const params = new URLSearchParams({
    secret: manualSecret,
    issuer,
    digits: String(TOTP_DIGITS),
    period: String(TOTP_PERIOD_SECONDS),
  });
  const totpURI = `otpauth://totp/${encodeURIComponent(issuer)}:${encodeURIComponent(email)}?${params.toString()}`;
  return { totpURI, manualSecret };
}

function generateFreshBackupCodes(): string[] {
  return Array.from({ length: 10 }, () => {
    const raw = generateRandomString(10, "a-z", "0-9", "A-Z");
    return `${raw.slice(0, 5)}-${raw.slice(5)}`;
  });
}

function getPendingIdentifier(userId: string): string {
  return `2fa-rotate:${userId}`;
}

function parsePendingPayload(decrypted: string): PendingRotationPayload {
  try {
    const parsed = JSON.parse(decrypted) as unknown;
    if (
      parsed &&
      typeof parsed === "object" &&
      "secret" in parsed &&
      typeof (parsed as { secret?: unknown }).secret === "string"
    ) {
      const rawAttempts = (parsed as { attempts?: unknown }).attempts;
      const attempts =
        typeof rawAttempts === "number" && Number.isInteger(rawAttempts) && rawAttempts >= 0
          ? rawAttempts
          : 0;
      return {
        secret: (parsed as { secret: string }).secret,
        attempts,
      };
    }
  } catch {
    // Fallback for plain legacy secret string
  }
  return { secret: decrypted, attempts: 0 };
}

export async function POST(request: NextRequest) {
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

  const parsed = rotateSchema.safeParse(bodyResult.data);
  if (!parsed.success) {
    return noStoreJson(
      {
        error:
          parsed.error.issues[0]?.message ?? "Permintaan rotasi 2FA tidak valid.",
      },
      400,
    );
  }

  const { verified } = authResult;
  const reqMeta = getRequestMeta(request.headers);
  const identifier = getPendingIdentifier(verified.user.id);
  const isStart = parsed.data.action === "start";

  try {
    const allowed = await checkAccountRateLimit(
      `rotate_2fa_${parsed.data.action}:${verified.user.id}:${reqMeta.ipAddress ?? "unknown"}`,
      isStart ? RATE_LIMIT_START_MAX : RATE_LIMIT_CONFIRM_MAX,
      RATE_LIMIT_WINDOW_MS,
    );
    if (!allowed) {
      await writeAuditLog({
        eventType: "user.mfa_rotate.rate_limited",
        actorUserId: verified.user.id,
        targetUserId: verified.user.id,
        ipAddress: reqMeta.ipAddress,
        userAgent: reqMeta.userAgent,
        outcome: "denied",
        metadata: { action: parsed.data.action },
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
    console.error("[rotate-2fa] Rate limit check failed", {
      errorName: err instanceof Error ? err.name : "UnknownError",
    });
    return noStoreJson(
      { error: "Layanan sedang sibuk. Silakan coba beberapa saat lagi." },
      503,
    );
  }

  try {
    const ctx = await auth.$context;
    const now = new Date();

    if (parsed.data.action === "start") {
      if (parsed.data.currentPassword) {
        let authorized = false;
        try {
          const check = await auth.api.verifyPassword({
            body: { password: parsed.data.currentPassword },
            headers: request.headers,
          });
          authorized = Boolean(check?.status);
        } catch (err) {
          if (err instanceof APIError && err.statusCode >= 500) {
            throw err;
          }
          authorized = false;
        }

        if (!authorized) {
          await writeAuditLog({
            eventType: "user.mfa_rotate.start_failed",
            actorUserId: verified.user.id,
            targetUserId: verified.user.id,
            ipAddress: reqMeta.ipAddress,
            userAgent: reqMeta.userAgent,
            outcome: "failed",
            metadata: { method: "password", reason: "invalid_password" },
          });
          return noStoreJson(
            {
              error:
                "Konfirmasi identitas gagal. Periksa kata sandi atau kode 2FA Anda.",
            },
            400,
          );
        }
      } else if (parsed.data.currentTotpCode) {
        const [existing] = await db
          .select({
            id: twoFactor.id,
            secret: twoFactor.secret,
            failedVerificationCount: twoFactor.failedVerificationCount,
            lockedUntil: twoFactor.lockedUntil,
          })
          .from(twoFactor)
          .where(eq(twoFactor.userId, verified.user.id))
          .limit(1);

        if (!existing) {
          await writeAuditLog({
            eventType: "user.mfa_rotate.start_failed",
            actorUserId: verified.user.id,
            targetUserId: verified.user.id,
            ipAddress: reqMeta.ipAddress,
            userAgent: reqMeta.userAgent,
            outcome: "failed",
            metadata: { method: "totp", reason: "not_enrolled" },
          });
          return noStoreJson(
            {
              error:
                "Konfirmasi identitas gagal. Periksa kata sandi atau kode 2FA Anda.",
            },
            400,
          );
        }

        if (
          existing.lockedUntil &&
          existing.lockedUntil.getTime() > now.getTime()
        ) {
          const retryAfterSeconds = Math.max(
            1,
            Math.ceil((existing.lockedUntil.getTime() - now.getTime()) / 1000),
          );
          await writeAuditLog({
            eventType: "user.mfa_rotate.locked",
            actorUserId: verified.user.id,
            targetUserId: verified.user.id,
            ipAddress: reqMeta.ipAddress,
            userAgent: reqMeta.userAgent,
            outcome: "denied",
            metadata: {
              method: "totp",
              lockedUntil: existing.lockedUntil.toISOString(),
            },
          });
          const res = noStoreJson(
            {
              error:
                "Verifikasi Authenticator sementara dikunci karena terlalu banyak percobaan gagal. Silakan tunggu 15 menit.",
            },
            429,
          );
          res.headers.set("Retry-After", String(retryAfterSeconds));
          return res;
        }

        const decrypted = await symmetricDecrypt({
          key: ctx.secretConfig,
          data: existing.secret,
        });
        const valid = verifyTotpCode(decrypted, parsed.data.currentTotpCode);

        if (!valid) {
          const nextFailedCount = (existing.failedVerificationCount ?? 0) + 1;
          const shouldLock = nextFailedCount >= MAX_TOTP_FAILED_ATTEMPTS;
          const lockedUntil = shouldLock
            ? new Date(now.getTime() + TOTP_LOCKOUT_MS)
            : null;

          await db
            .update(twoFactor)
            .set({
              failedVerificationCount: nextFailedCount,
              lockedUntil,
            })
            .where(eq(twoFactor.id, existing.id));

          await writeAuditLog({
            eventType: "user.mfa_rotate.start_failed",
            actorUserId: verified.user.id,
            targetUserId: verified.user.id,
            ipAddress: reqMeta.ipAddress,
            userAgent: reqMeta.userAgent,
            outcome: "failed",
            metadata: {
              method: "totp",
              reason: "invalid_code",
              failedCount: nextFailedCount,
              locked: shouldLock,
            },
          });

          if (shouldLock) {
            const res = noStoreJson(
              {
                error:
                  "Terlalu banyak kode salah. Verifikasi Authenticator dikunci selama 15 menit.",
              },
              429,
            );
            res.headers.set("Retry-After", String(TOTP_LOCKOUT_MS / 1000));
            return res;
          }

          return noStoreJson(
            {
              error:
                "Konfirmasi identitas gagal. Periksa kata sandi atau kode 2FA Anda.",
            },
            400,
          );
        }

        if ((existing.failedVerificationCount ?? 0) > 0 || existing.lockedUntil) {
          await db
            .update(twoFactor)
            .set({
              failedVerificationCount: 0,
              lockedUntil: null,
            })
            .where(eq(twoFactor.id, existing.id));
        }
      }

      const newSecret = generateRandomString(32);
      const pendingPayload: PendingRotationPayload = {
        secret: newSecret,
        attempts: 0,
      };
      const encryptedPending = await symmetricEncrypt({
        key: ctx.secretConfig,
        data: JSON.stringify(pendingPayload),
      });
      const expiresAt = new Date(now.getTime() + ROTATION_TTL_MS);

      await db.transaction(async (tx) => {
        await tx
          .delete(verification)
          .where(eq(verification.identifier, identifier));
        await tx.insert(verification).values({
          id: crypto.randomUUID(),
          identifier,
          value: encryptedPending,
          expiresAt,
        });
      });

      const issuer = getEnv().SSO_BRAND_NAME;
      const { totpURI, manualSecret } = buildTotpUri(
        issuer,
        verified.user.email,
        newSecret,
      );

      return noStoreJson({
        ok: true,
        totpURI,
        manualSecret,
        expiresAt: expiresAt.toISOString(),
      });
    }

    const [pending] = await db
      .select({
        id: verification.id,
        value: verification.value,
      })
      .from(verification)
      .where(
        and(
          eq(verification.identifier, identifier),
          gt(verification.expiresAt, now),
        ),
      )
      .limit(1);

    if (!pending) {
      await writeAuditLog({
        eventType: "user.mfa_rotate.confirm_failed",
        actorUserId: verified.user.id,
        targetUserId: verified.user.id,
        ipAddress: reqMeta.ipAddress,
        userAgent: reqMeta.userAgent,
        outcome: "failed",
        metadata: { reason: "pending_missing_or_expired" },
      });
      return noStoreJson(
        {
          error:
            "Sesi rotasi Authenticator sudah kedaluwarsa. Mulai ulang proses dari awal.",
        },
        400,
      );
    }

    const decryptedPending = await symmetricDecrypt({
      key: ctx.secretConfig,
      data: pending.value,
    });
    const pendingPayload = parsePendingPayload(decryptedPending);

    if (pendingPayload.attempts >= MAX_ROTATE_CONFIRM_ATTEMPTS) {
      await db.delete(verification).where(eq(verification.id, pending.id));
      await writeAuditLog({
        eventType: "user.mfa_rotate.confirm_exhausted",
        actorUserId: verified.user.id,
        targetUserId: verified.user.id,
        ipAddress: reqMeta.ipAddress,
        userAgent: reqMeta.userAgent,
        outcome: "denied",
        metadata: { attempts: pendingPayload.attempts },
      });
      return noStoreJson(
        {
          error:
            "Batas percobaan konfirmasi tercapai. Mulai ulang proses rotasi QR dari awal.",
        },
        429,
      );
    }

    if (!verifyTotpCode(pendingPayload.secret, parsed.data.code)) {
      const nextAttempts = pendingPayload.attempts + 1;
      const exhausted = nextAttempts >= MAX_ROTATE_CONFIRM_ATTEMPTS;

      if (exhausted) {
        await db.delete(verification).where(eq(verification.id, pending.id));
      } else {
        const updatedEncrypted = await symmetricEncrypt({
          key: ctx.secretConfig,
          data: JSON.stringify({
            secret: pendingPayload.secret,
            attempts: nextAttempts,
          } satisfies PendingRotationPayload),
        });
        await db
          .update(verification)
          .set({ value: updatedEncrypted })
          .where(eq(verification.id, pending.id));
      }

      await writeAuditLog({
        eventType: "user.mfa_rotate.confirm_failed",
        actorUserId: verified.user.id,
        targetUserId: verified.user.id,
        ipAddress: reqMeta.ipAddress,
        userAgent: reqMeta.userAgent,
        outcome: "failed",
        metadata: {
          reason: "invalid_code",
          attempts: nextAttempts,
          invalidated: exhausted,
        },
      });

      if (exhausted) {
        return noStoreJson(
          {
            error:
              "Batas 5 percobaan kode salah tercapai. Sesi rotasi dibatalkan — mulai ulang proses dari awal.",
          },
          429,
        );
      }

      const remaining = MAX_ROTATE_CONFIRM_ATTEMPTS - nextAttempts;
      return noStoreJson(
        {
          error: `Kode 6 digit dari Authenticator baru belum cocok. Sisa percobaan: ${remaining}.`,
        },
        400,
      );
    }

    const backupCodes = generateFreshBackupCodes();
    const encryptedSecret = await symmetricEncrypt({
      key: ctx.secretConfig,
      data: pendingPayload.secret,
    });
    const encryptedBackupCodes = await symmetricEncrypt({
      key: ctx.secretConfig,
      data: JSON.stringify(backupCodes),
    });

    await db.transaction(async (tx) => {
      const updated = await tx
        .update(twoFactor)
        .set({
          secret: encryptedSecret,
          backupCodes: encryptedBackupCodes,
          verified: true,
          failedVerificationCount: 0,
          lockedUntil: null,
        })
        .where(eq(twoFactor.userId, verified.user.id))
        .returning({ id: twoFactor.id });

      if (updated.length === 0) {
        await tx.insert(twoFactor).values({
          id: crypto.randomUUID(),
          userId: verified.user.id,
          secret: encryptedSecret,
          backupCodes: encryptedBackupCodes,
          verified: true,
          failedVerificationCount: 0,
          lockedUntil: null,
        });
      }

      await tx
        .delete(verification)
        .where(eq(verification.identifier, identifier));
    });

    await writeAuditLog({
      eventType: "user.mfa_rotated",
      actorUserId: verified.user.id,
      targetUserId: verified.user.id,
      ipAddress: reqMeta.ipAddress,
      userAgent: reqMeta.userAgent,
      outcome: "success",
    });

    return noStoreJson({
      ok: true,
      backupCodes,
    });
  } catch (err) {
    console.error("[rotate-2fa] Failed to process 2FA rotation", {
      errorName: err instanceof Error ? err.name : "UnknownError",
    });
    return noStoreJson(
      { error: "Gagal memproses pergantian Authenticator. Silakan coba lagi." },
      500,
    );
  }
}
