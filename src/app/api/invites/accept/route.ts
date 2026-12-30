import crypto from "node:crypto";
import { sql } from "drizzle-orm";
import { NextResponse, type NextRequest } from "next/server";
import { z } from "zod";
import { db } from "@/db";
import { getRequestMeta } from "@/lib/audit";
import { auth } from "@/lib/auth";
import { getEnv } from "@/lib/env";
import {
  acceptInvite,
  InviteError,
  MAX_PASSWORD_LENGTH,
  MIN_PASSWORD_LENGTH,
} from "@/lib/invites/service";

const MAX_BODY_BYTES = 8_192;
const RATE_LIMIT_WINDOW_MS = 60_000;
const RATE_LIMIT_MAX_ATTEMPTS = 10;

const acceptInviteSchema = z.object({
  token: z
    .string({ message: "Tautan undangan wajib diisi." })
    .trim()
    .min(1, "Tautan undangan wajib diisi.")
    .max(256, "Format tautan undangan tidak valid."),
  name: z
    .string({ message: "Nama lengkap wajib diisi." })
    .trim()
    .min(1, "Nama lengkap wajib diisi.")
    .max(120, "Nama lengkap maksimal 120 karakter."),
  password: z
    .string({ message: "Kata sandi wajib diisi." })
    .min(
      MIN_PASSWORD_LENGTH,
      `Kata sandi minimal ${MIN_PASSWORD_LENGTH} karakter.`,
    )
    .max(
      MAX_PASSWORD_LENGTH,
      `Kata sandi maksimal ${MAX_PASSWORD_LENGTH} karakter.`,
    ),
});

function noStoreJson(
  body: Record<string, unknown>,
  init?: { status?: number; headers?: HeadersInit },
): NextResponse {
  const response = NextResponse.json(body, { status: init?.status ?? 200 });
  response.headers.set("Cache-Control", "no-store");
  if (init?.headers) {
    const extra = new Headers(init.headers);
    extra.forEach((value, key) => {
      if (key.toLowerCase() !== "set-cookie") {
        response.headers.set(key, value);
      }
    });
    for (const cookie of extra.getSetCookie()) {
      response.headers.append("set-cookie", cookie);
    }
  }
  return response;
}

function mapInviteErrorMessage(err: InviteError): string {
  switch (err.code) {
    case "INVITE_ALREADY_ACCEPTED":
      return "Tautan undangan ini sudah pernah digunakan.";
    case "USER_ALREADY_EXISTS":
      return "Akun dengan email ini sudah terdaftar.";
    case "INVITE_EXPIRED":
      return "Tautan undangan sudah kedaluwarsa. Minta admin mengirim undangan baru.";
    case "INVITE_REVOKED":
      return "Tautan undangan telah dicabut oleh admin.";
    case "INVITE_NOT_FOUND":
      return "Tautan undangan tidak ditemukan atau tidak valid.";
    case "WEAK_PASSWORD":
      return `Kata sandi minimal ${MIN_PASSWORD_LENGTH} karakter.`;
    case "PASSWORD_TOO_LONG":
      return `Kata sandi maksimal ${MAX_PASSWORD_LENGTH} karakter.`;
    case "INVALID_NAME":
      return "Nama lengkap wajib diisi (maksimal 120 karakter).";
    default:
      return "Undangan tidak dapat diproses. Silakan periksa kembali tautan Anda.";
  }
}

async function checkRateLimit(ipAddress: string | null): Promise<boolean> {
  const nowMs = Date.now();
  const rateKey = `invite_accept:${ipAddress ?? "unknown"}`;

  const result = await db.execute(sql`
    INSERT INTO rate_limits (id, key, count, last_request)
    VALUES (${crypto.randomUUID()}, ${rateKey}, 1, ${nowMs})
    ON CONFLICT (key) DO UPDATE SET
      count = CASE
        WHEN ${nowMs} - rate_limits.last_request >= ${RATE_LIMIT_WINDOW_MS} THEN 1
        ELSE rate_limits.count + 1
      END,
      last_request = CASE
        WHEN ${nowMs} - rate_limits.last_request >= ${RATE_LIMIT_WINDOW_MS} THEN ${nowMs}
        ELSE rate_limits.last_request
      END
    RETURNING count
  `);

  const rows =
    result && typeof result === "object" && "rows" in result
      ? (result.rows as Array<{ count?: number | string }>)
      : [];
  const rawCount = rows[0]?.count;
  const count = Number(rawCount ?? 0);
  return count <= RATE_LIMIT_MAX_ATTEMPTS;
}

export async function POST(request: NextRequest) {
  let expectedOrigin: string;
  try {
    expectedOrigin = new URL(getEnv().APP_URL).origin;
  } catch {
    return noStoreJson(
      { error: "Konfigurasi layanan belum siap. Silakan coba beberapa saat lagi." },
      { status: 500 },
    );
  }

  const originHeader = request.headers.get("origin");
  if (!originHeader || originHeader !== expectedOrigin) {
    return noStoreJson(
      { error: "Permintaan tidak diizinkan." },
      { status: 403 },
    );
  }

  const reqMeta = getRequestMeta(request.headers);

  try {
    const allowed = await checkRateLimit(reqMeta.ipAddress);
    if (!allowed) {
      return noStoreJson(
        { error: "Terlalu banyak percobaan. Silakan tunggu satu menit lalu coba lagi." },
        { status: 429, headers: { "Retry-After": "60" } },
      );
    }
  } catch (err) {
    console.error("[invite-accept] Rate limit check failed", {
      errorName: err instanceof Error ? err.name : "UnknownError",
    });
    return noStoreJson(
      { error: "Layanan sedang sibuk. Silakan coba beberapa saat lagi." },
      { status: 503 },
    );
  }

  const contentLength = request.headers.get("content-length");
  if (contentLength && Number.parseInt(contentLength, 10) > MAX_BODY_BYTES) {
    return noStoreJson(
      { error: "Ukuran permintaan melebihi batas." },
      { status: 413 },
    );
  }

  let rawBody = "";
  try {
    rawBody = await request.text();
  } catch {
    return noStoreJson(
      { error: "Data permintaan tidak dapat dibaca." },
      { status: 400 },
    );
  }

  if (Buffer.byteLength(rawBody, "utf8") > MAX_BODY_BYTES) {
    return noStoreJson(
      { error: "Ukuran permintaan melebihi batas." },
      { status: 413 },
    );
  }

  let jsonBody: unknown;
  try {
    jsonBody = JSON.parse(rawBody);
  } catch {
    return noStoreJson(
      { error: "Format permintaan tidak valid." },
      { status: 400 },
    );
  }

  const parsed = acceptInviteSchema.safeParse(jsonBody);
  if (!parsed.success) {
    const firstMessage =
      parsed.error.issues[0]?.message ?? "Data aktivasi tidak valid.";
    return noStoreJson({ error: firstMessage }, { status: 400 });
  }

  try {
    const accepted = await acceptInvite(
      parsed.data.token,
      {
        name: parsed.data.name,
        password: parsed.data.password,
      },
      reqMeta,
    );

    try {
      const signInResponse = await auth.api.signInEmail({
        body: {
          email: accepted.email,
          password: parsed.data.password,
        },
        headers: request.headers,
        asResponse: true,
      });

      const cookieHeaders = new Headers();
      for (const cookie of signInResponse.headers.getSetCookie()) {
        cookieHeaders.append("set-cookie", cookie);
      }

      if (signInResponse.ok && cookieHeaders.getSetCookie().length > 0) {
        return noStoreJson(
          { ok: true, redirectTo: "/setup-mfa" },
          { status: 200, headers: cookieHeaders },
        );
      }
    } catch (signInErr) {
      console.error("[invite-accept] Post-activation sign-in failed", {
        errorName: signInErr instanceof Error ? signInErr.name : "UnknownError",
      });
    }

    return noStoreJson(
      { ok: true, redirectTo: "/login?activated=1" },
      { status: 200 },
    );
  } catch (err) {
    if (err instanceof InviteError) {
      return noStoreJson(
        { error: mapInviteErrorMessage(err), code: err.code },
        { status: err.status },
      );
    }

    console.error("[invite-accept] Unexpected error", {
      errorName: err instanceof Error ? err.name : "UnknownError",
    });
    return noStoreJson(
      { error: "Terjadi kesalahan saat mengaktifkan akun. Silakan coba lagi." },
      { status: 500 },
    );
  }
}
