import crypto from "node:crypto";
import { sql } from "drizzle-orm";
import { NextResponse, type NextRequest } from "next/server";
import { db } from "@/db";
import { getVerifiedSession } from "@/lib/auth/mfa-gate";
import { getEnv } from "@/lib/env";

const DEFAULT_MAX_BODY_BYTES = 8_192;

const SESSION_COOKIE_CANDIDATES = [
  "better-auth.session_token",
  "__Secure-better-auth.session_token",
  "better-auth.session_data",
  "__Secure-better-auth.session_data",
  "better-auth.dont_remember",
  "__Secure-better-auth.dont_remember",
] as const;

export function noStoreJson(
  body: Record<string, unknown>,
  status = 200,
): NextResponse {
  const response = NextResponse.json(body, { status });
  response.headers.set("Cache-Control", "no-store");
  return response;
}

export function verifySameOrigin(request: NextRequest): NextResponse | null {
  let expectedOrigin: string;
  try {
    expectedOrigin = new URL(getEnv().APP_URL).origin;
  } catch {
    return noStoreJson(
      { error: "Konfigurasi layanan belum siap." },
      500,
    );
  }

  const originHeader = request.headers.get("origin");
  if (!originHeader || originHeader !== expectedOrigin) {
    return noStoreJson({ error: "Permintaan tidak diizinkan." }, 403);
  }
  return null;
}

export async function requireAuthenticatedSession(request: NextRequest) {
  const verified = await getVerifiedSession(request.headers);
  if (verified.state !== "authenticated") {
    return {
      ok: false as const,
      response: noStoreJson(
        { error: "Sesi tidak valid atau verifikasi 2FA belum selesai." },
        401,
      ),
    };
  }
  return { ok: true as const, verified };
}

export async function readJsonBody(
  request: NextRequest,
  maxBytes = DEFAULT_MAX_BODY_BYTES,
): Promise<
  | { ok: true; data: unknown }
  | { ok: false; response: NextResponse }
> {
  const contentLength = request.headers.get("content-length");
  if (contentLength && Number.parseInt(contentLength, 10) > maxBytes) {
    return {
      ok: false,
      response: noStoreJson({ error: "Ukuran permintaan melebihi batas." }, 413),
    };
  }

  let rawBody = "";
  try {
    rawBody = await request.text();
  } catch {
    return {
      ok: false,
      response: noStoreJson({ error: "Data permintaan tidak dapat dibaca." }, 400),
    };
  }

  if (Buffer.byteLength(rawBody, "utf8") > maxBytes) {
    return {
      ok: false,
      response: noStoreJson({ error: "Ukuran permintaan melebihi batas." }, 413),
    };
  }

  if (!rawBody.trim()) {
    return { ok: true, data: null };
  }

  try {
    return { ok: true, data: JSON.parse(rawBody) };
  } catch {
    return {
      ok: false,
      response: noStoreJson({ error: "Format permintaan tidak valid." }, 400),
    };
  }
}

export async function checkAccountRateLimit(
  rateKey: string,
  maxAttempts: number,
  windowMs: number,
): Promise<boolean> {
  const nowMs = Date.now();
  const result = await db.execute(sql`
    INSERT INTO rate_limits (id, key, count, last_request)
    VALUES (${crypto.randomUUID()}, ${rateKey}, 1, ${nowMs})
    ON CONFLICT (key) DO UPDATE SET
      count = CASE
        WHEN ${nowMs} - rate_limits.last_request >= ${windowMs} THEN 1
        ELSE rate_limits.count + 1
      END,
      last_request = CASE
        WHEN ${nowMs} - rate_limits.last_request >= ${windowMs} THEN ${nowMs}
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
  return count <= maxAttempts;
}

export function expireSessionCookies(response: NextResponse): void {
  const isHttps = (() => {
    try {
      return getEnv().APP_URL.startsWith("https://");
    } catch {
      return true;
    }
  })();

  for (const name of SESSION_COOKIE_CANDIDATES) {
    const secureFlag = name.startsWith("__Secure-") || isHttps ? "; Secure" : "";
    response.headers.append(
      "Set-Cookie",
      `${name}=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax${secureFlag}`,
    );
  }
}
