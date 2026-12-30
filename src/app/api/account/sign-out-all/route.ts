import type { NextRequest } from "next/server";
import {
  expireSessionCookies,
  noStoreJson,
  requireAuthenticatedSession,
  verifySameOrigin,
} from "@/lib/account/api-guard";
import { getRequestMeta } from "@/lib/audit";
import { revokeUserCompletely } from "@/lib/auth/revocation";

export const dynamic = "force-dynamic";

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
    const result = await revokeUserCompletely({
      userId: verified.user.id,
      actorUserId: verified.user.id,
      reason: "user_global_sign_out",
      reqMeta,
    });

    const response = noStoreJson({
      ok: true,
      revokedSessions: result.revokedSessions,
      revokedTokens: result.revokedTokens,
    });
    expireSessionCookies(response);
    return response;
  } catch (err) {
    console.error("[sign-out-all] Failed to revoke all sessions", {
      errorName: err instanceof Error ? err.name : "UnknownError",
    });
    return noStoreJson(
      { error: "Gagal mengeluarkan semua sesi. Silakan coba lagi." },
      500,
    );
  }
}
