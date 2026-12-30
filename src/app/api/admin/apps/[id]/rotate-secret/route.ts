import type { NextRequest } from "next/server";
import { noStoreJson } from "@/lib/account/api-guard";
import { AppServiceError, rotateAppClientSecret } from "@/lib/apps/service";
import { getRequestMeta } from "@/lib/audit";
import { handleAdminRouteError, requireAdminApi } from "@/lib/auth/admin-guard";

export const dynamic = "force-dynamic";

interface RouteContext {
  params: Promise<{ id: string }>;
}

export async function POST(request: NextRequest, context: RouteContext) {
  try {
    const actor = await requireAdminApi(request, "super_admin");
    const { id } = await context.params;
    const appId = id.trim();
    if (!appId || appId.length > 128) {
      return noStoreJson({ error: "ID aplikasi tidak valid." }, 400);
    }

    const reqMeta = getRequestMeta(request.headers);
    const result = await rotateAppClientSecret(
      appId,
      { id: actor.user.id, systemRole: actor.user.systemRole },
      request.headers,
      reqMeta,
    );

    return noStoreJson({
      ok: true,
      clientId: result.clientId,
      oneTimeClientSecret: result.oneTimeClientSecret,
    });
  } catch (err) {
    if (err instanceof AppServiceError) {
      return noStoreJson(
        { error: err.message, code: err.code, ...(err.details ?? {}) },
        err.status,
      );
    }
    return handleAdminRouteError(err, "admin-app-rotate-secret");
  }
}
