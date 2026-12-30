import type { NextRequest } from "next/server";
import { z } from "zod";
import { APP_AUDIENCES, APP_MODES, APP_STATUSES } from "@/db/schema";
import { noStoreJson, readJsonBody } from "@/lib/account/api-guard";
import {
  AppServiceError,
  getAdminAppDetail,
  updatePortalApp,
} from "@/lib/apps/service";
import { getRequestMeta } from "@/lib/audit";
import { handleAdminRouteError, requireAdminApi } from "@/lib/auth/admin-guard";

export const dynamic = "force-dynamic";

const updateAppSchema = z
  .object({
    name: z.string().min(1).max(100).optional(),
    description: z.string().max(500).optional().nullable(),
    category: z.string().min(1).max(60).optional(),
    stackLabel: z.string().max(60).optional().nullable(),
    iconText: z.string().min(1).max(6).optional(),
    iconUrl: z.string().max(500).optional().nullable(),
    accentColor: z.string().max(16).optional(),
    mode: z.enum(APP_MODES).optional(),
    audience: z.enum(APP_AUDIENCES).optional(),
    launchUrl: z.string().min(1).max(500).optional(),
    redirectUris: z.array(z.string().max(500)).max(20).optional(),
    postLogoutRedirectUris: z.array(z.string().max(500)).max(20).optional(),
    backchannelLogoutUri: z.string().max(500).optional().nullable(),
    allowOfflineAccess: z.boolean().optional(),
    availableRoles: z.array(z.string().max(64)).max(30).optional(),
    defaultRole: z.string().max(64).optional(),
    status: z.enum(APP_STATUSES).optional(),
    sortOrder: z.number().int().min(0).max(9999).optional(),
  })
  .strict();

interface RouteContext {
  params: Promise<{ id: string }>;
}

export async function GET(request: NextRequest, context: RouteContext) {
  try {
    await requireAdminApi(request, "admin");
    const { id } = await context.params;
    const appId = id.trim();
    if (!appId || appId.length > 128) {
      return noStoreJson({ error: "ID aplikasi tidak valid." }, 400);
    }

    const detail = await getAdminAppDetail(appId);
    if (!detail) {
      return noStoreJson({ error: "Aplikasi tidak ditemukan." }, 404);
    }

    return noStoreJson({ app: detail });
  } catch (err) {
    return handleAdminRouteError(err, "admin-app-get");
  }
}

export async function PATCH(request: NextRequest, context: RouteContext) {
  try {
    const actor = await requireAdminApi(request, "admin");
    const { id } = await context.params;
    const appId = id.trim();
    if (!appId || appId.length > 128) {
      return noStoreJson({ error: "ID aplikasi tidak valid." }, 400);
    }

    const bodyResult = await readJsonBody(request);
    if (!bodyResult.ok) {
      return bodyResult.response;
    }

    const parsed = updateAppSchema.safeParse(bodyResult.data);
    if (!parsed.success) {
      return noStoreJson(
        { error: parsed.error.issues[0]?.message ?? "Data perubahan tidak valid." },
        400,
      );
    }

    const reqMeta = getRequestMeta(request.headers);
    const result = await updatePortalApp(
      appId,
      parsed.data,
      { id: actor.user.id, systemRole: actor.user.systemRole },
      request.headers,
      reqMeta,
    );

    return noStoreJson({
      ok: true,
      app: result.app,
      purgedExternalCount: result.purgedExternalCount,
      ...(result.oneTimeClientSecret
        ? { oneTimeClientSecret: result.oneTimeClientSecret }
        : {}),
    });
  } catch (err) {
    if (err instanceof AppServiceError) {
      return noStoreJson(
        { error: err.message, code: err.code, ...(err.details ?? {}) },
        err.status,
      );
    }
    return handleAdminRouteError(err, "admin-app-patch");
  }
}
