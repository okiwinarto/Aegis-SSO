import type { NextRequest } from "next/server";
import { z } from "zod";
import { APP_AUDIENCES, APP_MODES } from "@/db/schema";
import { noStoreJson, readJsonBody } from "@/lib/account/api-guard";
import { getRequestMeta } from "@/lib/audit";
import {
  AppServiceError,
  createPortalApp,
  listAdminApps,
} from "@/lib/apps/service";
import { handleAdminRouteError, requireAdminApi } from "@/lib/auth/admin-guard";

export const dynamic = "force-dynamic";

const createAppSchema = z.object({
  name: z.string().min(1, "Nama aplikasi wajib diisi.").max(100),
  slug: z.string().min(1, "Slug aplikasi wajib diisi.").max(64),
  description: z.string().max(500).optional().nullable(),
  category: z.string().max(60).optional(),
  stackLabel: z.string().max(60).optional().nullable(),
  iconText: z.string().min(1, "Teks ikon wajib diisi.").max(6),
  iconUrl: z.string().max(500).optional().nullable(),
  accentColor: z.string().max(16).optional(),
  mode: z.enum(APP_MODES),
  audience: z.enum(APP_AUDIENCES),
  launchUrl: z.string().min(1, "Launch URL wajib diisi.").max(500),
  redirectUris: z.array(z.string().max(500)).max(20).optional(),
  postLogoutRedirectUris: z.array(z.string().max(500)).max(20).optional(),
  backchannelLogoutUri: z.string().max(500).optional().nullable(),
  allowOfflineAccess: z.boolean().optional(),
  availableRoles: z.array(z.string().max(64)).max(30).optional(),
  defaultRole: z.string().max(64).optional(),
  status: z.enum(["active", "maintenance"]).optional(),
  sortOrder: z.number().int().min(0).max(9999).optional(),
});

export async function GET(request: NextRequest) {
  try {
    await requireAdminApi(request, "admin");
    const apps = await listAdminApps();
    return noStoreJson({ apps });
  } catch (err) {
    return handleAdminRouteError(err, "admin-apps-get");
  }
}

export async function POST(request: NextRequest) {
  try {
    const actor = await requireAdminApi(request, "admin");

    const bodyResult = await readJsonBody(request);
    if (!bodyResult.ok) {
      return bodyResult.response;
    }

    const parsed = createAppSchema.safeParse(bodyResult.data);
    if (!parsed.success) {
      return noStoreJson(
        { error: parsed.error.issues[0]?.message ?? "Data aplikasi tidak valid." },
        400,
      );
    }

    const reqMeta = getRequestMeta(request.headers);
    const result = await createPortalApp(
      parsed.data,
      { id: actor.user.id, systemRole: actor.user.systemRole },
      request.headers,
      reqMeta,
    );

    return noStoreJson(
      {
        ok: true,
        app: result.app,
        ...(result.oneTimeClientSecret
          ? { oneTimeClientSecret: result.oneTimeClientSecret }
          : {}),
      },
      201,
    );
  } catch (err) {
    if (err instanceof AppServiceError) {
      return noStoreJson(
        { error: err.message, code: err.code, ...(err.details ?? {}) },
        err.status,
      );
    }
    return handleAdminRouteError(err, "admin-apps-post");
  }
}
