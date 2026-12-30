import { type NextRequest } from "next/server";
import { z } from "zod";
import { noStoreJson, readJsonBody } from "@/lib/account/api-guard";
import { getRequestMeta } from "@/lib/audit";
import { handleAdminRouteError, requireAdminApi } from "@/lib/auth/admin-guard";
import {
  getAuthMethodSettings,
  isGoogleEnvConfigured,
  resolveEffectiveAuthMethods,
  updateAuthMethodSettings,
} from "@/lib/auth/settings";
import { getEnv } from "@/lib/env";

const patchAuthSettingsSchema = z.object({
  magicLinkEnabled: z.boolean(),
  emailOtpEnabled: z.boolean(),
  passkeyEnabled: z.boolean(),
  googleEnabled: z.boolean(),
});

export async function GET(request: NextRequest) {
  try {
    await requireAdminApi(request, "super_admin");
    const env = getEnv();
    const record = await getAuthMethodSettings();
    const effective = resolveEffectiveAuthMethods(record.settings, env);

    return noStoreJson({
      settings: record.settings,
      effective,
      googleConfigured: effective.googleConfigured,
      updatedAt: record.updatedAt ? record.updatedAt.toISOString() : null,
      updatedByEmail: record.updatedByEmail,
    });
  } catch (err) {
    return handleAdminRouteError(err, "admin-auth-settings-get");
  }
}

export async function PATCH(request: NextRequest) {
  try {
    const admin = await requireAdminApi(request, "super_admin");
    const body = await readJsonBody(request);
    if (!body.ok) {
      return body.response;
    }

    const parsed = patchAuthSettingsSchema.safeParse(body.data);
    if (!parsed.success) {
      return noStoreJson(
        {
          error: "Data pengaturan login tidak valid.",
          code: "INVALID_INPUT",
        },
        400,
      );
    }

    const env = getEnv();
    const googleConfigured = isGoogleEnvConfigured(env);
    if (parsed.data.googleEnabled && !googleConfigured) {
      return noStoreJson(
        {
          error:
            "Login Google tidak dapat diaktifkan sebelum GOOGLE_CLIENT_ID dan GOOGLE_CLIENT_SECRET dikonfigurasi di environment server.",
          code: "GOOGLE_ENV_MISSING",
        },
        400,
      );
    }

    const updated = await updateAuthMethodSettings({
      settings: parsed.data,
      actorUserId: admin.user.id,
      reqMeta: getRequestMeta(request.headers),
    });
    const effective = resolveEffectiveAuthMethods(updated.settings, env);

    return noStoreJson({
      settings: updated.settings,
      effective,
      googleConfigured,
      updatedAt: updated.updatedAt ? updated.updatedAt.toISOString() : null,
      updatedByEmail: updated.updatedByEmail,
    });
  } catch (err) {
    return handleAdminRouteError(err, "admin-auth-settings-patch");
  }
}
