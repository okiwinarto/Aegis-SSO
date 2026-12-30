import { eq } from "drizzle-orm";
import { db as defaultDb, type Database } from "@/db";
import { authSettings, user } from "@/db/schema";
import { writeAuditLog as defaultWriteAuditLog } from "@/lib/audit";
import type { AppEnv } from "@/lib/env";
import type { RequestMeta } from "@/lib/invites/service";

export const AUTH_SETTINGS_ROW_ID = "default";

export interface AuthMethodSettings {
  magicLinkEnabled: boolean;
  emailOtpEnabled: boolean;
  passkeyEnabled: boolean;
  googleEnabled: boolean;
}

export interface EffectiveAuthMethods extends AuthMethodSettings {
  passwordEnabled: true;
  googleConfigured: boolean;
}

export interface AuthSettingsRecord {
  settings: AuthMethodSettings;
  updatedAt: Date | null;
  updatedByUserId: string | null;
  updatedByEmail: string | null;
}

export type GatedAuthMethod =
  | "magic_link"
  | "email_otp"
  | "passkey"
  | "google";

export const DEFAULT_AUTH_METHOD_SETTINGS: AuthMethodSettings = {
  magicLinkEnabled: true,
  emailOtpEnabled: false,
  passkeyEnabled: false,
  googleEnabled: false,
};

const MAGIC_LINK_PATHS = new Set<string>([
  "/sign-in/magic-link",
  "/magic-link/verify",
]);

const EMAIL_OTP_PATHS = new Set<string>([
  "/email-otp/send-verification-otp",
  "/sign-in/email-otp",
  "/email-otp/verify-email",
  "/email-otp/verify",
  "/forget-password/email-otp",
  "/email-otp/reset-password",
]);

const PASSKEY_GATED_PATHS = new Set<string>([
  "/passkey/generate-register-options",
  "/passkey/verify-registration",
  "/passkey/generate-authenticate-options",
  "/passkey/verify-authentication",
]);

const GOOGLE_SOCIAL_PATHS = new Set<string>([
  "/sign-in/social",
  "/link-social",
  "/callback/google",
]);

export function isGoogleEnvConfigured(
  env: Pick<AppEnv, "GOOGLE_CLIENT_ID" | "GOOGLE_CLIENT_SECRET">,
): boolean {
  return Boolean(env.GOOGLE_CLIENT_ID && env.GOOGLE_CLIENT_SECRET);
}

export function resolveEffectiveAuthMethods(
  settings: AuthMethodSettings,
  env: Pick<AppEnv, "GOOGLE_CLIENT_ID" | "GOOGLE_CLIENT_SECRET">,
): EffectiveAuthMethods {
  const googleConfigured = isGoogleEnvConfigured(env);
  return {
    passwordEnabled: true,
    magicLinkEnabled: settings.magicLinkEnabled,
    emailOtpEnabled: settings.emailOtpEnabled,
    passkeyEnabled: settings.passkeyEnabled,
    googleConfigured,
    googleEnabled: settings.googleEnabled && googleConfigured,
  };
}

export function getAuthMethodForPath(
  path: string,
  opts?: { paramId?: string; requestUrl?: string },
): GatedAuthMethod | null {
  if (MAGIC_LINK_PATHS.has(path)) {
    return "magic_link";
  }
  if (EMAIL_OTP_PATHS.has(path)) {
    return "email_otp";
  }
  if (PASSKEY_GATED_PATHS.has(path)) {
    return "passkey";
  }
  if (GOOGLE_SOCIAL_PATHS.has(path)) {
    return "google";
  }
  if (path === "/callback/:id") {
    if (opts?.paramId === "google") {
      return "google";
    }
    if (opts?.requestUrl) {
      try {
        const pathname = new URL(opts.requestUrl).pathname;
        if (pathname.endsWith("/callback/google")) {
          return "google";
        }
      } catch {
        // Ignore malformed URL
      }
    }
  }
  return null;
}

export function isAuthMethodEnabled(
  method: GatedAuthMethod,
  effective: EffectiveAuthMethods,
): boolean {
  switch (method) {
    case "magic_link":
      return effective.magicLinkEnabled;
    case "email_otp":
      return effective.emailOtpEnabled;
    case "passkey":
      return effective.passkeyEnabled;
    case "google":
      return effective.googleEnabled;
  }
}

export async function getAuthMethodSettings(deps?: {
  db?: Database;
}): Promise<AuthSettingsRecord> {
  const database = deps?.db ?? defaultDb;

  try {
    const [row] = await database
      .select({
        magicLinkEnabled: authSettings.magicLinkEnabled,
        emailOtpEnabled: authSettings.emailOtpEnabled,
        passkeyEnabled: authSettings.passkeyEnabled,
        googleEnabled: authSettings.googleEnabled,
        updatedAt: authSettings.updatedAt,
        updatedByUserId: authSettings.updatedByUserId,
        updatedByEmail: user.email,
      })
      .from(authSettings)
      .leftJoin(user, eq(authSettings.updatedByUserId, user.id))
      .where(eq(authSettings.id, AUTH_SETTINGS_ROW_ID))
      .limit(1);

    if (!row) {
      return {
        settings: { ...DEFAULT_AUTH_METHOD_SETTINGS },
        updatedAt: null,
        updatedByUserId: null,
        updatedByEmail: null,
      };
    }

    return {
      settings: {
        magicLinkEnabled: row.magicLinkEnabled,
        emailOtpEnabled: row.emailOtpEnabled,
        passkeyEnabled: row.passkeyEnabled,
        googleEnabled: row.googleEnabled,
      },
      updatedAt: row.updatedAt,
      updatedByUserId: row.updatedByUserId,
      updatedByEmail: row.updatedByEmail ?? null,
    };
  } catch (err: unknown) {
    const code =
      typeof err === "object" && err !== null && "code" in err
        ? (err as { code?: unknown }).code
        : typeof err === "object" &&
            err !== null &&
            "cause" in err &&
            typeof (err as { cause?: { code?: unknown } }).cause === "object"
          ? (err as { cause?: { code?: unknown } }).cause?.code
          : undefined;
    if (code === "42P01") {
      return {
        settings: { ...DEFAULT_AUTH_METHOD_SETTINGS },
        updatedAt: null,
        updatedByUserId: null,
        updatedByEmail: null,
      };
    }
    throw err;
  }
}

export interface UpdateAuthMethodSettingsInput {
  settings: AuthMethodSettings;
  actorUserId: string;
  reqMeta?: RequestMeta;
}

export async function updateAuthMethodSettings(
  input: UpdateAuthMethodSettingsInput,
  deps?: {
    db?: Database;
    writeAuditLog?: typeof defaultWriteAuditLog;
    now?: () => Date;
  },
): Promise<AuthSettingsRecord> {
  const database = deps?.db ?? defaultDb;
  const writeAuditLog = deps?.writeAuditLog ?? defaultWriteAuditLog;
  const now = (deps?.now ?? (() => new Date()))();

  const previous = await getAuthMethodSettings({ db: database });

  await database
    .insert(authSettings)
    .values({
      id: AUTH_SETTINGS_ROW_ID,
      magicLinkEnabled: input.settings.magicLinkEnabled,
      emailOtpEnabled: input.settings.emailOtpEnabled,
      passkeyEnabled: input.settings.passkeyEnabled,
      googleEnabled: input.settings.googleEnabled,
      updatedByUserId: input.actorUserId,
      updatedAt: now,
    })
    .onConflictDoUpdate({
      target: authSettings.id,
      set: {
        magicLinkEnabled: input.settings.magicLinkEnabled,
        emailOtpEnabled: input.settings.emailOtpEnabled,
        passkeyEnabled: input.settings.passkeyEnabled,
        googleEnabled: input.settings.googleEnabled,
        updatedByUserId: input.actorUserId,
        updatedAt: now,
      },
    });

  await writeAuditLog({
    eventType: "admin.auth_settings.updated",
    actorUserId: input.actorUserId,
    ipAddress: input.reqMeta?.ipAddress ?? null,
    userAgent: input.reqMeta?.userAgent ?? null,
    outcome: "success",
    metadata: {
      before: previous.settings,
      after: input.settings,
    },
  });

  return getAuthMethodSettings({ db: database });
}
