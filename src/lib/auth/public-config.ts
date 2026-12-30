import { getEnv } from "@/lib/env";
import {
  DEFAULT_AUTH_METHOD_SETTINGS,
  getAuthMethodSettings,
  resolveEffectiveAuthMethods,
  type EffectiveAuthMethods,
} from "./settings";

export interface PublicAuthConfig {
  brandName: string;
  googleEnabled: boolean;
}

export interface PublicAuthConfigWithMethods extends PublicAuthConfig {
  authMethods: EffectiveAuthMethods;
}

export function getPublicAuthConfig(): PublicAuthConfig {
  try {
    const env = getEnv();
    return {
      brandName: env.SSO_BRAND_NAME,
      googleEnabled: Boolean(env.GOOGLE_CLIENT_ID && env.GOOGLE_CLIENT_SECRET),
    };
  } catch {
    return {
      brandName: process.env.SSO_BRAND_NAME?.trim() || "Aegis",
      googleEnabled: false,
    };
  }
}

export async function getPublicAuthConfigWithMethods(): Promise<PublicAuthConfigWithMethods> {
  const base = getPublicAuthConfig();
  let envForGoogle: { GOOGLE_CLIENT_ID?: string; GOOGLE_CLIENT_SECRET?: string } =
    {};
  try {
    const env = getEnv();
    envForGoogle = {
      GOOGLE_CLIENT_ID: env.GOOGLE_CLIENT_ID,
      GOOGLE_CLIENT_SECRET: env.GOOGLE_CLIENT_SECRET,
    };
  } catch {
    envForGoogle = {};
  }

  let stored = DEFAULT_AUTH_METHOD_SETTINGS;
  try {
    const record = await getAuthMethodSettings();
    stored = record.settings;
  } catch {
    stored = DEFAULT_AUTH_METHOD_SETTINGS;
  }

  const authMethods = resolveEffectiveAuthMethods(stored, envForGoogle);
  return {
    brandName: base.brandName,
    googleEnabled: authMethods.googleEnabled,
    authMethods,
  };
}

export function firstSearchParam(
  value: string | string[] | undefined,
): string | null {
  if (typeof value === "string") {
    return value;
  }
  if (Array.isArray(value) && typeof value[0] === "string") {
    return value[0];
  }
  return null;
}

export function sanitizeSlugLabel(raw: string | null): string | null {
  if (!raw) {
    return null;
  }
  const cleaned = raw.trim().slice(0, 80);
  if (!/^[a-zA-Z0-9][a-zA-Z0-9_-]*$/.test(cleaned)) {
    return null;
  }
  return cleaned;
}
