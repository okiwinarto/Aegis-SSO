import { getEnv } from "@/lib/env";

export interface PublicAuthConfig {
  brandName: string;
  googleEnabled: boolean;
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
      brandName: process.env.SSO_BRAND_NAME?.trim() || "SSO Oki",
      googleEnabled: false,
    };
  }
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
