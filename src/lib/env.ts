import { z } from "zod";

const emptyToUndefined = (value: unknown): unknown => {
  if (typeof value === "string") {
    const trimmed = value.trim();
    return trimmed === "" ? undefined : trimmed;
  }
  return value;
};

const optionalString = z.preprocess(emptyToUndefined, z.string().min(1).optional());

const optionalInt = (fallback: number, min: number, max?: number) => {
  let schema = z.coerce.number().int().min(min);
  if (max !== undefined) {
    schema = schema.max(max);
  }
  return z.preprocess(emptyToUndefined, schema.default(fallback));
};

const optionalBoolean = (fallback: boolean) =>
  z.preprocess((value) => {
    if (typeof value === "boolean") return value;
    if (typeof value === "string") {
      const normalized = value.trim().toLowerCase();
      if (normalized === "" ) return undefined;
      if (normalized === "true" || normalized === "1") return true;
      if (normalized === "false" || normalized === "0") return false;
    }
    return value;
  }, z.boolean().default(fallback));

const rawEnvSchema = z
  .object({
    NODE_ENV: z.preprocess(
      emptyToUndefined,
      z.enum(["development", "test", "production"]).default("development"),
    ),
    APP_URL: z.preprocess(
      emptyToUndefined,
      z
        .url({ message: "APP_URL must be a valid HTTP(S) URL" })
        .refine((val) => val.startsWith("http://") || val.startsWith("https://"), {
          message: "APP_URL must use http:// or https://",
        }),
    ),
    DATABASE_URL: z.preprocess(
      emptyToUndefined,
      z.string().min(1, "DATABASE_URL is required"),
    ),
    BETTER_AUTH_SECRET: z.preprocess(
      emptyToUndefined,
      z
        .string()
        .min(32, "BETTER_AUTH_SECRET must be at least 32 characters long"),
    ),
    SSO_BRAND_NAME: z.preprocess(
      emptyToUndefined,
      z.string().min(1).default("SSO Oki"),
    ),
    ACCESS_TOKEN_TTL_SECONDS: optionalInt(900, 60, 3600),
    SESSION_IDLE_SECONDS: optionalInt(86400, 60),
    SESSION_MAX_AGE_SECONDS: optionalInt(604800, 60),
    MAIL_TRANSPORT: z.preprocess(
      emptyToUndefined,
      z.enum(["smtp", "resend"]).default("smtp"),
    ),
    MAIL_FROM: z.preprocess(
      emptyToUndefined,
      z.string().min(1).default("SSO Oki <noreply@localhost>"),
    ),
    SMTP_HOST: optionalString,
    SMTP_PORT: optionalInt(587, 1, 65535),
    SMTP_SECURE: optionalBoolean(false),
    SMTP_USER: optionalString,
    SMTP_PASS: optionalString,
    RESEND_API_KEY: optionalString,
    GOOGLE_CLIENT_ID: optionalString,
    GOOGLE_CLIENT_SECRET: optionalString,
    RP_ID: optionalString,
    RP_NAME: optionalString,
  })
  .superRefine((data, ctx) => {
    const hasGoogleId = Boolean(data.GOOGLE_CLIENT_ID);
    const hasGoogleSecret = Boolean(data.GOOGLE_CLIENT_SECRET);

    if (hasGoogleId && !hasGoogleSecret) {
      ctx.addIssue({
        code: "custom",
        path: ["GOOGLE_CLIENT_SECRET"],
        message: "GOOGLE_CLIENT_SECRET is required when GOOGLE_CLIENT_ID is set",
      });
    }
    if (hasGoogleSecret && !hasGoogleId) {
      ctx.addIssue({
        code: "custom",
        path: ["GOOGLE_CLIENT_ID"],
        message: "GOOGLE_CLIENT_ID is required when GOOGLE_CLIENT_SECRET is set",
      });
    }
    if (data.SESSION_MAX_AGE_SECONDS < data.SESSION_IDLE_SECONDS) {
      ctx.addIssue({
        code: "custom",
        path: ["SESSION_MAX_AGE_SECONDS"],
        message: "SESSION_MAX_AGE_SECONDS must be >= SESSION_IDLE_SECONDS",
      });
    }
  });

export interface AppEnv {
  NODE_ENV: "development" | "test" | "production";
  APP_URL: string;
  DATABASE_URL: string;
  BETTER_AUTH_SECRET: string;
  SSO_BRAND_NAME: string;
  ACCESS_TOKEN_TTL_SECONDS: number;
  SESSION_IDLE_SECONDS: number;
  SESSION_MAX_AGE_SECONDS: number;
  MAIL_TRANSPORT: "smtp" | "resend";
  MAIL_FROM: string;
  SMTP_HOST?: string;
  SMTP_PORT: number;
  SMTP_SECURE: boolean;
  SMTP_USER?: string;
  SMTP_PASS?: string;
  RESEND_API_KEY?: string;
  GOOGLE_CLIENT_ID?: string;
  GOOGLE_CLIENT_SECRET?: string;
  RP_ID: string;
  RP_NAME: string;
}

export function parseEnv(raw: Record<string, string | undefined>): AppEnv {
  const result = rawEnvSchema.safeParse(raw);

  if (!result.success) {
    const details = result.error.issues
      .map((issue) => `${issue.path.join(".") || "env"}: ${issue.message}`)
      .join("; ");
    throw new Error(`Invalid environment configuration: ${details}`);
  }

  const data = result.data;
  const normalizedAppUrl = data.APP_URL.replace(/\/+$/, "");
  const defaultRpId = new URL(normalizedAppUrl).hostname;

  return {
    NODE_ENV: data.NODE_ENV,
    APP_URL: normalizedAppUrl,
    DATABASE_URL: data.DATABASE_URL,
    BETTER_AUTH_SECRET: data.BETTER_AUTH_SECRET,
    SSO_BRAND_NAME: data.SSO_BRAND_NAME,
    ACCESS_TOKEN_TTL_SECONDS: data.ACCESS_TOKEN_TTL_SECONDS,
    SESSION_IDLE_SECONDS: data.SESSION_IDLE_SECONDS,
    SESSION_MAX_AGE_SECONDS: data.SESSION_MAX_AGE_SECONDS,
    MAIL_TRANSPORT: data.MAIL_TRANSPORT,
    MAIL_FROM: data.MAIL_FROM,
    SMTP_HOST: data.SMTP_HOST,
    SMTP_PORT: data.SMTP_PORT,
    SMTP_SECURE: data.SMTP_SECURE,
    SMTP_USER: data.SMTP_USER,
    SMTP_PASS: data.SMTP_PASS,
    RESEND_API_KEY: data.RESEND_API_KEY,
    GOOGLE_CLIENT_ID: data.GOOGLE_CLIENT_ID,
    GOOGLE_CLIENT_SECRET: data.GOOGLE_CLIENT_SECRET,
    RP_ID: data.RP_ID ?? defaultRpId,
    RP_NAME: data.RP_NAME ?? data.SSO_BRAND_NAME,
  };
}

let cachedEnv: AppEnv | null = null;

export function getEnv(): AppEnv {
  if (!cachedEnv) {
    cachedEnv = parseEnv(process.env);
  }
  return cachedEnv;
}

export function resetEnvCache(): void {
  cachedEnv = null;
}
