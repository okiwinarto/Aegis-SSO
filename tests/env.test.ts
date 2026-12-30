import { afterEach, describe, expect, it } from "vitest";
import { getEnv, parseEnv, resetEnvCache } from "@/lib/env";

const BASE_ENV = {
  APP_URL: "https://sso.oki.id",
  DATABASE_URL: "postgresql://postgres:test-password@localhost:5432/sso_oki",
  BETTER_AUTH_SECRET: "a-very-long-test-secret-with-at-least-32-chars",
};

describe("parseEnv", () => {
  afterEach(() => {
    resetEnvCache();
  });

  it("applies default global TTLs, brand name, mail transport, and RP defaults", () => {
    const env = parseEnv(BASE_ENV);

    expect(env.APP_URL).toBe("https://sso.oki.id");
    expect(env.DATABASE_URL).toBe(BASE_ENV.DATABASE_URL);
    expect(env.BETTER_AUTH_SECRET).toBe(BASE_ENV.BETTER_AUTH_SECRET);
    expect(env.SSO_BRAND_NAME).toBe("SSO Oki");
    expect(env.ACCESS_TOKEN_TTL_SECONDS).toBe(900);
    expect(env.SESSION_IDLE_SECONDS).toBe(86400);
    expect(env.SESSION_MAX_AGE_SECONDS).toBe(604800);
    expect(env.MAIL_TRANSPORT).toBe("smtp");
    expect(env.SMTP_PORT).toBe(587);
    expect(env.SMTP_SECURE).toBe(false);
    expect(env.RP_ID).toBe("sso.oki.id");
    expect(env.RP_NAME).toBe("SSO Oki");
  });

  it("coerces numeric TTLs and booleans and strips trailing slash on APP_URL", () => {
    const env = parseEnv({
      ...BASE_ENV,
      APP_URL: "https://sso.example.com/",
      ACCESS_TOKEN_TTL_SECONDS: "600",
      SESSION_IDLE_SECONDS: "3600",
      SESSION_MAX_AGE_SECONDS: "172800",
      MAIL_TRANSPORT: "resend",
      SMTP_PORT: "465",
      SMTP_SECURE: "true",
      RESEND_API_KEY: "re_test_key",
      GOOGLE_CLIENT_ID: "google-id.apps.googleusercontent.com",
      GOOGLE_CLIENT_SECRET: "google-secret",
      RP_ID: "example.com",
      RP_NAME: "Workspace SSO",
    });

    expect(env.APP_URL).toBe("https://sso.example.com");
    expect(env.ACCESS_TOKEN_TTL_SECONDS).toBe(600);
    expect(env.SESSION_IDLE_SECONDS).toBe(3600);
    expect(env.SESSION_MAX_AGE_SECONDS).toBe(172800);
    expect(env.MAIL_TRANSPORT).toBe("resend");
    expect(env.SMTP_PORT).toBe(465);
    expect(env.SMTP_SECURE).toBe(true);
    expect(env.RESEND_API_KEY).toBe("re_test_key");
    expect(env.GOOGLE_CLIENT_ID).toBe("google-id.apps.googleusercontent.com");
    expect(env.GOOGLE_CLIENT_SECRET).toBe("google-secret");
    expect(env.RP_ID).toBe("example.com");
    expect(env.RP_NAME).toBe("Workspace SSO");
  });

  it("accepts optional Google OAuth and Resend vars as omitted or empty strings", () => {
    const env = parseEnv({
      ...BASE_ENV,
      GOOGLE_CLIENT_ID: "",
      GOOGLE_CLIENT_SECRET: undefined,
      RESEND_API_KEY: "   ",
    });

    expect(env.GOOGLE_CLIENT_ID).toBeUndefined();
    expect(env.GOOGLE_CLIENT_SECRET).toBeUndefined();
    expect(env.RESEND_API_KEY).toBeUndefined();
  });

  it("rejects missing DATABASE_URL, BETTER_AUTH_SECRET shorter than 32 chars, or invalid APP_URL", () => {
    expect(() =>
      parseEnv({
        APP_URL: BASE_ENV.APP_URL,
        BETTER_AUTH_SECRET: BASE_ENV.BETTER_AUTH_SECRET,
      }),
    ).toThrow(/DATABASE_URL/i);

    expect(() =>
      parseEnv({
        ...BASE_ENV,
        BETTER_AUTH_SECRET: "too-short-secret",
      }),
    ).toThrow(/BETTER_AUTH_SECRET/i);

    expect(() =>
      parseEnv({
        ...BASE_ENV,
        APP_URL: "not-a-valid-url",
      }),
    ).toThrow(/APP_URL/i);
  });

  it("rejects out-of-range ACCESS_TOKEN_TTL_SECONDS or mismatched Google credentials", () => {
    expect(() =>
      parseEnv({
        ...BASE_ENV,
        ACCESS_TOKEN_TTL_SECONDS: "30",
      }),
    ).toThrow(/ACCESS_TOKEN_TTL_SECONDS/i);

    expect(() =>
      parseEnv({
        ...BASE_ENV,
        ACCESS_TOKEN_TTL_SECONDS: "7200",
      }),
    ).toThrow(/ACCESS_TOKEN_TTL_SECONDS/i);

    expect(() =>
      parseEnv({
        ...BASE_ENV,
        GOOGLE_CLIENT_ID: "only-client-id",
      }),
    ).toThrow(/GOOGLE_CLIENT_SECRET/i);
  });

  it("caches parsed process.env lazily in getEnv() until resetEnvCache()", () => {
    const prev = {
      APP_URL: process.env.APP_URL,
      DATABASE_URL: process.env.DATABASE_URL,
      BETTER_AUTH_SECRET: process.env.BETTER_AUTH_SECRET,
      SSO_BRAND_NAME: process.env.SSO_BRAND_NAME,
    };

    try {
      process.env.APP_URL = BASE_ENV.APP_URL;
      process.env.DATABASE_URL = BASE_ENV.DATABASE_URL;
      process.env.BETTER_AUTH_SECRET = BASE_ENV.BETTER_AUTH_SECRET;
      process.env.SSO_BRAND_NAME = "SSO Cached";

      const first = getEnv();
      process.env.SSO_BRAND_NAME = "SSO Mutated";
      const second = getEnv();

      expect(first).toBe(second);
      expect(second.SSO_BRAND_NAME).toBe("SSO Cached");

      resetEnvCache();
      expect(getEnv().SSO_BRAND_NAME).toBe("SSO Mutated");
    } finally {
      for (const [key, value] of Object.entries(prev)) {
        if (value === undefined) delete process.env[key];
        else process.env[key] = value;
      }
      resetEnvCache();
    }
  });
});
