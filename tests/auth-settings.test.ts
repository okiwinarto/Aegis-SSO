import { NextRequest } from "next/server";
import { beforeEach, describe, expect, it, vi } from "vitest";
import {
  DEFAULT_AUTH_METHOD_SETTINGS,
  getAuthMethodForPath,
  isAuthMethodEnabled,
  resolveEffectiveAuthMethods,
} from "@/lib/auth/settings";

const mockRequireAdminApi = vi.hoisted(() => vi.fn());
const mockGetAuthMethodSettings = vi.hoisted(() => vi.fn());
const mockUpdateAuthMethodSettings = vi.hoisted(() => vi.fn());
const mockGetEnv = vi.hoisted(() => vi.fn());

vi.mock("@/lib/auth/admin-guard", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/auth/admin-guard")>();
  return {
    ...actual,
    requireAdminApi: mockRequireAdminApi,
  };
});

vi.mock("@/lib/auth/settings", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/auth/settings")>();
  return {
    ...actual,
    getAuthMethodSettings: mockGetAuthMethodSettings,
    updateAuthMethodSettings: mockUpdateAuthMethodSettings,
  };
});

vi.mock("@/lib/env", () => ({
  getEnv: mockGetEnv,
}));

import { AdminGuardError } from "@/lib/auth/admin-guard";
import {
  GET as getAuthSettingsRoute,
  PATCH as patchAuthSettingsRoute,
} from "@/app/api/admin/auth-settings/route";

describe("auth method settings domain helpers", () => {
  it("defaults to Password + Magic Link ON and Email OTP, Passkey, Google OFF", () => {
    expect(DEFAULT_AUTH_METHOD_SETTINGS).toEqual({
      magicLinkEnabled: true,
      emailOtpEnabled: false,
      passkeyEnabled: false,
      googleEnabled: false,
    });

    const effective = resolveEffectiveAuthMethods(DEFAULT_AUTH_METHOD_SETTINGS, {
      GOOGLE_CLIENT_ID: undefined,
      GOOGLE_CLIENT_SECRET: undefined,
    });
    expect(effective).toEqual({
      passwordEnabled: true,
      magicLinkEnabled: true,
      emailOtpEnabled: false,
      passkeyEnabled: false,
      googleConfigured: false,
      googleEnabled: false,
    });
  });

  it("enables effective googleEnabled only when BOTH DB toggle and Google env credentials are set", () => {
    const toggleOnNoEnv = resolveEffectiveAuthMethods(
      { ...DEFAULT_AUTH_METHOD_SETTINGS, googleEnabled: true },
      { GOOGLE_CLIENT_ID: undefined, GOOGLE_CLIENT_SECRET: undefined },
    );
    expect(toggleOnNoEnv.googleConfigured).toBe(false);
    expect(toggleOnNoEnv.googleEnabled).toBe(false);

    const toggleOffWithEnv = resolveEffectiveAuthMethods(
      { ...DEFAULT_AUTH_METHOD_SETTINGS, googleEnabled: false },
      { GOOGLE_CLIENT_ID: "gid", GOOGLE_CLIENT_SECRET: "gsec" },
    );
    expect(toggleOffWithEnv.googleConfigured).toBe(true);
    expect(toggleOffWithEnv.googleEnabled).toBe(false);

    const bothOn = resolveEffectiveAuthMethods(
      { ...DEFAULT_AUTH_METHOD_SETTINGS, googleEnabled: true },
      { GOOGLE_CLIENT_ID: "gid", GOOGLE_CLIENT_SECRET: "gsec" },
    );
    expect(bothOn.googleConfigured).toBe(true);
    expect(bothOn.googleEnabled).toBe(true);
  });

  it("maps Better Auth routes accurately without blocking password login or passkey deletion", () => {
    expect(getAuthMethodForPath("/sign-in/email")).toBeNull();
    expect(getAuthMethodForPath("/passkey/delete-passkey")).toBeNull();
    expect(getAuthMethodForPath("/passkey/list-user-passkeys")).toBeNull();

    expect(getAuthMethodForPath("/sign-in/magic-link")).toBe("magic_link");
    expect(getAuthMethodForPath("/magic-link/verify")).toBe("magic_link");

    expect(getAuthMethodForPath("/email-otp/send-verification-otp")).toBe("email_otp");
    expect(getAuthMethodForPath("/sign-in/email-otp")).toBe("email_otp");
    expect(getAuthMethodForPath("/email-otp/verify-email")).toBe("email_otp");

    expect(getAuthMethodForPath("/passkey/generate-register-options")).toBe("passkey");
    expect(getAuthMethodForPath("/passkey/verify-registration")).toBe("passkey");
    expect(getAuthMethodForPath("/passkey/generate-authenticate-options")).toBe("passkey");
    expect(getAuthMethodForPath("/passkey/verify-authentication")).toBe("passkey");

    expect(getAuthMethodForPath("/sign-in/social")).toBe("google");
    expect(getAuthMethodForPath("/link-social")).toBe("google");
    expect(getAuthMethodForPath("/callback/google")).toBe("google");
    expect(
      getAuthMethodForPath("/callback/:id", { paramId: "google" }),
    ).toBe("google");
    expect(
      getAuthMethodForPath("/callback/:id", {
        requestUrl: "https://aegis.local/api/auth/callback/google?code=123",
      }),
    ).toBe("google");

    const effective = resolveEffectiveAuthMethods(DEFAULT_AUTH_METHOD_SETTINGS, {
      GOOGLE_CLIENT_ID: undefined,
      GOOGLE_CLIENT_SECRET: undefined,
    });
    expect(isAuthMethodEnabled("magic_link", effective)).toBe(true);
    expect(isAuthMethodEnabled("email_otp", effective)).toBe(false);
    expect(isAuthMethodEnabled("passkey", effective)).toBe(false);
    expect(isAuthMethodEnabled("google", effective)).toBe(false);
  });
});

describe("/api/admin/auth-settings", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mockGetEnv.mockReturnValue({
      APP_URL: "https://aegis.local",
      GOOGLE_CLIENT_ID: undefined,
      GOOGLE_CLIENT_SECRET: undefined,
    });
    mockRequireAdminApi.mockResolvedValue({
      session: { id: "sess_1" },
      user: {
        id: "admin_1",
        email: "super@aegis.local",
        userType: "internal",
        systemRole: "super_admin",
      },
    });
    mockGetAuthMethodSettings.mockResolvedValue({
      settings: { ...DEFAULT_AUTH_METHOD_SETTINGS },
      updatedAt: null,
      updatedByUserId: null,
      updatedByEmail: null,
    });
  });

  it("requires super_admin on GET and returns current settings + googleConfigured", async () => {
    const req = new NextRequest("https://aegis.local/api/admin/auth-settings", {
      method: "GET",
    });

    const res = await getAuthSettingsRoute(req);
    expect(res.status).toBe(200);
    expect(mockRequireAdminApi).toHaveBeenCalledWith(req, "super_admin");
    const json = await res.json();
    expect(json.settings).toEqual(DEFAULT_AUTH_METHOD_SETTINGS);
    expect(json.googleConfigured).toBe(false);
    expect(json.effective.passwordEnabled).toBe(true);
  });

  it("rejects regular admin with 403 SUPER_ADMIN_REQUIRED", async () => {
    mockRequireAdminApi.mockRejectedValueOnce(
      new AdminGuardError(
        "Tindakan ini hanya dapat dilakukan oleh Super Admin.",
        403,
        "SUPER_ADMIN_REQUIRED",
      ),
    );

    const req = new NextRequest("https://aegis.local/api/admin/auth-settings", {
      method: "PATCH",
      headers: {
        "content-type": "application/json",
        origin: "https://aegis.local",
      },
      body: JSON.stringify({
        magicLinkEnabled: true,
        emailOtpEnabled: true,
        passkeyEnabled: false,
        googleEnabled: false,
      }),
    });

    const res = await patchAuthSettingsRoute(req);
    expect(res.status).toBe(403);
    const json = await res.json();
    expect(json.code).toBe("SUPER_ADMIN_REQUIRED");
    expect(mockUpdateAuthMethodSettings).not.toHaveBeenCalled();
  });

  it("rejects enabling Google login when GOOGLE_CLIENT_ID/SECRET are not set (400)", async () => {
    const req = new NextRequest("https://aegis.local/api/admin/auth-settings", {
      method: "PATCH",
      headers: {
        "content-type": "application/json",
        origin: "https://aegis.local",
      },
      body: JSON.stringify({
        magicLinkEnabled: true,
        emailOtpEnabled: false,
        passkeyEnabled: false,
        googleEnabled: true,
      }),
    });

    const res = await patchAuthSettingsRoute(req);
    expect(res.status).toBe(400);
    const json = await res.json();
    expect(json.code).toBe("GOOGLE_ENV_MISSING");
    expect(mockUpdateAuthMethodSettings).not.toHaveBeenCalled();
  });

  it("updates login method settings when Super Admin submits valid toggles", async () => {
    mockGetEnv.mockReturnValue({
      APP_URL: "https://aegis.local",
      GOOGLE_CLIENT_ID: "gid",
      GOOGLE_CLIENT_SECRET: "gsec",
    });

    const nextSettings = {
      magicLinkEnabled: false,
      emailOtpEnabled: true,
      passkeyEnabled: true,
      googleEnabled: true,
    };
    const now = new Date("2026-12-30T15:30:00.000Z");
    mockUpdateAuthMethodSettings.mockResolvedValueOnce({
      settings: nextSettings,
      updatedAt: now,
      updatedByUserId: "admin_1",
      updatedByEmail: "super@aegis.local",
    });

    const req = new NextRequest("https://aegis.local/api/admin/auth-settings", {
      method: "PATCH",
      headers: {
        "content-type": "application/json",
        origin: "https://aegis.local",
        "x-forwarded-for": "203.0.113.25",
      },
      body: JSON.stringify(nextSettings),
    });

    const res = await patchAuthSettingsRoute(req);
    expect(res.status).toBe(200);
    expect(mockUpdateAuthMethodSettings).toHaveBeenCalledWith(
      expect.objectContaining({
        settings: nextSettings,
        actorUserId: "admin_1",
      }),
    );

    const json = await res.json();
    expect(json.settings).toEqual(nextSettings);
    expect(json.googleConfigured).toBe(true);
    expect(json.effective.googleEnabled).toBe(true);
    expect(json.updatedByEmail).toBe("super@aegis.local");
  });
});
