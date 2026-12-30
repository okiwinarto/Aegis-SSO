import { makeSignature } from "better-auth/crypto";
import { describe, expect, it, vi } from "vitest";
import {
  extractAuthorizeParams,
  getVerifiedSession,
  isSessionPastMaxAge,
  sanitizeRelativeNextPath,
  shouldInterceptForMandatoryTotp,
  stripSessionCookiesFromHeaders,
  validateInviteOnlyUserAccess,
} from "@/lib/auth/mfa-gate";
import {
  extractPendingVerifyNextPath,
  resolveLoginNextPath,
} from "@/lib/auth/oauth-return";
import { buildTwoFactorRedirectUrl } from "@/lib/auth/redirects";

describe("shouldInterceptForMandatoryTotp", () => {
  it("intercepts magic-link, email-otp, and google callback when twoFactorEnabled is true", () => {
    expect(
      shouldInterceptForMandatoryTotp("/magic-link/verify", {
        twoFactorEnabled: true,
      }),
    ).toBe(true);
    expect(
      shouldInterceptForMandatoryTotp("/email-otp/verify", {
        twoFactorEnabled: true,
      }),
    ).toBe(true);
    expect(
      shouldInterceptForMandatoryTotp("/sign-in/email-otp", {
        twoFactorEnabled: true,
      }),
    ).toBe(true);
    expect(
      shouldInterceptForMandatoryTotp("/email-otp/verify-email", {
        twoFactorEnabled: true,
      }),
    ).toBe(true);
    expect(
      shouldInterceptForMandatoryTotp("/callback/google", {
        twoFactorEnabled: true,
      }),
    ).toBe(true);
  });

  it("does NOT intercept passkey authentication, native password sign-in, or TOTP verify", () => {
    expect(
      shouldInterceptForMandatoryTotp("/passkey/verify-authentication", {
        twoFactorEnabled: true,
      }),
    ).toBe(false);
    expect(
      shouldInterceptForMandatoryTotp("/sign-in/email", {
        twoFactorEnabled: true,
      }),
    ).toBe(false);
    expect(
      shouldInterceptForMandatoryTotp("/two-factor/verify-totp", {
        twoFactorEnabled: true,
      }),
    ).toBe(false);
  });

  it("does NOT intercept any path when twoFactorEnabled is false", () => {
    for (const path of [
      "/magic-link/verify",
      "/email-otp/verify",
      "/sign-in/email-otp",
      "/callback/google",
      "/passkey/verify-authentication",
    ]) {
      expect(
        shouldInterceptForMandatoryTotp(path, { twoFactorEnabled: false }),
      ).toBe(false);
    }
  });
});

describe("getVerifiedSession", () => {
  const baseUser = {
    id: "user-1",
    email: "alice@example.com",
    name: "Alice",
    userType: "internal" as const,
    systemRole: "user" as const,
    status: "active" as const,
    twoFactorEnabled: true,
  };

  const baseSession = {
    id: "sess-1",
    userId: "user-1",
    token: "tok-1",
    createdAt: new Date("2026-12-30T00:00:00Z"),
    expiresAt: new Date("2026-12-31T00:00:00Z"),
    mfaVerifiedAt: new Date("2026-12-30T00:05:00Z"),
    authMethod: "totp",
  };

  const now = () => new Date("2026-12-30T01:00:00Z");

  it("returns unauthenticated when no session exists", async () => {
    const res = await getVerifiedSession(new Headers(), {
      getSession: async () => null,
      now,
    });
    expect(res).toEqual({ state: "unauthenticated" });
  });

  it("returns unauthenticated when session exceeded absolute max age", async () => {
    const oldSession = {
      ...baseSession,
      createdAt: new Date("2026-12-20T00:00:00Z"),
    };
    const res = await getVerifiedSession(new Headers(), {
      getSession: async () => ({ session: oldSession, user: baseUser }),
      now,
      maxAgeSeconds: 604800,
    });
    expect(res).toEqual({ state: "unauthenticated" });
  });

  it("returns suspended for suspended or invited users", async () => {
    for (const status of ["suspended", "invited"] as const) {
      const user = { ...baseUser, status };
      const res = await getVerifiedSession(new Headers(), {
        getSession: async () => ({ session: baseSession, user }),
        now,
      });
      expect(res).toEqual({ state: "suspended", session: baseSession, user });
    }
  });

  it("returns needs_mfa_setup when twoFactorEnabled is false or null", async () => {
    for (const twoFactorEnabled of [false, null]) {
      const user = { ...baseUser, twoFactorEnabled };
      const res = await getVerifiedSession(new Headers(), {
        getSession: async () => ({ session: baseSession, user }),
        now,
      });
      expect(res).toEqual({
        state: "needs_mfa_setup",
        session: baseSession,
        user,
      });
    }
  });

  it("returns needs_mfa_verify when twoFactorEnabled is true but mfaVerifiedAt is missing", async () => {
    const session = { ...baseSession, mfaVerifiedAt: null, authMethod: null };
    const res = await getVerifiedSession(new Headers(), {
      getSession: async () => ({ session, user: baseUser }),
      now,
    });
    expect(res).toEqual({
      state: "needs_mfa_verify",
      session,
      user: baseUser,
    });
  });

  it("returns authenticated when active, twoFactorEnabled is true, and mfaVerifiedAt is set", async () => {
    const res = await getVerifiedSession(new Headers(), {
      getSession: async () => ({ session: baseSession, user: baseUser }),
      now,
    });
    expect(res).toEqual({
      state: "authenticated",
      session: baseSession,
      user: baseUser,
    });
  });
});

describe("validateInviteOnlyUserAccess (Review Focus #2)", () => {
  const activeUser = {
    id: "user-active",
    email: "alice.smith@example.com",
    name: "Alice Smith",
    status: "active" as const,
    userType: "internal" as const,
    systemRole: "user" as const,
    emailVerified: true,
    twoFactorEnabled: true,
  };

  it("normalizes mixed-case and whitespace emails and allows matching active user", async () => {
    const findUserByNormalizedEmail = vi.fn().mockResolvedValue(activeUser);

    const res = await validateInviteOnlyUserAccess(
      "  Alice.Smith@Example.COM \t",
      { findUserByNormalizedEmail },
    );

    expect(findUserByNormalizedEmail).toHaveBeenCalledWith(
      "alice.smith@example.com",
    );
    expect(res).toEqual({ allowed: true, user: activeUser });
  });

  it("rejects uninvited emails after normalization", async () => {
    const findUserByNormalizedEmail = vi.fn().mockResolvedValue(null);

    const res = await validateInviteOnlyUserAccess(" Stranger@Example.COM ", {
      findUserByNormalizedEmail,
    });

    expect(findUserByNormalizedEmail).toHaveBeenCalledWith(
      "stranger@example.com",
    );
    expect(res).toEqual({ allowed: false, reason: "not_invited" });
  });

  it("rejects suspended users even with mixed-case/whitespace email", async () => {
    const findUserByNormalizedEmail = vi.fn().mockResolvedValue({
      ...activeUser,
      status: "suspended" as const,
    });

    const res = await validateInviteOnlyUserAccess("  ALICE.SMITH@example.com", {
      findUserByNormalizedEmail,
    });

    expect(findUserByNormalizedEmail).toHaveBeenCalledWith(
      "alice.smith@example.com",
    );
    expect(res).toEqual({ allowed: false, reason: "suspended" });
  });

  it("rejects invited-but-not-accepted users", async () => {
    const findUserByNormalizedEmail = vi.fn().mockResolvedValue({
      ...activeUser,
      status: "invited" as const,
    });

    const res = await validateInviteOnlyUserAccess("alice.smith@example.com", {
      findUserByNormalizedEmail,
    });

    expect(res).toEqual({ allowed: false, reason: "invite_not_accepted" });
  });

  it("rejects invalid or empty email without querying DB", async () => {
    const findUserByNormalizedEmail = vi.fn();

    expect(
      await validateInviteOnlyUserAccess("   not-an-email  ", {
        findUserByNormalizedEmail,
      }),
    ).toEqual({ allowed: false, reason: "invalid_email" });
    expect(findUserByNormalizedEmail).not.toHaveBeenCalled();
  });
});

describe("cookie and redirect helpers", () => {
  it("strips provisional session cookies while preserving unrelated cookies", () => {
    const headers = new Headers();
    headers.append(
      "set-cookie",
      "better-auth.session_token=secret.sig; Path=/; HttpOnly",
    );
    headers.append(
      "set-cookie",
      "better-auth.session_data=cached; Path=/; HttpOnly",
    );
    headers.append(
      "set-cookie",
      "__Secure-better-auth.session_token=sec.sig; Path=/; HttpOnly; Secure",
    );
    headers.append(
      "set-cookie",
      "better-auth.two_factor=2fa-abc.sig; Path=/; HttpOnly",
    );

    stripSessionCookiesFromHeaders(headers, [
      "better-auth.session_token",
      "better-auth.session_data",
      "__Secure-better-auth.session_token",
    ]);

    const remaining = headers.getSetCookie();
    expect(remaining).toEqual([
      "better-auth.two_factor=2fa-abc.sig; Path=/; HttpOnly",
    ]);
  });

  it("allows safe relative next paths and blocks open redirects", () => {
    expect(
      sanitizeRelativeNextPath("/api/auth/oauth2/authorize?client_id=abc"),
    ).toBe("/api/auth/oauth2/authorize?client_id=abc");
    expect(sanitizeRelativeNextPath("//evil.example/phish")).toBe("/");
    expect(sanitizeRelativeNextPath("https://evil.example/phish")).toBe("/");
    expect(sanitizeRelativeNextPath("/\\evil.example")).toBe("/");
    expect(sanitizeRelativeNextPath("javascript:alert(1)")).toBe("/");
    expect(sanitizeRelativeNextPath(undefined)).toBe("/");
  });

  it("checks absolute session max age accurately", () => {
    const createdAt = new Date("2026-12-20T00:00:00Z");
    const withinLimit = new Date("2026-12-26T23:59:59Z").getTime();
    const pastLimit = new Date("2026-12-27T00:00:01Z").getTime();
    expect(isSessionPastMaxAge(createdAt, withinLimit, 604800)).toBe(false);
    expect(isSessionPastMaxAge(createdAt, pastLimit, 604800)).toBe(true);
    expect(isSessionPastMaxAge(null, pastLimit, 604800)).toBe(false);
  });

  it("reconstructs /api/auth/oauth2/authorize nextPath from ctx.query on resumed flows", () => {
    const resumed = extractAuthorizeParams({
      request: new Request(
        "https://sso.example.com/api/auth/callback/google?code=secret-google-code&state=gstate",
      ),
      query: {
        client_id: "portal-app",
        redirect_uri: "https://app.example.com/cb",
        response_type: "code",
        scope: "openid profile email",
        state: "app-state",
      },
    });
    expect(resumed.clientId).toBe("portal-app");
    expect(resumed.scopes).toEqual(["openid", "profile", "email"]);
    expect(resumed.nextPath).toBe(
      "/api/auth/oauth2/authorize?client_id=portal-app&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcb&response_type=code&scope=openid+profile+email&state=app-state",
    );
    expect(resumed.nextPath).not.toContain("callback/google");
    expect(resumed.nextPath).not.toContain("secret-google-code");

    const direct = extractAuthorizeParams({
      request: new Request(
        "https://sso.example.com/api/auth/oauth2/authorize?client_id=direct-app&scope=openid%20email",
      ),
    });
    expect(direct.clientId).toBe("direct-app");
    expect(direct.scopes).toEqual(["openid", "email"]);
    expect(direct.nextPath).toBe(
      "/api/auth/oauth2/authorize?client_id=direct-app&scope=openid%20email",
    );
  });
});

async function signOAuthLoginQuery(
  rawEntries: Record<string, string>,
  secret: string,
  expOffsetSeconds = 600,
): Promise<Record<string, string | string[]>> {
  const params = new URLSearchParams(rawEntries);
  params.set("exp", String(Math.floor(Date.now() / 1000) + expOffsetSeconds));
  params.set("ba_iat", String(Date.now()));
  const paramNames = [...new Set([...params.keys(), "ba_param"])].sort();
  for (const name of paramNames) {
    params.append("ba_param", name);
  }
  const canonical = new URLSearchParams(
    [...params.entries()].sort(([ka, va], [kb, vb]) =>
      ka < kb ? -1 : ka > kb ? 1 : va < vb ? -1 : va > vb ? 1 : 0,
    ),
  );
  const sig = await makeSignature(canonical.toString(), secret);
  params.set("sig", sig);

  const out: Record<string, string | string[]> = {};
  for (const [key, value] of params.entries()) {
    const existing = out[key];
    if (existing === undefined) {
      out[key] = value;
    } else if (Array.isArray(existing)) {
      existing.push(value);
    } else {
      out[key] = [existing, value];
    }
  }
  return out;
}

describe("SP-initiated OIDC return path helpers", () => {
  const secret = "test-oauth-query-signing-secret-32-chars";

  it("reconstructs /api/auth/oauth2/authorize?next from validly signed OAuth query and strips internal params", async () => {
    const signedParams = await signOAuthLoginQuery(
      {
        response_type: "code",
        client_id: "portal-crm",
        redirect_uri: "https://crm.example.test/auth/callback",
        scope: "openid profile email",
        state: "csrf-state-1",
        code_challenge: "challenge-xyz",
        code_challenge_method: "S256",
        ba_pl: "sess-1",
        ba_qp: "1",
      },
      secret,
    );

    const safeNext = await resolveLoginNextPath(signedParams, { secret });
    expect(safeNext.startsWith("/api/auth/oauth2/authorize?")).toBe(true);
    const parsed = new URL(safeNext, "http://sso.local");
    expect(parsed.searchParams.get("client_id")).toBe("portal-crm");
    expect(parsed.searchParams.get("response_type")).toBe("code");
    expect(parsed.searchParams.get("redirect_uri")).toBe(
      "https://crm.example.test/auth/callback",
    );
    expect(parsed.searchParams.get("code_challenge")).toBe("challenge-xyz");
    expect(parsed.searchParams.get("sig")).toBeNull();
    expect(parsed.searchParams.get("exp")).toBeNull();
    expect(parsed.searchParams.get("ba_iat")).toBeNull();
    expect(parsed.searchParams.get("ba_pl")).toBeNull();
    expect(parsed.searchParams.get("ba_param")).toBeNull();
    expect(parsed.searchParams.get("ba_qp")).toBeNull();
  });

  it("falls back to /portal when signed OAuth params are tampered, expired, or unsigned", async () => {
    const tampered = await signOAuthLoginQuery(
      {
        response_type: "code",
        client_id: "portal-crm",
        redirect_uri: "https://crm.example.test/auth/callback",
      },
      secret,
    );
    tampered.redirect_uri = "https://evil.example.test/steal";
    expect(await resolveLoginNextPath(tampered, { secret })).toBe("/portal");

    const expired = await signOAuthLoginQuery(
      {
        response_type: "code",
        client_id: "portal-crm",
        redirect_uri: "https://crm.example.test/auth/callback",
      },
      secret,
      -60,
    );
    expect(await resolveLoginNextPath(expired, { secret })).toBe("/portal");

    expect(
      await resolveLoginNextPath(
        {
          response_type: "code",
          client_id: "portal-crm",
          redirect_uri: "https://crm.example.test/auth/callback",
        },
        { secret },
      ),
    ).toBe("/portal");
  });

  it("preserves safe ?next= in onTwoFactorRedirect URL builder and rejects open redirects", () => {
    expect(
      buildTwoFactorRedirectUrl(
        "?next=%2Fapi%2Fauth%2Foauth2%2Fauthorize%3Fclient_id%3Dcrm",
        null,
      ),
    ).toBe(
      "/login/verify-2fa?next=%2Fapi%2Fauth%2Foauth2%2Fauthorize%3Fclient_id%3Dcrm",
    );
    expect(
      buildTwoFactorRedirectUrl(
        "?client_id=crm&sig=abc",
        "/api/auth/oauth2/authorize?client_id=crm",
      ),
    ).toBe(
      "/login/verify-2fa?next=%2Fapi%2Fauth%2Foauth2%2Fauthorize%3Fclient_id%3Dcrm",
    );
    expect(buildTwoFactorRedirectUrl("?next=https://evil.example", null)).toBe(
      "/login/verify-2fa",
    );
    expect(buildTwoFactorRedirectUrl("?next=%2Fportal", "/portal")).toBe(
      "/login/verify-2fa",
    );
  });

  it("extracts safe relative pending next paths for Magic Link and Google OAuth intercepts", () => {
    const appUrl = "https://sso.oki.test";

    const googleHeaders = new Headers({
      location:
        "https://sso.oki.test/api/auth/oauth2/authorize?client_id=app-1&state=s1",
    });
    expect(
      extractPendingVerifyNextPath(
        { context: { responseHeaders: googleHeaders } },
        appUrl,
      ),
    ).toBe("/api/auth/oauth2/authorize?client_id=app-1&state=s1");

    expect(
      extractPendingVerifyNextPath(
        {
          context: {},
          query: {
            callbackURL: "/api/auth/oauth2/authorize?client_id=app-2",
          },
        },
        appUrl,
      ),
    ).toBe("/api/auth/oauth2/authorize?client_id=app-2");

    expect(
      extractPendingVerifyNextPath(
        {
          context: {
            responseHeaders: new Headers({
              location: "https://evil.example/phish",
            }),
          },
        },
        appUrl,
      ),
    ).toBeNull();
  });
});
