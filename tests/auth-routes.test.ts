import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { NextRequest } from "next/server";
import nextConfig from "../next.config";
import { InviteError } from "@/lib/invites/service";

const mockAcceptInvite = vi.hoisted(() => vi.fn());
const mockSignInEmail = vi.hoisted(() => vi.fn());
const mockDbExecute = vi.hoisted(() => vi.fn());
const mockGetEnv = vi.hoisted(() =>
  vi.fn(() => ({
    NODE_ENV: "test",
    APP_URL: "https://sso.oki.local",
    DATABASE_URL: "postgres://user:pass@localhost:5432/test",
    BETTER_AUTH_SECRET: "a".repeat(32),
    SSO_BRAND_NAME: "SSO Oki",
    ACCESS_TOKEN_TTL_SECONDS: 900,
    SESSION_IDLE_SECONDS: 86400,
    SESSION_MAX_AGE_SECONDS: 604800,
    MAIL_TRANSPORT: "smtp",
    MAIL_FROM: "SSO Oki <noreply@sso.oki.local>",
    SMTP_PORT: 587,
    SMTP_SECURE: false,
    RP_ID: "sso.oki.local",
    RP_NAME: "SSO Oki",
  })),
);

vi.mock("@/lib/invites/service", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/invites/service")>();
  return {
    ...actual,
    acceptInvite: mockAcceptInvite,
  };
});

vi.mock("@/lib/auth", () => ({
  auth: {
    api: {
      signInEmail: mockSignInEmail,
    },
  },
}));

vi.mock("@/lib/env", () => ({
  getEnv: mockGetEnv,
}));

vi.mock("@/db", () => ({
  db: {
    execute: mockDbExecute,
  },
}));

import { sanitizeRedirectPath } from "@/lib/auth/redirects";
import { THEME_STORAGE_KEY } from "@/lib/theme";
import { POST as acceptInvitePost } from "@/app/api/invites/accept/route";

function buildInviteRequest(
  body: Record<string, unknown>,
  headers: Record<string, string> = {},
): NextRequest {
  return new NextRequest("https://sso.oki.local/api/invites/accept", {
    method: "POST",
    headers: {
      "content-type": "application/json",
      origin: "https://sso.oki.local",
      "x-forwarded-for": "203.0.113.10",
      ...headers,
    },
    body: JSON.stringify(body),
  });
}

describe("sanitizeRedirectPath", () => {
  it("allows safe relative paths including query strings", () => {
    expect(sanitizeRedirectPath("/portal")).toBe("/portal");
    expect(
      sanitizeRedirectPath("/api/auth/oauth2/authorize?client_id=abc&scope=openid"),
    ).toBe("/api/auth/oauth2/authorize?client_id=abc&scope=openid");
    expect(sanitizeRedirectPath("/setup-mfa?next=%2Fportal")).toBe(
      "/setup-mfa?next=%2Fportal",
    );
    expect(sanitizeRedirectPath("/")).toBe("/");
  });

  it("rejects open redirects and falls back to safe default", () => {
    const attacks = [
      "https://evil.com",
      "http://evil.com/portal",
      "//evil.com",
      "/\\evil.com",
      "javascript:alert(1)",
      "data:text/html,<script>alert(1)</script>",
      "/portal\r\nSet-Cookie: a=b",
      "",
      null,
      undefined,
    ];

    for (const candidate of attacks) {
      expect(sanitizeRedirectPath(candidate)).toBe("/portal");
    }

    expect(sanitizeRedirectPath("https://evil.com", "/setup-mfa")).toBe(
      "/setup-mfa",
    );
  });
});

describe("POST /api/invites/accept", () => {
  beforeEach(() => {
    mockDbExecute.mockResolvedValue({ rows: [{ count: 1 }] });
    mockAcceptInvite.mockReset();
    mockSignInEmail.mockReset();
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("rejects cross-origin requests with 403", async () => {
    const req = buildInviteRequest(
      { token: "tok_123", name: "Rina", password: "ValidPassword123!" },
      { origin: "https://evil.example" },
    );

    const res = await acceptInvitePost(req);
    expect(res.status).toBe(403);
    const json = await res.json();
    expect(json.error).toBeTypeOf("string");
    expect(json.stack).toBeUndefined();
    expect(mockAcceptInvite).not.toHaveBeenCalled();
  });

  it("returns 400 with clean Indonesian error on missing token", async () => {
    const req = buildInviteRequest({
      token: "",
      name: "Rina",
      password: "ValidPassword123!",
    });

    const res = await acceptInvitePost(req);
    expect(res.status).toBe(400);
    const json = await res.json();
    expect(json.error).toMatch(/undangan|token/i);
    expect(json.stack).toBeUndefined();
    expect(mockAcceptInvite).not.toHaveBeenCalled();
  });

  it("returns 400 on password shorter than 12 characters", async () => {
    const req = buildInviteRequest({
      token: "tok_valid",
      name: "Rina",
      password: "short",
    });

    const res = await acceptInvitePost(req);
    expect(res.status).toBe(400);
    const json = await res.json();
    expect(json.error).toContain("12");
    expect(json.stack).toBeUndefined();
    expect(mockAcceptInvite).not.toHaveBeenCalled();
  });

  it("returns 400 on password longer than 128 characters", async () => {
    const req = buildInviteRequest({
      token: "tok_valid",
      name: "Rina",
      password: "A".repeat(129),
    });

    const res = await acceptInvitePost(req);
    expect(res.status).toBe(400);
    const json = await res.json();
    expect(json.error).toContain("128");
    expect(json.stack).toBeUndefined();
    expect(mockAcceptInvite).not.toHaveBeenCalled();
  });

  it("returns 409 without leaking stack traces on replayed invite token", async () => {
    mockAcceptInvite.mockRejectedValueOnce(
      new InviteError(
        "Invite has already been used.",
        409,
        "INVITE_ALREADY_ACCEPTED",
      ),
    );

    const req = buildInviteRequest({
      token: "tok_used",
      name: "Rina",
      password: "ValidPassword123!",
    });

    const res = await acceptInvitePost(req);
    expect(res.status).toBe(409);
    const rawText = await res.text();
    const json = JSON.parse(rawText);
    expect(json.code).toBe("INVITE_ALREADY_ACCEPTED");
    expect(json.error).toMatch(/digunakan/i);
    expect(json.stack).toBeUndefined();
    expect(rawText).not.toContain("at ");
    expect(rawText).not.toContain("service.ts");
  });

  it("returns 200, sets Better Auth session cookie, and directs to /setup-mfa on success", async () => {
    mockAcceptInvite.mockResolvedValueOnce({
      userId: "usr_1",
      email: "rina@team.id",
    });

    const cookieHeaders = new Headers();
    cookieHeaders.append(
      "set-cookie",
      "better-auth.session_token=sess_abc.sig; Path=/; HttpOnly; SameSite=Lax",
    );
    mockSignInEmail.mockResolvedValueOnce(
      new Response(JSON.stringify({ token: "sess_abc" }), {
        status: 200,
        headers: cookieHeaders,
      }),
    );

    const req = buildInviteRequest({
      token: "tok_valid_123",
      name: "Rina Putri",
      password: "ValidPassword123!",
    });

    const res = await acceptInvitePost(req);
    expect(res.status).toBe(200);
    expect(res.headers.get("cache-control")).toBe("no-store");
    expect(res.headers.getSetCookie()).toEqual(
      expect.arrayContaining([
        expect.stringContaining("better-auth.session_token=sess_abc.sig"),
      ]),
    );
    const json = await res.json();
    expect(json).toEqual({ ok: true, redirectTo: "/setup-mfa" });
    expect(mockAcceptInvite).toHaveBeenCalledWith(
      "tok_valid_123",
      { name: "Rina Putri", password: "ValidPassword123!" },
      expect.objectContaining({ ipAddress: "203.0.113.10" }),
    );
  });

  it("returns 429 when DB-backed rate limit is exceeded", async () => {
    mockDbExecute.mockResolvedValueOnce({ rows: [{ count: 11 }] });

    const req = buildInviteRequest({
      token: "tok_valid_123",
      name: "Rina",
      password: "ValidPassword123!",
    });

    const res = await acceptInvitePost(req);
    expect(res.status).toBe(429);
    const json = await res.json();
    expect(json.error).toMatch(/terlalu banyak/i);
    expect(mockAcceptInvite).not.toHaveBeenCalled();
  });
});

describe("next.config.ts security headers", () => {
  it("emits X-Frame-Options DENY and frame-ancestors none on auth routes and Cache-Control no-store on oauth2", async () => {
    expect(nextConfig.headers).toBeDefined();
    const rules = await nextConfig.headers!();

    const globalRule = rules.find((r) => r.source === "/:path*");
    expect(globalRule).toBeDefined();
    const globalHeaderMap = new Map(
      globalRule!.headers.map((h) => [h.key.toLowerCase(), h.value]),
    );
    expect(globalHeaderMap.get("x-frame-options")).toBe("DENY");
    expect(globalHeaderMap.get("content-security-policy")).toContain(
      "frame-ancestors 'none'",
    );

    const oauthRule = rules.find((r) => r.source === "/api/auth/oauth2/:path*");
    expect(oauthRule).toBeDefined();
    const oauthHeaderMap = new Map(
      oauthRule!.headers.map((h) => [h.key.toLowerCase(), h.value]),
    );
    expect(oauthHeaderMap.get("x-frame-options")).toBe("DENY");
    expect(oauthHeaderMap.get("content-security-policy")).toContain(
      "frame-ancestors 'none'",
    );
    expect(oauthHeaderMap.get("cache-control")).toBe("no-store");
  });
});

describe("shared theme storage key", () => {
  it("exports THEME_STORAGE_KEY from a non-client module for SSR init script", () => {
    expect(THEME_STORAGE_KEY).toBe("sso-oki-theme");
  });
});
