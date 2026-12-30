import { eq, sql } from "drizzle-orm";
import { z } from "zod";
import { db } from "@/db";
import {
  user,
  type SystemRole,
  type UserStatus,
  type UserType,
} from "@/db/schema";
import { normalizeEmail } from "@/lib/invites/service";

const MANDATORY_TOTP_EXACT_PATHS = new Set<string>([
  "/magic-link/verify",
  "/email-otp/verify",
  "/sign-in/email-otp",
  "/email-otp/verify-email",
]);

const DEFAULT_SESSION_MAX_AGE_SECONDS = 604_800;

export interface SessionLike {
  id: string;
  userId: string;
  token: string;
  createdAt?: Date | string | null;
  expiresAt: Date | string;
  mfaVerifiedAt?: Date | string | null;
  authMethod?: string | null;
  [key: string]: unknown;
}

export interface SessionUserLike {
  id: string;
  email: string;
  name: string;
  userType: UserType;
  systemRole: SystemRole;
  status: UserStatus;
  twoFactorEnabled?: boolean | null;
  [key: string]: unknown;
}

export type VerifiedSessionResult =
  | { state: "unauthenticated" }
  | { state: "suspended"; session: SessionLike; user: SessionUserLike }
  | { state: "needs_mfa_setup"; session: SessionLike; user: SessionUserLike }
  | { state: "needs_mfa_verify"; session: SessionLike; user: SessionUserLike }
  | { state: "authenticated"; session: SessionLike; user: SessionUserLike };

export interface VerifiedSessionDeps {
  getSession?: (
    headers: Headers,
  ) => Promise<{ session: SessionLike; user: SessionUserLike } | null>;
  now?: () => Date;
  maxAgeSeconds?: number;
}

export interface InviteAccessUser {
  id: string;
  email: string;
  name: string;
  status: UserStatus;
  userType: UserType;
  systemRole: SystemRole;
  emailVerified: boolean;
  twoFactorEnabled: boolean | null;
}

export type InviteAccessDenialReason =
  | "invalid_email"
  | "not_invited"
  | "invite_not_accepted"
  | "suspended";

export type InviteAccessResult =
  | { allowed: true; user: InviteAccessUser }
  | { allowed: false; reason: InviteAccessDenialReason };

export interface InviteAccessDeps {
  findUserByNormalizedEmail?: (
    normalizedEmail: string,
  ) => Promise<InviteAccessUser | null>;
}

const emailValidator = z.email();

export function shouldInterceptForMandatoryTotp(
  path: string,
  account: { twoFactorEnabled?: boolean | null },
): boolean {
  if (account.twoFactorEnabled !== true) {
    return false;
  }
  const cleanPath = (path.split("?")[0] ?? "").replace(/\/+$/, "") || "/";
  if (MANDATORY_TOTP_EXACT_PATHS.has(cleanPath)) {
    return true;
  }
  return cleanPath.startsWith("/callback/");
}

function resolveMaxAgeSeconds(override?: number): number {
  if (override !== undefined && Number.isFinite(override) && override > 0) {
    return override;
  }
  const raw = process.env.SESSION_MAX_AGE_SECONDS;
  if (raw) {
    const parsed = Number.parseInt(raw, 10);
    if (Number.isInteger(parsed) && parsed > 0) {
      return parsed;
    }
  }
  return DEFAULT_SESSION_MAX_AGE_SECONDS;
}

export function isSessionPastMaxAge(
  createdAt: Date | string | null | undefined,
  nowMs: number,
  maxAgeSeconds: number,
): boolean {
  if (!createdAt) {
    return false;
  }
  const createdMs =
    createdAt instanceof Date ? createdAt.getTime() : Date.parse(createdAt);
  if (Number.isNaN(createdMs)) {
    return false;
  }
  return nowMs - createdMs > maxAgeSeconds * 1000;
}

export async function getVerifiedSession(
  headers: Headers,
  deps?: VerifiedSessionDeps,
): Promise<VerifiedSessionResult> {
  let result: { session: SessionLike; user: SessionUserLike } | null;

  if (deps?.getSession) {
    result = await deps.getSession(headers);
  } else {
    const { auth } = await import("./index");
    const raw = await auth.api.getSession({ headers });
    result = raw
      ? {
          session: raw.session as unknown as SessionLike,
          user: raw.user as unknown as SessionUserLike,
        }
      : null;
  }

  if (!result || !result.session || !result.user) {
    return { state: "unauthenticated" };
  }

  const nowMs = (deps?.now ?? (() => new Date()))().getTime();
  const maxAgeSeconds = resolveMaxAgeSeconds(deps?.maxAgeSeconds);
  if (isSessionPastMaxAge(result.session.createdAt, nowMs, maxAgeSeconds)) {
    return { state: "unauthenticated" };
  }

  if (result.user.status !== "active") {
    return {
      state: "suspended",
      session: result.session,
      user: result.user,
    };
  }

  if (result.user.twoFactorEnabled !== true) {
    return {
      state: "needs_mfa_setup",
      session: result.session,
      user: result.user,
    };
  }

  if (!result.session.mfaVerifiedAt) {
    return {
      state: "needs_mfa_verify",
      session: result.session,
      user: result.user,
    };
  }

  return {
    state: "authenticated",
    session: result.session,
    user: result.user,
  };
}

async function defaultFindUserByNormalizedEmail(
  normalizedEmail: string,
): Promise<InviteAccessUser | null> {
  const [found] = await db
    .select({
      id: user.id,
      email: user.email,
      name: user.name,
      status: user.status,
      userType: user.userType,
      systemRole: user.systemRole,
      emailVerified: user.emailVerified,
      twoFactorEnabled: user.twoFactorEnabled,
    })
    .from(user)
    .where(eq(sql`lower(${user.email})`, normalizedEmail))
    .limit(1);

  return found ?? null;
}

export async function validateInviteOnlyUserAccess(
  email: string,
  deps?: InviteAccessDeps,
): Promise<InviteAccessResult> {
  const normalized = normalizeEmail(email);
  if (!emailValidator.safeParse(normalized).success) {
    return { allowed: false, reason: "invalid_email" };
  }

  const finder =
    deps?.findUserByNormalizedEmail ?? defaultFindUserByNormalizedEmail;
  const found = await finder(normalized);

  if (!found) {
    return { allowed: false, reason: "not_invited" };
  }

  if (found.status === "invited") {
    return { allowed: false, reason: "invite_not_accepted" };
  }

  if (found.status !== "active") {
    return { allowed: false, reason: "suspended" };
  }

  return { allowed: true, user: found };
}

function getAllSetCookieValues(headers: Headers): string[] {
  if (typeof headers.getSetCookie === "function") {
    return headers.getSetCookie();
  }
  const combined = headers.get("set-cookie");
  return combined ? [combined] : [];
}

export function stripSessionCookiesFromHeaders(
  headers: Headers,
  cookieNames: readonly string[],
): void {
  const blocked = new Set(cookieNames);
  const existing = getAllSetCookieValues(headers);
  if (existing.length === 0) {
    return;
  }

  const kept = existing.filter((cookieHeader) => {
    const eqIdx = cookieHeader.indexOf("=");
    if (eqIdx === -1) {
      return true;
    }
    const name = cookieHeader.slice(0, eqIdx).trim();
    return !blocked.has(name);
  });

  headers.delete("set-cookie");
  for (const cookieHeader of kept) {
    headers.append("set-cookie", cookieHeader);
  }
}

export function sanitizeRelativeNextPath(
  raw: string | null | undefined,
): string {
  if (!raw || typeof raw !== "string") {
    return "/";
  }
  if (
    !raw.startsWith("/") ||
    raw.startsWith("//") ||
    raw.includes("\\") ||
    /[\u0000-\u001f\u007f]/.test(raw)
  ) {
    return "/";
  }
  return raw;
}

const AUTHORIZE_ENDPOINT_PATH = "/api/auth/oauth2/authorize";

export function extractAuthorizeParams(ctx: {
  query?: Record<string, unknown>;
  request?: Request;
}): {
  clientId: string;
  scopes: string[];
  nextPath: string;
} {
  let url: URL | null = null;
  if (ctx.request?.url) {
    try {
      url = new URL(ctx.request.url);
    } catch {
      url = null;
    }
  }

  const isDirectAuthorizeRequest = url?.pathname === AUTHORIZE_ENDPOINT_PATH;

  const rawClientId =
    (typeof ctx.query?.client_id === "string"
      ? ctx.query.client_id
      : undefined) ??
    (isDirectAuthorizeRequest ? url?.searchParams.get("client_id") : null) ??
    "";

  const rawScope =
    (typeof ctx.query?.scope === "string" ? ctx.query.scope : undefined) ??
    (isDirectAuthorizeRequest ? url?.searchParams.get("scope") : null) ??
    "";

  const scopes = rawScope
    .split(/\s+/)
    .map((s) => s.trim())
    .filter(Boolean);

  let rawNext: string;
  if (isDirectAuthorizeRequest && url) {
    rawNext = `${url.pathname}${url.search}`;
  } else {
    const params = new URLSearchParams();
    if (ctx.query) {
      for (const [key, value] of Object.entries(ctx.query)) {
        if (typeof value === "string") {
          params.append(key, value);
        } else if (Array.isArray(value)) {
          for (const item of value) {
            if (typeof item === "string") {
              params.append(key, item);
            }
          }
        }
      }
    }
    const qs = params.toString();
    rawNext = qs ? `${AUTHORIZE_ENDPOINT_PATH}?${qs}` : AUTHORIZE_ENDPOINT_PATH;
  }

  return {
    clientId: rawClientId.trim(),
    scopes,
    nextPath: sanitizeRelativeNextPath(rawNext),
  };
}
