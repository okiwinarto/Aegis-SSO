import { verifyOAuthQueryParams } from "@better-auth/oauth-provider";
import { getEnv } from "@/lib/env";
import { firstSearchParam } from "./public-config";
import { sanitizeRedirectPath, sanitizeRelativeNextPath } from "./redirects";

export const OAUTH_INTERNAL_QUERY_PARAMS = new Set<string>([
  "sig",
  "exp",
  "ba_iat",
  "ba_pl",
  "ba_param",
  "ba_qp",
]);

export const BLOCKED_OAUTH_MANAGEMENT_PATHS = new Set<string>([
  "/oauth2/create-client",
  "/oauth2/update-client",
  "/oauth2/delete-client",
  "/oauth2/client/rotate-secret",
  "/oauth2/client/rotate-keys",
  "/oauth2/get-client",
  "/oauth2/get-clients",
  "/oauth2/public-client",
  "/oauth2/public-client-prelogin",
  "/oauth2/register",
  "/oauth2/consent",
  "/oauth2/get-consent",
  "/oauth2/get-consents",
  "/oauth2/update-consent",
  "/oauth2/delete-consent",
]);

const BLOCKED_OAUTH_MANAGEMENT_PREFIXES = [
  "/oauth2/resource",
  "/oauth2/client-resource",
] as const;

const DUMMY_ORIGIN = "http://sso-oki.local";

function normalizeAuthPath(path: string): string {
  const clean = path.split("?")[0] ?? "";
  if (clean.length > 1) {
    return clean.replace(/\/+$/, "");
  }
  return clean || "/";
}

export function isBlockedOAuthManagementPath(path: string): boolean {
  const normalized = normalizeAuthPath(path);
  if (BLOCKED_OAUTH_MANAGEMENT_PATHS.has(normalized)) {
    return true;
  }
  for (const prefix of BLOCKED_OAUTH_MANAGEMENT_PREFIXES) {
    if (normalized === prefix || normalized.startsWith(`${prefix}/`)) {
      return true;
    }
  }
  return false;
}

export function buildCustomIdTokenClaims(info: {
  user: {
    email?: unknown;
    emailVerified?: unknown;
    name?: unknown;
  };
  scopes: readonly string[];
}): Record<string, unknown> {
  const claims: Record<string, unknown> = {};
  if (info.scopes.includes("email")) {
    if (typeof info.user.email === "string") {
      claims.email = info.user.email;
    }
    claims.email_verified = info.user.emailVerified === true;
  }
  if (info.scopes.includes("profile")) {
    if (typeof info.user.name === "string") {
      claims.name = info.user.name;
    }
  }
  return claims;
}

export function hasSuperAdminMfaPrivilege(context: {
  user?: Record<string, unknown>;
  session?: Record<string, unknown>;
}): boolean {
  const u = context.user as
    | {
        status?: unknown;
        userType?: unknown;
        systemRole?: unknown;
        twoFactorEnabled?: unknown;
      }
    | undefined;
  const s = context.session as { mfaVerifiedAt?: unknown } | undefined;

  return Boolean(
    u &&
      s &&
      u.status === "active" &&
      u.userType === "internal" &&
      u.systemRole === "super_admin" &&
      u.twoFactorEnabled === true &&
      s.mfaVerifiedAt,
  );
}

export async function resolveLoginNextPath(
  searchParams: Record<string, string | string[] | undefined>,
  deps?: {
    secret?: string;
    verifyQuery?: (oauthQuery: string, secret: string) => Promise<boolean>;
  },
): Promise<string> {
  const rawNext = firstSearchParam(searchParams.next);
  if (rawNext && rawNext.trim().length > 0) {
    return sanitizeRedirectPath(rawNext, "/portal");
  }

  const clientId = firstSearchParam(searchParams.client_id);
  const responseType = firstSearchParam(searchParams.response_type);
  const sig = firstSearchParam(searchParams.sig);
  if (!clientId || !responseType || !sig) {
    return "/portal";
  }

  const rawParams = new URLSearchParams();
  for (const [key, value] of Object.entries(searchParams)) {
    if (typeof value === "string") {
      rawParams.append(key, value);
    } else if (Array.isArray(value)) {
      for (const item of value) {
        if (typeof item === "string") {
          rawParams.append(key, item);
        }
      }
    }
  }

  let secret = deps?.secret;
  if (!secret) {
    try {
      secret = getEnv().BETTER_AUTH_SECRET;
    } catch {
      return "/portal";
    }
  }

  const verify = deps?.verifyQuery ?? verifyOAuthQueryParams;
  let valid = false;
  try {
    valid = await verify(rawParams.toString(), secret);
  } catch {
    return "/portal";
  }

  if (!valid) {
    return "/portal";
  }

  const cleanParams = new URLSearchParams(rawParams);
  for (const internalParam of OAUTH_INTERNAL_QUERY_PARAMS) {
    cleanParams.delete(internalParam);
  }

  if (!cleanParams.get("client_id") || !cleanParams.get("response_type")) {
    return "/portal";
  }

  return sanitizeRedirectPath(
    `/api/auth/oauth2/authorize?${cleanParams.toString()}`,
    "/portal",
  );
}

function normalizeCandidateRelativePath(
  raw: string | null | undefined,
  appUrl: string,
): string | null {
  if (!raw || typeof raw !== "string") {
    return null;
  }
  const trimmed = raw.trim();
  if (!trimmed) {
    return null;
  }

  let relativeCandidate = trimmed;
  if (/^https?:\/\//i.test(trimmed)) {
    try {
      const target = new URL(trimmed);
      const origin = new URL(appUrl).origin;
      if (target.origin !== origin) {
        return null;
      }
      relativeCandidate = `${target.pathname}${target.search}${target.hash}`;
    } catch {
      return null;
    }
  }

  const sanitized = sanitizeRelativeNextPath(relativeCandidate);
  if (sanitized === "/" && relativeCandidate !== "/") {
    return null;
  }

  try {
    const parsed = new URL(sanitized, DUMMY_ORIGIN);
    if (parsed.origin !== DUMMY_ORIGIN) {
      return null;
    }
    if (
      parsed.pathname === "/" ||
      parsed.pathname === "/portal" ||
      parsed.pathname === "/login" ||
      parsed.pathname.startsWith("/login/") ||
      parsed.pathname.startsWith("/api/auth/error")
    ) {
      return null;
    }
    return sanitized;
  } catch {
    return null;
  }
}

export function extractPendingVerifyNextPath(
  ctx: {
    context: {
      responseHeaders?: Headers;
      returned?: unknown;
    };
    query?: Record<string, unknown>;
    body?: unknown;
    request?: Request;
  },
  appUrl: string,
): string | null {
  const candidates: Array<string | null | undefined> = [
    ctx.context.responseHeaders?.get("location"),
  ];

  const returned = ctx.context.returned as { headers?: unknown } | null | undefined;
  if (returned && returned.headers instanceof Headers) {
    candidates.push(returned.headers.get("location"));
  }

  if (typeof ctx.query?.callbackURL === "string") {
    candidates.push(ctx.query.callbackURL);
  }
  if (typeof ctx.query?.next === "string") {
    candidates.push(ctx.query.next);
  }
  if (
    ctx.body &&
    typeof ctx.body === "object" &&
    typeof (ctx.body as { callbackURL?: unknown }).callbackURL === "string"
  ) {
    candidates.push((ctx.body as { callbackURL: string }).callbackURL);
  }
  if (ctx.request?.url) {
    try {
      const reqUrl = new URL(ctx.request.url);
      candidates.push(reqUrl.searchParams.get("callbackURL"));
      candidates.push(reqUrl.searchParams.get("next"));
    } catch {
      // Ignore malformed request URL
    }
  }

  for (const candidate of candidates) {
    const normalized = normalizeCandidateRelativePath(candidate, appUrl);
    if (normalized) {
      return normalized;
    }
  }

  return null;
}

export function extractAuthorizeRedirectUrl(ctx: {
  context: {
    responseHeaders?: Headers;
    returned?: unknown;
  };
}): string | null {
  const headerLocation = ctx.context.responseHeaders?.get("location");
  if (headerLocation) {
    return headerLocation;
  }

  const returned = ctx.context.returned as
    | { headers?: unknown; redirect?: unknown; url?: unknown }
    | null
    | undefined;

  if (returned && returned.headers instanceof Headers) {
    const errLocation = returned.headers.get("location");
    if (errLocation) {
      return errLocation;
    }
  }

  if (
    returned &&
    returned.redirect === true &&
    typeof returned.url === "string" &&
    returned.url.length > 0
  ) {
    return returned.url;
  }

  return null;
}

export function isSuccessfulAuthorizeCodeRedirect(
  location: string | null | undefined,
): boolean {
  if (!location || typeof location !== "string") {
    return false;
  }
  try {
    const parsed = new URL(location, DUMMY_ORIGIN);
    if (parsed.searchParams.has("error")) {
      return false;
    }
    const code = parsed.searchParams.get("code");
    return typeof code === "string" && code.length > 0;
  } catch {
    return false;
  }
}

export function extractOAuthTokenClientId(ctx: {
  headers?: Headers;
  request?: Request;
  body?: unknown;
}): string | null {
  const authHeader =
    ctx.headers?.get("authorization") ??
    ctx.request?.headers.get("authorization") ??
    null;

  if (authHeader && /^basic\s+/i.test(authHeader)) {
    const encoded = authHeader.replace(/^basic\s+/i, "").trim();
    try {
      const decoded = Buffer.from(encoded, "base64").toString("utf8");
      const colonIdx = decoded.indexOf(":");
      const rawId = colonIdx >= 0 ? decoded.slice(0, colonIdx) : decoded;
      const clientId = decodeURIComponent(rawId.replace(/\+/g, " ")).trim();
      if (clientId.length > 0) {
        return clientId;
      }
    } catch {
      // Ignore malformed Basic header
    }
  }

  if (
    ctx.body &&
    typeof ctx.body === "object" &&
    typeof (ctx.body as { client_id?: unknown }).client_id === "string"
  ) {
    const clientId = (ctx.body as { client_id: string }).client_id.trim();
    if (clientId.length > 0) {
      return clientId;
    }
  }

  return null;
}

export function decodeJwtSubClaim(token: unknown): string | null {
  if (typeof token !== "string") {
    return null;
  }
  const parts = token.split(".");
  if (parts.length !== 3 || !parts[1]) {
    return null;
  }
  try {
    const payload = JSON.parse(
      Buffer.from(parts[1], "base64url").toString("utf8"),
    ) as { sub?: unknown };
    return typeof payload.sub === "string" && payload.sub.length > 0
      ? payload.sub
      : null;
  } catch {
    return null;
  }
}
