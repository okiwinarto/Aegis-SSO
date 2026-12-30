const DUMMY_ORIGIN = "http://sso-oki.local";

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

export function sanitizeRedirectPath(
  next?: string | null,
  fallback = "/portal",
): string {
  const safeFallback =
    fallback && sanitizeRelativeNextPath(fallback) === fallback
      ? fallback
      : "/portal";

  if (!next || typeof next !== "string") {
    return safeFallback;
  }

  const candidate = next.trim();
  if (!candidate) {
    return safeFallback;
  }

  const sanitized = sanitizeRelativeNextPath(candidate);
  if (sanitized === "/" && candidate !== "/") {
    return safeFallback;
  }

  try {
    const parsed = new URL(sanitized, DUMMY_ORIGIN);
    if (parsed.origin !== DUMMY_ORIGIN) {
      return safeFallback;
    }
  } catch {
    return safeFallback;
  }

  return sanitized;
}

export const PENDING_NEXT_STORAGE_KEY = "sso_login_next";

export function buildTwoFactorRedirectUrl(
  search: string,
  storedNext?: string | null,
): string {
  let candidate: string | null = null;
  try {
    candidate = new URLSearchParams(search).get("next");
  } catch {
    candidate = null;
  }
  if (!candidate || !candidate.trim()) {
    candidate = storedNext ?? null;
  }
  const safeNext = sanitizeRedirectPath(candidate, "/portal");
  if (safeNext !== "/portal") {
    return `/login/verify-2fa?next=${encodeURIComponent(safeNext)}`;
  }
  return "/login/verify-2fa";
}
