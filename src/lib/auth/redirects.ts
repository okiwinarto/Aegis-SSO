import { sanitizeRelativeNextPath } from "./mfa-gate";

const DUMMY_ORIGIN = "http://sso-oki.local";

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
