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
