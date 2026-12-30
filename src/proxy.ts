import { NextResponse, type NextRequest } from "next/server";

export function proxy(request: NextRequest) {
  const response = NextResponse.next();

  response.headers.set("X-Frame-Options", "DENY");
  response.headers.set("Content-Security-Policy", "frame-ancestors 'none'");
  response.headers.set("X-Content-Type-Options", "nosniff");
  response.headers.set("Referrer-Policy", "strict-origin-when-cross-origin");
  response.headers.set("Cache-Control", "no-store");

  void request;
  return response;
}

export const config = {
  matcher: [
    "/login/:path*",
    "/setup-mfa/:path*",
    "/accept-invite/:path*",
    "/forgot-password/:path*",
    "/reset-password/:path*",
    "/access-denied/:path*",
    "/app-maintenance/:path*",
    "/api/auth/oauth2/:path*",
  ],
};
