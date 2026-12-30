import { headers } from "next/headers";
import { redirect } from "next/navigation";
import { NextResponse } from "next/server";
import { PolicyError } from "@/lib/access/policy";
import { noStoreJson, verifySameOrigin } from "@/lib/account/api-guard";
import {
  getVerifiedSession,
  sanitizeRelativeNextPath,
  type SessionLike,
  type SessionUserLike,
} from "@/lib/auth/mfa-gate";
import { InviteError } from "@/lib/invites/service";

export type AdminRole = "admin" | "super_admin";

export type AdminGuardErrorStatus = 401 | 403;

export class AdminGuardError extends Error {
  readonly status: AdminGuardErrorStatus;
  readonly code: string;

  constructor(
    message: string,
    status: AdminGuardErrorStatus,
    code: string,
  ) {
    super(message);
    this.name = "AdminGuardError";
    this.status = status;
    this.code = code;
  }
}

export interface AdminUserContext extends SessionUserLike {
  userType: "internal";
  systemRole: AdminRole;
}

export interface AdminContext {
  session: SessionLike;
  user: AdminUserContext;
}

const MUTATING_METHODS = new Set(["POST", "PATCH", "PUT", "DELETE"]);

function isMutatingMethod(method: string): boolean {
  return MUTATING_METHODS.has(method.toUpperCase());
}

function hasSufficientRole(
  role: SessionUserLike["systemRole"],
  minRole: AdminRole,
): role is AdminRole {
  if (minRole === "super_admin") {
    return role === "super_admin";
  }
  return role === "admin" || role === "super_admin";
}

export async function requireAdminApi(
  request: Request,
  minRole: AdminRole = "admin",
): Promise<AdminContext> {
  if (isMutatingMethod(request.method)) {
    const originError = verifySameOrigin(request);
    if (originError) {
      throw new AdminGuardError(
        "Permintaan lintas sumber tidak diizinkan.",
        403,
        "ORIGIN_FORBIDDEN",
      );
    }
  }

  const verified = await getVerifiedSession(request.headers);

  if (verified.state === "suspended") {
    throw new AdminGuardError(
      "Akun administrator Anda sedang ditangguhkan.",
      403,
      "ACCOUNT_SUSPENDED",
    );
  }

  if (verified.state !== "authenticated") {
    throw new AdminGuardError(
      "Sesi tidak valid atau verifikasi 2FA belum selesai.",
      401,
      verified.state === "unauthenticated" ? "UNAUTHENTICATED" : "MFA_REQUIRED",
    );
  }

  if (verified.user.userType !== "internal") {
    throw new AdminGuardError(
      "Akses panel admin hanya tersedia untuk akun internal.",
      403,
      "EXTERNAL_ADMIN_FORBIDDEN",
    );
  }

  if (!hasSufficientRole(verified.user.systemRole, minRole)) {
    throw new AdminGuardError(
      minRole === "super_admin"
        ? "Tindakan ini hanya dapat dilakukan oleh Super Admin."
        : "Hak akses administrator diperlukan.",
      403,
      minRole === "super_admin" ? "SUPER_ADMIN_REQUIRED" : "ADMIN_REQUIRED",
    );
  }

  return {
    session: verified.session,
    user: verified.user as AdminUserContext,
  };
}

export async function requireAdminPage(
  minRole: AdminRole = "admin",
  nextPath = "/admin",
): Promise<AdminContext> {
  const safeNext = sanitizeRelativeNextPath(nextPath);
  const encodedNext = encodeURIComponent(safeNext);

  const verified = await getVerifiedSession(await headers());
  if (verified.state === "unauthenticated") {
    redirect(`/login?next=${encodedNext}`);
  }
  if (verified.state === "suspended") {
    redirect("/access-denied?reason=suspended");
  }
  if (verified.state === "needs_mfa_setup") {
    redirect(`/setup-mfa?next=${encodedNext}`);
  }
  if (verified.state === "needs_mfa_verify") {
    redirect(`/login/verify-2fa?next=${encodedNext}`);
  }

  if (
    verified.user.userType !== "internal" ||
    !hasSufficientRole(verified.user.systemRole, minRole)
  ) {
    redirect("/portal");
  }

  return {
    session: verified.session,
    user: verified.user as AdminUserContext,
  };
}

function mapPolicyErrorMessage(err: PolicyError): string {
  switch (err.code) {
    case "EXTERNAL_ADMIN_FORBIDDEN":
      return "Akun eksternal tidak dapat memegang peran admin atau super_admin.";
    case "GROUP_AUDIENCE_FORBIDDEN":
      return "Pengguna atau grup eksternal tidak diizinkan pada grup/aplikasi khusus internal.";
    case "AUDIENCE_FORBIDDEN":
      return "Pengguna eksternal tidak dapat mengakses aplikasi khusus internal.";
    case "SELF_ASSIGN_FORBIDDEN":
      return "Admin reguler tidak dapat menetapkan akses aplikasi ke dirinya sendiri.";
    case "SUPER_ADMIN_REQUIRED":
      return "Tindakan ini hanya dapat dilakukan oleh Super Admin.";
    case "ADMIN_REQUIRED":
      return "Hak akses administrator diperlukan.";
    default:
      return "Tindakan melanggar kebijakan akses.";
  }
}

function mapInviteErrorMessage(err: InviteError): string {
  switch (err.code) {
    case "INVALID_EMAIL":
      return "Alamat email tidak valid.";
    case "INVALID_NAME":
      return "Nama lengkap wajib diisi (maksimal 120 karakter).";
    case "DUPLICATE_PRESET_APP":
      return "Daftar preset aplikasi mengandung duplikat.";
    case "GROUP_NOT_FOUND":
      return "Satu atau lebih grup preset tidak ditemukan.";
    case "APP_NOT_FOUND":
      return "Satu atau lebih aplikasi preset tidak ditemukan.";
    case "APP_ARCHIVED":
      return "Aplikasi yang diarsipkan tidak dapat ditetapkan pada undangan.";
    case "INVALID_APP_ROLE":
      return "Peran aplikasi yang dipilih tidak tersedia.";
    case "USER_ALREADY_EXISTS":
      return "Pengguna dengan email ini sudah terdaftar.";
    case "INVITE_ALREADY_EXISTS":
      return "Masih ada undangan aktif untuk email ini.";
    case "INVITE_ALREADY_ACCEPTED":
      return "Undangan ini sudah pernah diterima.";
    case "INVITE_REVOKED":
      return "Undangan ini sudah dicabut.";
    case "INVITE_EXPIRED":
      return "Undangan ini sudah kedaluwarsa.";
    case "INVITE_NOT_FOUND":
      return "Undangan tidak ditemukan.";
    default:
      return "Permintaan undangan tidak dapat diproses.";
  }
}

export function handleAdminRouteError(
  err: unknown,
  logContext: string,
): NextResponse {
  if (err instanceof AdminGuardError) {
    return noStoreJson({ error: err.message, code: err.code }, err.status);
  }
  if (err instanceof PolicyError) {
    return noStoreJson(
      { error: mapPolicyErrorMessage(err), code: err.code },
      err.status,
    );
  }
  if (err instanceof InviteError) {
    return noStoreJson(
      { error: mapInviteErrorMessage(err), code: err.code },
      err.status,
    );
  }

  const errorName = err instanceof Error ? err.name : "UnknownError";
  console.error(`[${logContext}] Unexpected error`, { errorName });
  return noStoreJson(
    { error: "Terjadi kesalahan pada layanan. Silakan coba lagi." },
    500,
  );
}

export function escapeLikePattern(value: string): string {
  return value.replaceAll("\\", "\\\\").replaceAll("%", "\\%").replaceAll("_", "\\_");
}

export async function runAppRevocations<T>(
  entries: readonly T[],
  run: (entry: T) => Promise<unknown>,
  logContext: string,
): Promise<{
  succeeded: T[];
  failedCount: number;
}> {
  if (entries.length === 0) {
    return { succeeded: [], failedCount: 0 };
  }

  const settled = await Promise.allSettled(entries.map((entry) => run(entry)));
  const succeeded: T[] = [];
  let failedCount = 0;

  for (let i = 0; i < settled.length; i += 1) {
    const result = settled[i]!;
    if (result.status === "fulfilled") {
      succeeded.push(entries[i]!);
    } else {
      failedCount += 1;
      const errorName =
        result.reason instanceof Error ? result.reason.name : "UnknownError";
      console.error(`[${logContext}] App access revocation failed`, {
        errorName,
      });
    }
  }

  return { succeeded, failedCount };
}
