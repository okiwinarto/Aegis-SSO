import { headers } from "next/headers";
import { redirect } from "next/navigation";
import { AuthSplitShell } from "@/components/auth/auth-split-shell";
import { LoginForm } from "@/components/auth/login-form";
import { getVerifiedSession } from "@/lib/auth/mfa-gate";
import { resolveLoginNextPath } from "@/lib/auth/oauth-return";
import {
  firstSearchParam,
  getPublicAuthConfigWithMethods,
} from "@/lib/auth/public-config";

export const dynamic = "force-dynamic";

function mapLoginError(code: string | null): string | null {
  switch (code) {
    case "google":
    case "oauth_account_not_linked":
    case "account_not_linked":
      return "Masuk dengan Google gagal. Pastikan email Google sama persis dengan akun undangan yang aktif.";
    case "invite_required":
    case "not_invited":
      return "Akun ini belum terdaftar. Akses hanya dibuka melalui undangan admin.";
    case "invite_not_accepted":
      return "Akun ini belum diaktifkan. Silakan selesaikan aktivasi melalui tautan undangan di email Anda.";
    case "unverified_email":
      return "Alamat email akun belum terverifikasi. Pastikan menggunakan email terverifikasi yang terdaftar.";
    case "invalid_email":
      return "Format alamat email tidak valid. Silakan periksa kembali email Anda.";
    case "suspended":
      return "Akun Anda sedang dinonaktifkan. Hubungi admin untuk informasi lebih lanjut.";
    case "invalid_token":
    case "EXPIRED_TOKEN":
      return "Tautan masuk tidak valid atau sudah kedaluwarsa. Silakan minta tautan baru.";
    case "method_disabled":
      return "Metode masuk tersebut sedang dinonaktifkan oleh administrator.";
    default:
      return null;
  }
}

export default async function LoginPage({
  searchParams,
}: {
  searchParams: Promise<Record<string, string | string[] | undefined>>;
}) {
  const params = await searchParams;
  const safeNext = await resolveLoginNextPath(params);
  const initialError = mapLoginError(firstSearchParam(params.error));
  const activated = firstSearchParam(params.activated) === "1";

  const verified = await getVerifiedSession(await headers());
  if (verified.state === "authenticated") {
    redirect(safeNext);
  }
  if (verified.state === "needs_mfa_setup") {
    redirect(`/setup-mfa?next=${encodeURIComponent(safeNext)}`);
  }
  if (verified.state === "needs_mfa_verify") {
    redirect(`/login/verify-2fa?next=${encodeURIComponent(safeNext)}`);
  }
  if (verified.state === "suspended") {
    redirect("/access-denied?reason=suspended");
  }

  const { brandName, authMethods } = await getPublicAuthConfigWithMethods();
  const loginDescription = authMethods.passkeyEnabled
    ? "Pilih metode masuk utama Anda. Verifikasi Authenticator App tetap wajib pada login non-Passkey."
    : "Masuk dengan akun terdaftar Anda. Verifikasi Authenticator App (TOTP) tetap wajib setelahnya.";

  return (
    <AuthSplitShell
      brandName={brandName}
      eyebrow="Autentikasi SSO"
      title="Masuk ke akun Anda"
      description={loginDescription}
      footer={
        <p>
          Belum memiliki akun? Akses bersifat khusus undangan. Hubungi admin{" "}
          <span className="font-medium text-[var(--ink)]">{brandName}</span>{" "}
          bila Anda membutuhkan tautan aktivasi.
        </p>
      }
    >
      <LoginForm
        nextPath={safeNext}
        authMethods={{
          magicLinkEnabled: authMethods.magicLinkEnabled,
          emailOtpEnabled: authMethods.emailOtpEnabled,
          passkeyEnabled: authMethods.passkeyEnabled,
          googleEnabled: authMethods.googleEnabled,
        }}
        initialError={initialError}
        activated={activated}
      />
    </AuthSplitShell>
  );
}
