import { headers } from "next/headers";
import { redirect } from "next/navigation";
import { AuthSplitShell } from "@/components/auth/auth-split-shell";
import { SetupMfaWizard } from "@/components/auth/setup-mfa-wizard";
import { getVerifiedSession } from "@/lib/auth/mfa-gate";
import { firstSearchParam, getPublicAuthConfig } from "@/lib/auth/public-config";
import { sanitizeRedirectPath } from "@/lib/auth/redirects";

export const dynamic = "force-dynamic";

export default async function SetupMfaPage({
  searchParams,
}: {
  searchParams: Promise<Record<string, string | string[] | undefined>>;
}) {
  const params = await searchParams;
  const safeNext = sanitizeRedirectPath(firstSearchParam(params.next), "/portal");

  const verified = await getVerifiedSession(await headers());
  if (verified.state === "unauthenticated") {
    redirect(`/login?next=${encodeURIComponent(safeNext)}`);
  }
  if (verified.state === "suspended") {
    redirect("/access-denied?reason=suspended");
  }
  if (verified.state === "needs_mfa_verify") {
    redirect(`/login/verify-2fa?next=${encodeURIComponent(safeNext)}`);
  }
  if (verified.state === "authenticated") {
    redirect(safeNext);
  }

  const { brandName } = getPublicAuthConfig();

  return (
    <AuthSplitShell
      brandName={brandName}
      eyebrow="Pengaturan Keamanan Wajib"
      title="Aktifkan Authenticator App (2FA)"
      description="Sebelum membuka portal aplikasi, hubungkan akun Anda dengan aplikasi Authenticator dan simpan kode pemulihan."
      sideEyebrow="Tahap Aktivasi Awal"
      sideTitle="Wajib diselesaikan sekali sebelum mengakses portal."
      sideDescription="Pindai kode QR menggunakan Google Authenticator, Authy, atau 1Password, lalu simpan 10 kode pemulihan cadangan."
      sideFooter="Akses portal terbuka otomatis setelah kode pemulihan disimpan"
    >
      <SetupMfaWizard
        userEmail={verified.user.email}
        nextPath={safeNext}
        brandName={brandName}
      />
    </AuthSplitShell>
  );
}
