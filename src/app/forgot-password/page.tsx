import { AuthSplitShell } from "@/components/auth/auth-split-shell";
import { ForgotPasswordForm } from "@/components/auth/forgot-password-form";
import { getPublicAuthConfig } from "@/lib/auth/public-config";

export const dynamic = "force-dynamic";

export default function ForgotPasswordPage() {
  const { brandName } = getPublicAuthConfig();

  return (
    <AuthSplitShell
      brandName={brandName}
      eyebrow="Pemulihan Akses"
      title="Lupa kata sandi?"
      description="Masukkan email terdaftar Anda. Kami akan mengirimkan tautan pengaturan ulang jika akun aktif ditemukan."
      sideEyebrow="Keamanan Akun"
      sideTitle="Reset kata sandi mengakhiri seluruh sesi lama."
      sideDescription="Demi menjaga keamanan akun, setelah kata sandi diubah Anda akan diminta masuk kembali dan melakukan verifikasi 2FA."
    >
      <ForgotPasswordForm />
    </AuthSplitShell>
  );
}
