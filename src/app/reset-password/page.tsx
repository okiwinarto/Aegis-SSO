import Link from "next/link";
import { AlertCircle, ArrowLeft } from "lucide-react";
import { AuthSplitShell } from "@/components/auth/auth-split-shell";
import { ResetPasswordForm } from "@/components/auth/reset-password-form";
import { firstSearchParam, getPublicAuthConfig } from "@/lib/auth/public-config";

export const dynamic = "force-dynamic";

export default async function ResetPasswordPage({
  searchParams,
}: {
  searchParams: Promise<Record<string, string | string[] | undefined>>;
}) {
  const params = await searchParams;
  const token = firstSearchParam(params.token)?.trim() ?? "";
  const error = firstSearchParam(params.error);
  const { brandName } = getPublicAuthConfig();

  const invalid = !token || error === "INVALID_TOKEN";

  return (
    <AuthSplitShell
      brandName={brandName}
      eyebrow="Pemulihan Akses"
      title={
        invalid ? "Tautan reset tidak valid" : "Buat kata sandi baru"
      }
      description={
        invalid
          ? "Tautan pengaturan ulang mungkin sudah kedaluwarsa atau pernah digunakan."
          : "Gunakan kata sandi kuat sepanjang 12–128 karakter yang tidak dipakai di layanan lain."
      }
      sideEyebrow="Keamanan Akun"
      sideTitle="Pilih kata sandi baru yang mudah Anda kelola di password manager."
      sideDescription="Setelah tersimpan, semua sesi aktif sebelumnya akan dicabut otomatis dan verifikasi Authenticator tetap berlaku."
    >
      {invalid ? (
        <div className="space-y-5">
          <div
            role="alert"
            className="flex items-start gap-2.5 rounded-xl border border-[var(--amber-border)] bg-[var(--amber-soft)] p-4 text-xs leading-relaxed text-[var(--amber-ink)]"
          >
            <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
            <span>
              Silakan minta tautan reset kata sandi baru melalui halaman lupa
              kata sandi.
            </span>
          </div>
          <Link href="/forgot-password" className="sso-btn-primary w-full">
            Minta Tautan Baru
          </Link>
          <div className="text-center">
            <Link
              href="/login"
              className="inline-flex items-center gap-1.5 text-xs font-medium text-[var(--ink-muted)] hover:text-[var(--ink)]"
            >
              <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Kembali ke Login</span>
            </Link>
          </div>
        </div>
      ) : (
        <ResetPasswordForm token={token} />
      )}
    </AuthSplitShell>
  );
}
