import Link from "next/link";
import { AlertCircle, ArrowLeft } from "lucide-react";
import { AcceptInviteForm } from "@/components/auth/accept-invite-form";
import { AuthSplitShell } from "@/components/auth/auth-split-shell";
import { firstSearchParam, getPublicAuthConfig } from "@/lib/auth/public-config";
import { verifyInviteToken } from "@/lib/invites/service";

export const dynamic = "force-dynamic";

function formatExpiry(date: Date): string {
  return (
    new Intl.DateTimeFormat("id-ID", {
      dateStyle: "long",
      timeStyle: "short",
      timeZone: "Asia/Jakarta",
    }).format(date) + " WIB"
  );
}

export default async function AcceptInvitePage({
  searchParams,
}: {
  searchParams: Promise<Record<string, string | string[] | undefined>>;
}) {
  const params = await searchParams;
  const rawToken = firstSearchParam(params.token)?.trim() ?? "";
  const { brandName } = getPublicAuthConfig();

  const preview = rawToken ? await verifyInviteToken(rawToken) : null;

  if (!preview) {
    return (
      <AuthSplitShell
        brandName={brandName}
        eyebrow="Undangan Tidak Valid"
        title="Tautan aktivasi tidak dapat dipakai"
        description="Tautan undangan mungkin sudah pernah digunakan, dicabut admin, atau melewati batas waktu 72 jam."
        sideEyebrow="Akses Khusus Undangan"
        sideTitle="Setiap tautan undangan hanya berlaku satu kali."
        sideDescription="Demi keamanan, tautan yang sudah terpakai atau kedaluwarsa otomatis dinonaktifkan oleh server."
      >
        <div className="space-y-5">
          <div
            role="alert"
            className="flex items-start gap-2.5 rounded-xl border border-[var(--amber-border)] bg-[var(--amber-soft)] p-4 text-sm text-[var(--amber-ink)]"
          >
            <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
            <p className="text-xs leading-relaxed">
              Silakan hubungi admin{" "}
              <strong className="font-semibold">{brandName}</strong> untuk
              meminta tautan undangan baru, atau kembali ke halaman login jika
              akun Anda sudah pernah diaktifkan.
            </p>
          </div>

          <Link href="/login" className="sso-btn-primary w-full">
            <ArrowLeft className="h-4 w-4" aria-hidden="true" />
            <span>Kembali ke Login</span>
          </Link>
        </div>
      </AuthSplitShell>
    );
  }

  return (
    <AuthSplitShell
      brandName={brandName}
      eyebrow="Aktivasi Akun Baru"
      title="Siapkan akun SSO Anda"
      description="Konfirmasi nama lengkap dan buat kata sandi minimal 12 karakter. Setelah ini Anda langsung diarahkan ke pengaturan 2FA."
      sideEyebrow="Selamat Datang"
      sideTitle="Satu langkah lagi menuju portal aplikasi Anda."
      sideDescription="Akun undangan Anda sudah disiapkan beserta peran awal aplikasi oleh admin. Anda hanya perlu membuat kata sandi dan mengaktifkan Authenticator App."
      sideFooter="Tautan undangan akan hangus otomatis setelah aktivasi selesai"
    >
      <AcceptInviteForm
        token={rawToken}
        email={preview.email}
        initialName={preview.name}
        userType={preview.userType}
        expiresAtLabel={formatExpiry(preview.expiresAt)}
      />
    </AuthSplitShell>
  );
}
