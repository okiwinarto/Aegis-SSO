import Link from "next/link";
import { ArrowLeft, ShieldAlert } from "lucide-react";
import { ThemeToggle } from "@/components/theme-toggle";
import {
  firstSearchParam,
  getPublicAuthConfig,
  sanitizeSlugLabel,
} from "@/lib/auth/public-config";

export const dynamic = "force-dynamic";

function resolveDenialCopy(reason: string | null, appSlug: string | null) {
  const appLabel = appSlug ? `aplikasi "${appSlug}"` : "aplikasi ini";
  switch (reason) {
    case "suspended":
      return {
        badge: "Akun Dinonaktifkan",
        title: "Akun Anda sedang tidak aktif",
        body: "Sesi dan akses masuk Anda sementara ditangguhkan oleh admin. Hubungi pengelola ruang kerja jika ini adalah kekeliruan.",
      };
    case "audience_blocked":
    case "audience_mismatch":
      return {
        badge: "Akses Terbatas",
        title: "Aplikasi ini khusus tim internal",
        body: `Akun mitra eksternal tidak diizinkan membuka ${appLabel}. Anda tetap dapat menggunakan aplikasi lain yang muncul di portal Anda.`,
      };
    case "app_archived":
      return {
        badge: "Aplikasi Diarsipkan",
        title: `${appSlug ? `Aplikasi "${appSlug}"` : "Aplikasi ini"} sudah tidak aktif`,
        body: "Aplikasi telah diarsipkan oleh admin sehingga tidak dapat dibuka kembali melalui portal.",
      };
    case "explicit_deny":
      return {
        badge: "Akses Ditolak",
        title: `Izin untuk ${appLabel} dibatasi`,
        body: "Admin menetapkan pengecualian akses untuk akun Anda pada aplikasi ini. Hubungi admin apabila Anda memerlukan izin kerja.",
      };
    case "not_invited":
    case "invite_not_accepted":
      return {
        badge: "Undangan Diperlukan",
        title: "Akun belum diaktifkan melalui undangan",
        body: "Sistem ini tidak membuka pendaftaran publik. Pastikan Anda sudah menerima dan mengaktifkan tautan undangan dari admin.",
      };
    default:
      return {
        badge: "Akses Ditolak",
        title: `Anda belum memiliki izin ke ${appLabel}`,
        body: "Akun SSO Anda aktif, namun belum terdaftar sebagai anggota aplikasi yang diminta. Silakan minta admin menambahkan penugasan aplikasi.",
      };
  }
}

export default async function AccessDeniedPage({
  searchParams,
}: {
  searchParams: Promise<Record<string, string | string[] | undefined>>;
}) {
  const params = await searchParams;
  const reason = firstSearchParam(params.reason);
  const appSlug = sanitizeSlugLabel(firstSearchParam(params.app));
  const { brandName } = getPublicAuthConfig();
  const copy = resolveDenialCopy(reason, appSlug);

  return (
    <div className="bg-editorial-canvas flex min-h-screen flex-col items-center justify-center px-4 py-10">
      <div className="mb-4 flex w-full max-w-[540px] items-center justify-between">
        <div className="flex items-center gap-2 text-sm font-semibold text-[var(--ink)]">
          <span
            className="h-2 w-2 rounded-full bg-[var(--accent)]"
            aria-hidden="true"
          />
          <span>{brandName}</span>
        </div>
        <ThemeToggle />
      </div>

      <main className="editorial-card w-full max-w-[540px] overflow-hidden rounded-2xl">
        <div className="accent-stripe" aria-hidden="true" />
        <div className="space-y-6 p-8 sm:p-10">
          <div className="inline-flex h-12 w-12 items-center justify-center rounded-xl border border-[var(--danger-border)] bg-[var(--danger-soft)]">
            <ShieldAlert
              className="h-6 w-6 text-[var(--danger)]"
              aria-hidden="true"
            />
          </div>

          <div className="space-y-2.5">
            <span className="inline-flex items-center rounded-full border border-[var(--danger-border)] bg-[var(--danger-soft)] px-2.5 py-0.5 text-[11px] font-semibold text-[var(--danger-ink)]">
              {copy.badge}
            </span>
            <h1 className="text-2xl font-bold tracking-tight text-[var(--ink)]">
              {copy.title}
            </h1>
            <p className="text-sm leading-relaxed text-[var(--ink-muted)]">
              {copy.body}
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-3 border-t border-[var(--border)] pt-6">
            <Link href="/portal" className="sso-btn-primary">
              <ArrowLeft className="h-4 w-4" aria-hidden="true" />
              <span>Kembali ke Portal</span>
            </Link>
            <Link href="/login" className="sso-btn-secondary">
              Halaman Login
            </Link>
          </div>
        </div>
      </main>
    </div>
  );
}
