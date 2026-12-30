import { headers } from "next/headers";
import { redirect } from "next/navigation";
import { AuthSplitShell } from "@/components/auth/auth-split-shell";
import { Verify2faForm } from "@/components/auth/verify-2fa-form";
import { getVerifiedSession } from "@/lib/auth/mfa-gate";
import { firstSearchParam, getPublicAuthConfig } from "@/lib/auth/public-config";
import { sanitizeRedirectPath } from "@/lib/auth/redirects";

export const dynamic = "force-dynamic";

export default async function Verify2faPage({
  searchParams,
}: {
  searchParams: Promise<Record<string, string | string[] | undefined>>;
}) {
  const params = await searchParams;
  const rawNext = firstSearchParam(params.next);
  const queryNext = rawNext ? sanitizeRedirectPath(rawNext, "/portal") : null;
  const fallbackNext = queryNext ?? "/portal";

  const verified = await getVerifiedSession(await headers());
  if (verified.state === "authenticated") {
    redirect(fallbackNext);
  }
  if (verified.state === "needs_mfa_setup") {
    redirect(`/setup-mfa?next=${encodeURIComponent(fallbackNext)}`);
  }
  if (verified.state === "suspended") {
    redirect("/access-denied?reason=suspended");
  }

  const { brandName } = getPublicAuthConfig();

  return (
    <AuthSplitShell
      brandName={brandName}
      eyebrow="Langkah Keamanan Wajib"
      title="Verifikasi 2FA Authenticator"
      description="Masukkan 6 digit kode dari aplikasi Authenticator Anda untuk menyelesaikan sesi masuk."
      sideEyebrow="Verifikasi Dua Langkah"
      sideTitle="Satu lapis tambahan menjaga seluruh aplikasi tetap aman."
      sideDescription="Kode TOTP berubah setiap 30 detik. Tidak ada opsi melewati verifikasi perangkat di setiap login baru."
      sideFooter="Tantangan verifikasi berlaku 10 menit"
    >
      <Verify2faForm queryNext={queryNext} />
    </AuthSplitShell>
  );
}
