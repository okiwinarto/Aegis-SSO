import { headers } from "next/headers";
import { redirect } from "next/navigation";
import { KeyRound, LayoutGrid, ShieldCheck } from "lucide-react";
import { PortalNavbar } from "@/components/layout/portal-navbar";
import { PortalDirectory } from "@/components/portal/portal-directory";
import { listPortalAppsForUser } from "@/lib/access/service";
import { getVerifiedSession } from "@/lib/auth/mfa-gate";
import { getPublicAuthConfig } from "@/lib/auth/public-config";

export const dynamic = "force-dynamic";

export default async function PortalPage() {
  const verified = await getVerifiedSession(await headers());
  if (verified.state === "unauthenticated") {
    redirect("/login?next=%2Fportal");
  }
  if (verified.state === "suspended") {
    redirect("/access-denied?reason=suspended");
  }
  if (verified.state === "needs_mfa_setup") {
    redirect("/setup-mfa?next=%2Fportal");
  }
  if (verified.state === "needs_mfa_verify") {
    redirect("/login/verify-2fa?next=%2Fportal");
  }

  const { brandName } = getPublicAuthConfig();
  const apps = await listPortalAppsForUser(verified.user.id);
  const firstName = verified.user.name.trim().split(/\s+/)[0] || verified.user.name;
  const ssoCount = apps.filter((app) => app.mode === "sso").length;
  const manualCount = apps.length - ssoCount;
  const isExternal = verified.user.userType === "external";

  return (
    <div className="bg-editorial-canvas min-h-screen">
      <PortalNavbar
        brandName={brandName}
        user={{
          id: verified.user.id,
          name: verified.user.name,
          email: verified.user.email,
          userType: verified.user.userType,
          systemRole: verified.user.systemRole,
        }}
      />

      <main className="mx-auto max-w-6xl space-y-8 px-4 py-8 sm:px-6 lg:px-8 lg:py-10">
        <section className="editorial-card overflow-hidden rounded-2xl">
          <div className="flex flex-col justify-between gap-6 p-6 sm:p-8 lg:flex-row lg:items-center">
            <div className="space-y-2.5">
              <div className="flex flex-wrap items-center gap-2">
                <span
                  className={`inline-flex items-center rounded-full border px-2.5 py-0.5 text-[11px] font-semibold ${
                    isExternal
                      ? "border-[var(--amber-border)] bg-[var(--amber-soft)] text-[var(--amber-ink)]"
                      : "border-[var(--accent-border)] bg-[var(--accent-soft)] text-[var(--accent)]"
                  }`}
                >
                  {isExternal ? "Mitra Eksternal" : "Tim Internal"}
                </span>
                <span className="inline-flex items-center gap-1 text-xs font-medium text-[var(--ink-subtle)]">
                  <ShieldCheck
                    className="h-3.5 w-3.5 text-[var(--accent)]"
                    aria-hidden="true"
                  />
                  <span>2FA Aktif</span>
                </span>
              </div>
              <h1 className="text-2xl font-bold tracking-tight text-[var(--ink)] sm:text-3xl">
                Selamat datang, {firstName}
              </h1>
              <p className="max-w-xl text-sm leading-relaxed text-[var(--ink-muted)]">
                Pilih aplikasi kerja di bawah untuk melanjutkan. Sesi Anda
                dilindungi verifikasi dua langkah dan dikelola terpusat melalui{" "}
                {brandName}.
              </p>
            </div>

            <div className="grid shrink-0 grid-cols-3 gap-3 sm:gap-4">
              <div className="rounded-xl border border-[var(--border)] bg-[var(--surface-subtle)] px-4 py-3 text-center">
                <LayoutGrid
                  className="mx-auto mb-1 h-4 w-4 text-[var(--accent)]"
                  aria-hidden="true"
                />
                <p className="text-xl font-bold tabular-nums text-[var(--ink)]">
                  {apps.length}
                </p>
                <p className="text-[11px] font-medium text-[var(--ink-muted)]">
                  Total
                </p>
              </div>
              <div className="rounded-xl border border-[var(--border)] bg-[var(--surface-subtle)] px-4 py-3 text-center">
                <ShieldCheck
                  className="mx-auto mb-1 h-4 w-4 text-[var(--accent)]"
                  aria-hidden="true"
                />
                <p className="text-xl font-bold tabular-nums text-[var(--ink)]">
                  {ssoCount}
                </p>
                <p className="text-[11px] font-medium text-[var(--ink-muted)]">
                  SSO
                </p>
              </div>
              <div className="rounded-xl border border-[var(--border)] bg-[var(--surface-subtle)] px-4 py-3 text-center">
                <KeyRound
                  className="mx-auto mb-1 h-4 w-4 text-[var(--amber)]"
                  aria-hidden="true"
                />
                <p className="text-xl font-bold tabular-nums text-[var(--ink)]">
                  {manualCount}
                </p>
                <p className="text-[11px] font-medium text-[var(--ink-muted)]">
                  Manual
                </p>
              </div>
            </div>
          </div>
        </section>

        <PortalDirectory
          apps={apps.map((app) => ({
            id: app.id,
            slug: app.slug,
            name: app.name,
            description: app.description,
            category: app.category,
            stackLabel: isExternal ? null : app.stackLabel,
            iconText: app.iconText,
            iconUrl: app.iconUrl,
            accentColor: app.accentColor,
            mode: app.mode,
            status: app.status,
            role: app.role,
            canBypassMaintenance: app.canBypassMaintenance,
          }))}
          userType={verified.user.userType}
        />
      </main>
    </div>
  );
}
