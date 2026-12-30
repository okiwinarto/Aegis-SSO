import Link from "next/link";
import { notFound } from "next/navigation";
import { Code2 } from "lucide-react";
import { AppSubnav } from "@/components/admin/app-subnav";
import { IntegrationKitConsole } from "@/components/admin/integration-kit-console";
import { getAdminAppDetail } from "@/lib/apps/service";
import { requireAdminPage } from "@/lib/auth/admin-guard";
import { getEnv } from "@/lib/env";
import { generateIntegrationKit } from "@/lib/integration/kit-generator";

export const dynamic = "force-dynamic";

interface PageProps {
  params: Promise<{ id: string }>;
}

export default async function AdminAppIntegrationPage({ params }: PageProps) {
  const { id } = await params;
  const appId = id.trim();
  await requireAdminPage(
    "admin",
    `/admin/apps/${encodeURIComponent(appId)}/integration`,
  );

  if (!appId || appId.length > 128) {
    notFound();
  }

  const detail = await getAdminAppDetail(appId);
  if (!detail) {
    notFound();
  }

  const env = getEnv();

  return (
    <div className="space-y-6">
      <AppSubnav
        appId={detail.id}
        appName={detail.name}
        appSlug={detail.slug}
        iconText={detail.iconText}
        accentColor={detail.accentColor}
        mode={detail.mode}
        audience={detail.audience}
        status={detail.status}
      />

      {detail.mode !== "sso" || !detail.oauthClientId ? (
        <div className="editorial-card flex flex-col items-center gap-3 rounded-2xl p-10 text-center">
          <div className="flex h-11 w-11 items-center justify-center rounded-xl border border-[var(--border)] bg-[var(--surface-subtle)] text-[var(--ink-muted)]">
            <Code2 className="h-5 w-5" aria-hidden="true" />
          </div>
          <div className="space-y-1">
            <h3 className="text-base font-bold text-[var(--ink)]">
              Kit Integrasi OIDC Tidak Diperlukan
            </h3>
            <p className="max-w-md text-xs leading-relaxed text-[var(--ink-muted)]">
              Aplikasi ini berstatus <strong>Bookmark</strong> tanpa klien OIDC.
              Ubah ke mode SSO (oleh Super Admin) jika ingin mengintegrasikan
              login terpusat.
            </p>
          </div>
          <Link
            href={`/admin/apps/${encodeURIComponent(detail.id)}`}
            className="sso-btn-secondary mt-2 text-xs"
          >
            Kembali ke Pengaturan
          </Link>
        </div>
      ) : (
        <IntegrationKitConsole
          clientId={detail.oauthClientId}
          kit={generateIntegrationKit({
            appName: detail.name,
            appSlug: detail.slug,
            issuerUrl: env.APP_URL,
            clientId: detail.oauthClientId,
            redirectUris: detail.oauth?.redirectUris ?? [],
            postLogoutRedirectUris: detail.oauth?.postLogoutRedirectUris ?? [],
            backchannelLogoutUri: detail.oauth?.backchannelLogoutUri ?? null,
            allowOfflineAccess: detail.allowOfflineAccess,
            availableRoles: detail.availableRoles,
            defaultRole: detail.defaultRole,
            audience: detail.audience,
          })}
        />
      )}
    </div>
  );
}
