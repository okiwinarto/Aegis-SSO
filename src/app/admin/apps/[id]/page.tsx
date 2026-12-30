import { notFound } from "next/navigation";
import { AppDetailConsole } from "@/components/admin/app-detail-console";
import { AppSubnav } from "@/components/admin/app-subnav";
import { getAdminAppDetail } from "@/lib/apps/service";
import { requireAdminPage } from "@/lib/auth/admin-guard";

export const dynamic = "force-dynamic";

interface PageProps {
  params: Promise<{ id: string }>;
}

export default async function AdminAppDetailPage({ params }: PageProps) {
  const { id } = await params;
  const appId = id.trim();
  const admin = await requireAdminPage(
    "admin",
    `/admin/apps/${encodeURIComponent(appId)}`,
  );

  if (!appId || appId.length > 128) {
    notFound();
  }

  const detail = await getAdminAppDetail(appId);
  if (!detail) {
    notFound();
  }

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
      <AppDetailConsole
        actorSystemRole={admin.user.systemRole}
        initialApp={detail}
      />
    </div>
  );
}
