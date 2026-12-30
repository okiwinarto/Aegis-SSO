import { asc } from "drizzle-orm";
import { notFound } from "next/navigation";
import { AppAccessConsole } from "@/components/admin/app-access-console";
import { AppSubnav } from "@/components/admin/app-subnav";
import { db } from "@/db";
import { groups, user } from "@/db/schema";
import { getAdminAppDetail } from "@/lib/apps/service";
import { requireAdminPage } from "@/lib/auth/admin-guard";

export const dynamic = "force-dynamic";

interface PageProps {
  params: Promise<{ id: string }>;
}

export default async function AdminAppAccessPage({ params }: PageProps) {
  const { id } = await params;
  const appId = id.trim();
  const admin = await requireAdminPage(
    "admin",
    `/admin/apps/${encodeURIComponent(appId)}/access`,
  );

  if (!appId || appId.length > 128) {
    notFound();
  }

  const [detail, allUsers, allGroups] = await Promise.all([
    getAdminAppDetail(appId),
    db
      .select({
        id: user.id,
        name: user.name,
        email: user.email,
        userType: user.userType,
        systemRole: user.systemRole,
        status: user.status,
      })
      .from(user)
      .orderBy(asc(user.name), asc(user.email)),
    db
      .select({
        id: groups.id,
        slug: groups.slug,
        name: groups.name,
        groupType: groups.groupType,
      })
      .from(groups)
      .orderBy(asc(groups.groupType), asc(groups.name)),
  ]);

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
      <AppAccessConsole
        actorId={admin.user.id}
        actorSystemRole={admin.user.systemRole}
        appId={detail.id}
        audience={detail.audience}
        status={detail.status}
        availableRoles={detail.availableRoles}
        defaultRole={detail.defaultRole}
        userAssignments={detail.userAssignments}
        groupAssignments={detail.groupAssignments}
        allUsers={allUsers}
        allGroups={allGroups}
      />
    </div>
  );
}
