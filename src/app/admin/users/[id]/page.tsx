import { asc } from "drizzle-orm";
import { notFound } from "next/navigation";
import { UserDetailConsole } from "@/components/admin/user-detail-console";
import { db } from "@/db";
import { groups } from "@/db/schema";
import { getAdminUserDetail } from "@/lib/admin/queries";
import { requireAdminPage } from "@/lib/auth/admin-guard";

export const dynamic = "force-dynamic";

interface PageProps {
  params: Promise<{ id: string }>;
}

export default async function AdminUserDetailPage({ params }: PageProps) {
  const { id } = await params;
  const targetId = id.trim();
  const admin = await requireAdminPage(
    "admin",
    `/admin/users/${encodeURIComponent(targetId)}`,
  );

  if (!targetId || targetId.length > 128) {
    notFound();
  }

  const [detail, allGroups] = await Promise.all([
    getAdminUserDetail(targetId),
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
    <UserDetailConsole
      actorId={admin.user.id}
      actorSystemRole={admin.user.systemRole}
      initialUser={detail.user}
      initialGroups={detail.groups}
      allGroups={allGroups}
      initialActiveSessionCount={detail.activeSessionCount}
      initialEffectiveApps={detail.effectiveApps}
    />
  );
}
