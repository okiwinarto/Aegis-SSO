import { asc } from "drizzle-orm";
import { GroupsConsole } from "@/components/admin/groups-console";
import { db } from "@/db";
import { user } from "@/db/schema";
import { listActiveAppOptions, listAdminGroups } from "@/lib/admin/queries";
import { requireAdminPage } from "@/lib/auth/admin-guard";

export const dynamic = "force-dynamic";

export default async function AdminGroupsPage() {
  const admin = await requireAdminPage("admin", "/admin/groups");

  const [groupItems, userRows, appOptions] = await Promise.all([
    listAdminGroups(),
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
    listActiveAppOptions(),
  ]);

  return (
    <GroupsConsole
      actorId={admin.user.id}
      actorSystemRole={admin.user.systemRole}
      initialGroups={groupItems}
      users={userRows}
      apps={appOptions}
    />
  );
}
