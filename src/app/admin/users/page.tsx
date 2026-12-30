import { asc } from "drizzle-orm";
import { UsersConsole } from "@/components/admin/users-console";
import { db } from "@/db";
import { groups } from "@/db/schema";
import {
  listActiveAppOptions,
  listAdminInvites,
  listAdminUsers,
} from "@/lib/admin/queries";
import { requireAdminPage } from "@/lib/auth/admin-guard";

export const dynamic = "force-dynamic";

export default async function AdminUsersPage() {
  const admin = await requireAdminPage("admin", "/admin/users");

  const [users, invites, groupRows, appOptions] = await Promise.all([
    listAdminUsers(),
    listAdminInvites(),
    db
      .select({
        id: groups.id,
        slug: groups.slug,
        name: groups.name,
        groupType: groups.groupType,
      })
      .from(groups)
      .orderBy(asc(groups.groupType), asc(groups.name)),
    listActiveAppOptions(),
  ]);

  return (
    <UsersConsole
      actorSystemRole={admin.user.systemRole}
      initialUsers={users}
      initialInvites={invites}
      groups={groupRows}
      apps={appOptions}
    />
  );
}
