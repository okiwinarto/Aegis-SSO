import { AppsConsole } from "@/components/admin/apps-console";
import { listAdminApps } from "@/lib/apps/service";
import { requireAdminPage } from "@/lib/auth/admin-guard";

export const dynamic = "force-dynamic";

export default async function AdminAppsPage() {
  const admin = await requireAdminPage("admin", "/admin/apps");
  const apps = await listAdminApps();

  return (
    <AppsConsole
      actorSystemRole={admin.user.systemRole}
      initialApps={apps}
    />
  );
}
