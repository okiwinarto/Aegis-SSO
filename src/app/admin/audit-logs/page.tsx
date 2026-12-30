import { AuditLogsConsole } from "@/components/admin/audit-logs-console";
import {
  DEFAULT_AUDIT_LOG_LIMIT,
  listActiveAppOptions,
  listAuditEventTypes,
  listAuditLogs,
} from "@/lib/admin/queries";
import { requireAdminPage } from "@/lib/auth/admin-guard";

export const dynamic = "force-dynamic";

export default async function AdminAuditLogsPage() {
  await requireAdminPage("admin", "/admin/audit-logs");

  const [initialData, eventTypes, appOptions] = await Promise.all([
    listAuditLogs({ page: 1, limit: DEFAULT_AUDIT_LOG_LIMIT }),
    listAuditEventTypes(),
    listActiveAppOptions(),
  ]);

  return (
    <AuditLogsConsole
      initialData={initialData}
      eventTypes={eventTypes}
      apps={appOptions.map((app) => ({
        id: app.id,
        slug: app.slug,
        name: app.name,
      }))}
    />
  );
}
