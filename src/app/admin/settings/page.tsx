import { AuthSettingsConsole } from "@/components/admin/auth-settings-console";
import { requireAdminPage } from "@/lib/auth/admin-guard";
import {
  getAuthMethodSettings,
  isGoogleEnvConfigured,
} from "@/lib/auth/settings";
import { getEnv } from "@/lib/env";

export const dynamic = "force-dynamic";

export default async function AdminSettingsPage() {
  await requireAdminPage("super_admin", "/admin/settings");

  const record = await getAuthMethodSettings();
  const googleConfigured = isGoogleEnvConfigured(getEnv());

  return (
    <AuthSettingsConsole
      initialSettings={record.settings}
      googleConfigured={googleConfigured}
      updatedAt={record.updatedAt ? record.updatedAt.toISOString() : null}
      updatedByEmail={record.updatedByEmail}
    />
  );
}
