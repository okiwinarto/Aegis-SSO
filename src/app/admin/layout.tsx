import type { ReactNode } from "react";
import { Shield } from "lucide-react";
import { AdminTabs } from "@/components/admin/admin-tabs";
import { PortalNavbar } from "@/components/layout/portal-navbar";
import { requireAdminPage } from "@/lib/auth/admin-guard";
import { getPublicAuthConfig } from "@/lib/auth/public-config";

export const dynamic = "force-dynamic";

export default async function AdminLayout({
  children,
}: {
  children: ReactNode;
}) {
  const admin = await requireAdminPage("admin", "/admin");
  const { brandName } = getPublicAuthConfig();
  const isSuperAdmin = admin.user.systemRole === "super_admin";

  return (
    <div className="bg-editorial-canvas min-h-screen">
      <PortalNavbar
        brandName={brandName}
        user={{
          id: admin.user.id,
          name: admin.user.name,
          email: admin.user.email,
          userType: admin.user.userType,
          systemRole: admin.user.systemRole,
        }}
      />

      <main className="mx-auto max-w-6xl space-y-6 px-4 py-8 sm:px-6 lg:px-8 lg:py-10">
        <header className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
          <div className="space-y-1.5">
            <div className="flex flex-wrap items-center gap-2">
              <span className="inline-flex items-center gap-1.5 rounded-full border border-[var(--accent-border)] bg-[var(--accent-soft)] px-2.5 py-0.5 text-[11px] font-semibold text-[var(--accent)]">
                <Shield className="h-3 w-3" aria-hidden="true" />
                <span>{isSuperAdmin ? "Super Admin" : "Admin"}</span>
              </span>
            </div>
            <h1 className="text-2xl font-bold tracking-tight text-[var(--ink)] sm:text-3xl">
              Panel Admin
            </h1>
            <p className="text-sm text-[var(--ink-muted)]">
              Kelola pengguna, undangan, grup, izin aplikasi, dan jejak audit{" "}
              {brandName}.
            </p>
          </div>
        </header>

        <AdminTabs isSuperAdmin={isSuperAdmin} />

        <div>{children}</div>
      </main>
    </div>
  );
}
