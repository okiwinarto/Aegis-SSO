"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import {
  AppWindow,
  FileText,
  SlidersHorizontal,
  Users,
  UsersRound,
} from "lucide-react";

const ADMIN_TABS = [
  {
    href: "/admin/users",
    label: "Pengguna & Undangan",
    match: (path: string) =>
      path === "/admin" ||
      path === "/admin/users" ||
      path.startsWith("/admin/users/"),
    icon: Users,
    superAdminOnly: false,
  },
  {
    href: "/admin/groups",
    label: "Grup",
    match: (path: string) =>
      path === "/admin/groups" || path.startsWith("/admin/groups/"),
    icon: UsersRound,
    superAdminOnly: false,
  },
  {
    href: "/admin/apps",
    label: "Aplikasi",
    match: (path: string) =>
      path === "/admin/apps" || path.startsWith("/admin/apps/"),
    icon: AppWindow,
    superAdminOnly: false,
  },
  {
    href: "/admin/audit-logs",
    label: "Log Audit",
    match: (path: string) =>
      path === "/admin/audit-logs" || path.startsWith("/admin/audit-logs/"),
    icon: FileText,
    superAdminOnly: false,
  },
  {
    href: "/admin/settings",
    label: "Pengaturan Login",
    match: (path: string) =>
      path === "/admin/settings" || path.startsWith("/admin/settings/"),
    icon: SlidersHorizontal,
    superAdminOnly: true,
  },
] as const;

export function AdminTabs({ isSuperAdmin = false }: { isSuperAdmin?: boolean }) {
  const pathname = usePathname() ?? "";
  const visibleTabs = ADMIN_TABS.filter(
    (tab) => !tab.superAdminOnly || isSuperAdmin,
  );

  return (
    <nav
      aria-label="Navigasi panel admin"
      className="flex gap-1 overflow-x-auto rounded-xl border border-[var(--border)] bg-[var(--surface)] p-1.5"
    >
      {visibleTabs.map((tab) => {
        const active = tab.match(pathname);
        const Icon = tab.icon;
        return (
          <Link
            key={tab.href}
            href={tab.href}
            aria-current={active ? "page" : undefined}
            className={`inline-flex shrink-0 items-center gap-2 rounded-lg px-3.5 py-2 text-sm font-medium transition-colors focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[var(--accent)] ${
              active
                ? "bg-[var(--accent-soft)] text-[var(--accent)]"
                : "text-[var(--ink-muted)] hover:bg-[var(--surface-subtle)] hover:text-[var(--ink)]"
            }`}
          >
            <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
            <span>{tab.label}</span>
          </Link>
        );
      })}
    </nav>
  );
}
