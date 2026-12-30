"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { ArrowLeft, Code2, Settings, ShieldCheck } from "lucide-react";
import { AudienceBadge } from "@/components/admin/admin-ui";
import { sanitizeAccentColor } from "@/lib/portal/url";

export function AppSubnav({
  appId,
  appName,
  appSlug,
  iconText,
  accentColor,
  mode,
  audience,
  status,
}: {
  appId: string;
  appName: string;
  appSlug: string;
  iconText: string;
  accentColor: string;
  mode: "sso" | "bookmark";
  audience: "internal_only" | "external_allowed";
  status: "active" | "maintenance" | "archived";
}) {
  const pathname = usePathname() ?? "";
  const safeColor = sanitizeAccentColor(accentColor);
  const basePath = `/admin/apps/${encodeURIComponent(appId)}`;

  const tabs = [
    {
      href: basePath,
      label: "Pengaturan & OIDC",
      icon: Settings,
      active: pathname === `/admin/apps/${appId}` || pathname === basePath,
    },
    {
      href: `${basePath}/access`,
      label: "Akses & Peran",
      icon: ShieldCheck,
      active: pathname.endsWith("/access"),
    },
    {
      href: `${basePath}/integration`,
      label: "Kit Integrasi AI",
      icon: Code2,
      active: pathname.endsWith("/integration"),
    },
  ];

  const statusMeta =
    status === "active"
      ? {
          label: "Aktif",
          cls: "border-[var(--accent-border)] bg-[var(--accent-soft)] text-[var(--accent)]",
        }
      : status === "maintenance"
        ? {
            label: "Pemeliharaan",
            cls: "border-[var(--amber-border)] bg-[var(--amber-soft)] text-[var(--amber-ink)]",
          }
        : {
            label: "Diarsipkan",
            cls: "border-[var(--danger-border)] bg-[var(--danger-soft)] text-[var(--danger-ink)]",
          };

  return (
    <div className="space-y-4">
      <Link
        href="/admin/apps"
        className="inline-flex items-center gap-1.5 text-xs font-medium text-[var(--ink-muted)] transition-colors hover:text-[var(--ink)]"
      >
        <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" />
        <span>Kembali ke Daftar Aplikasi</span>
      </Link>

      <div className="editorial-card flex flex-col gap-4 rounded-2xl p-5 sm:flex-row sm:items-center sm:justify-between">
        <div className="flex items-center gap-3.5">
          <div
            className="flex h-12 w-12 shrink-0 items-center justify-center rounded-xl text-sm font-bold text-white"
            style={{ backgroundColor: safeColor }}
            aria-hidden="true"
          >
            {iconText.slice(0, 4)}
          </div>
          <div className="min-w-0 space-y-1">
            <div className="flex flex-wrap items-center gap-2">
              <h2 className="truncate text-lg font-bold tracking-tight text-[var(--ink)]">
                {appName}
              </h2>
              <span
                className={`inline-flex items-center rounded-full border px-2 py-0.5 text-[10px] font-semibold ${statusMeta.cls}`}
              >
                {statusMeta.label}
              </span>
              <span className="inline-flex items-center rounded-full border border-[var(--border)] bg-[var(--surface-subtle)] px-2 py-0.5 text-[10px] font-semibold text-[var(--ink-muted)]">
                {mode === "sso" ? "OIDC SSO" : "Bookmark"}
              </span>
              <AudienceBadge audience={audience} />
            </div>
            <p className="font-mono text-xs text-[var(--ink-subtle)]">
              {appSlug}
            </p>
          </div>
        </div>

        <nav
          aria-label="Navigasi aplikasi"
          className="flex gap-1 overflow-x-auto rounded-xl border border-[var(--border)] bg-[var(--surface-subtle)] p-1"
        >
          {tabs.map((tab) => {
            const Icon = tab.icon;
            return (
              <Link
                key={tab.href}
                href={tab.href}
                aria-current={tab.active ? "page" : undefined}
                className={`inline-flex shrink-0 items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-semibold transition-colors ${
                  tab.active
                    ? "bg-[var(--surface)] text-[var(--accent)] shadow-xs"
                    : "text-[var(--ink-muted)] hover:text-[var(--ink)]"
                }`}
              >
                <Icon className="h-3.5 w-3.5" aria-hidden="true" />
                <span>{tab.label}</span>
              </Link>
            );
          })}
        </nav>
      </div>
    </div>
  );
}
