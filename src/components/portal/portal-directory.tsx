"use client";

import Link from "next/link";
import { useMemo, useState } from "react";
import {
  ArrowUpRight,
  FolderOpen,
  Search,
  Wrench,
  X,
} from "lucide-react";
import { isSafeIconUrl, sanitizeAccentColor } from "@/lib/portal/url";

export interface PortalDirectoryApp {
  id: string;
  slug: string;
  name: string;
  description: string | null;
  category: string;
  stackLabel: string | null;
  iconText: string;
  iconUrl: string | null;
  accentColor: string;
  mode: "sso" | "bookmark";
  status: "active" | "maintenance" | "archived";
  role: string;
  canBypassMaintenance: boolean;
}

export interface PortalDirectoryProps {
  apps: PortalDirectoryApp[];
  userType: "internal" | "external";
}

function AppMonogram({
  iconText,
  iconUrl,
  accentColor,
  name,
}: {
  iconText: string;
  iconUrl: string | null;
  accentColor: string;
  name: string;
}) {
  const safeColor = sanitizeAccentColor(accentColor);
  const safeIcon = isSafeIconUrl(iconUrl) ? iconUrl : null;

  if (safeIcon) {
    return (
      <span className="inline-flex h-11 w-11 shrink-0 items-center justify-center overflow-hidden rounded-xl border border-[var(--border)] bg-[var(--surface-subtle)]">
        {/* eslint-disable-next-line @next/next/no-img-element -- dynamic admin-configured app icon URL */}
        <img
          src={safeIcon}
          alt={`Ikon ${name}`}
          width={44}
          height={44}
          className="h-full w-full object-cover"
        />
      </span>
    );
  }

  return (
    <span
      className="inline-flex h-11 w-11 shrink-0 items-center justify-center rounded-xl border text-sm font-bold tracking-tight"
      style={{
        backgroundColor: `${safeColor}14`,
        borderColor: `${safeColor}38`,
        color: safeColor,
      }}
      aria-hidden="true"
    >
      {iconText.slice(0, 3).toUpperCase()}
    </span>
  );
}

export function PortalDirectory({ apps, userType }: PortalDirectoryProps) {
  const [query, setQuery] = useState("");
  const [activeCategory, setActiveCategory] = useState("Semua");

  const categories = useMemo(() => {
    const unique = new Set<string>();
    for (const app of apps) {
      const cat = app.category.trim();
      if (cat) {
        unique.add(cat);
      }
    }
    return ["Semua", ...Array.from(unique).sort((a, b) => a.localeCompare(b, "id"))];
  }, [apps]);

  const filteredApps = useMemo(() => {
    const q = query.trim().toLowerCase();
    return apps.filter((app) => {
      if (activeCategory !== "Semua" && app.category !== activeCategory) {
        return false;
      }
      if (!q) {
        return true;
      }
      const haystack = [
        app.name,
        app.description ?? "",
        app.category,
        app.role,
        userType === "internal" ? (app.stackLabel ?? "") : "",
      ]
        .join(" ")
        .toLowerCase();
      return haystack.includes(q);
    });
  }, [activeCategory, apps, query, userType]);

  const hasFilters = query.trim().length > 0 || activeCategory !== "Semua";

  if (apps.length === 0) {
    return (
      <div className="editorial-card rounded-2xl p-10 text-center">
        <div className="mx-auto mb-4 inline-flex h-12 w-12 items-center justify-center rounded-xl border border-[var(--border)] bg-[var(--surface-subtle)]">
          <FolderOpen className="h-6 w-6 text-[var(--ink-subtle)]" aria-hidden="true" />
        </div>
        <h2 className="text-lg font-bold tracking-tight text-[var(--ink)]">
          Belum ada aplikasi yang ditugaskan
        </h2>
        <p className="mx-auto mt-2 max-w-md text-sm leading-relaxed text-[var(--ink-muted)]">
          Akun Anda aktif, namun belum terhubung ke aplikasi mana pun. Hubungi
          admin ruang kerja untuk meminta penugasan aplikasi yang dibutuhkan.
        </p>
      </div>
    );
  }

  return (
    <section aria-label="Daftar aplikasi" className="space-y-5">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div className="relative w-full sm:max-w-sm">
          <Search
            className="pointer-events-none absolute top-1/2 left-3.5 h-4 w-4 -translate-y-1/2 text-[var(--ink-subtle)]"
            aria-hidden="true"
          />
          <input
            type="search"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Cari nama, kategori, atau peran..."
            aria-label="Cari aplikasi"
            className="sso-input pr-9 pl-10 text-sm"
          />
          {query ? (
            <button
              type="button"
              onClick={() => setQuery("")}
              aria-label="Hapus pencarian"
              className="absolute inset-y-0 right-0 inline-flex w-9 items-center justify-center text-[var(--ink-subtle)] hover:text-[var(--ink)] cursor-pointer"
            >
              <X className="h-4 w-4" aria-hidden="true" />
            </button>
          ) : null}
        </div>

        <p className="text-xs font-medium text-[var(--ink-muted)]">
          Menampilkan <strong className="text-[var(--ink)]">{filteredApps.length}</strong>{" "}
          dari {apps.length} aplikasi
        </p>
      </div>

      {categories.length > 2 ? (
        <div
          className="flex flex-wrap items-center gap-2"
          role="tablist"
          aria-label="Filter kategori aplikasi"
        >
          {categories.map((category) => {
            const active = activeCategory === category;
            return (
              <button
                key={category}
                type="button"
                role="tab"
                aria-selected={active}
                onClick={() => setActiveCategory(category)}
                className={`rounded-full border px-3.5 py-1.5 text-xs font-semibold transition-colors cursor-pointer ${
                  active
                    ? "border-[var(--accent)] bg-[var(--accent)] text-[var(--accent-ink)]"
                    : "border-[var(--border)] bg-[var(--surface)] text-[var(--ink-muted)] hover:border-[var(--border-strong)] hover:text-[var(--ink)]"
                }`}
              >
                {category}
              </button>
            );
          })}
        </div>
      ) : null}

      {filteredApps.length === 0 ? (
        <div className="editorial-card rounded-2xl p-10 text-center">
          <p className="text-base font-semibold text-[var(--ink)]">
            Tidak ada aplikasi yang cocok
          </p>
          <p className="mt-1.5 text-sm text-[var(--ink-muted)]">
            Coba gunakan kata kunci lain atau tampilkan semua kategori.
          </p>
          {hasFilters ? (
            <button
              type="button"
              onClick={() => {
                setQuery("");
                setActiveCategory("Semua");
              }}
              className="sso-btn-secondary mt-4"
            >
              Reset Filter
            </button>
          ) : null}
        </div>
      ) : (
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-3">
          {filteredApps.map((app) => {
            const isSso = app.mode === "sso";
            const isMaintenance = app.status === "maintenance";

            return (
              <Link
                key={app.id}
                href={`/launch/${encodeURIComponent(app.slug)}`}
                className="editorial-card group flex h-full flex-col justify-between rounded-2xl p-5 transition-all duration-150 hover:-translate-y-0.5 hover:border-[var(--accent-border)] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[var(--accent)]"
              >
                <div className="space-y-4">
                  <div className="flex items-start justify-between gap-3">
                    <AppMonogram
                      iconText={app.iconText}
                      iconUrl={app.iconUrl}
                      accentColor={app.accentColor}
                      name={app.name}
                    />
                    <div className="flex flex-wrap justify-end gap-1.5">
                      <span
                        className={`inline-flex items-center rounded-full border px-2 py-0.5 text-[11px] font-semibold ${
                          isSso
                            ? "border-[var(--accent-border)] bg-[var(--accent-soft)] text-[var(--accent)]"
                            : "border-[var(--amber-border)] bg-[var(--amber-soft)] text-[var(--amber-ink)]"
                        }`}
                      >
                        {isSso ? "SSO" : "Login Manual"}
                      </span>
                      {isMaintenance ? (
                        <span className="inline-flex items-center gap-1 rounded-full border border-[var(--amber-border)] bg-[var(--amber-soft)] px-2 py-0.5 text-[11px] font-semibold text-[var(--amber-ink)]">
                          <Wrench className="h-3 w-3" aria-hidden="true" />
                          {app.canBypassMaintenance ? "Maintenance (Admin)" : "Maintenance"}
                        </span>
                      ) : null}
                    </div>
                  </div>

                  <div className="space-y-1.5">
                    <div className="flex items-center gap-2">
                      <h2 className="truncate text-base font-bold tracking-tight text-[var(--ink)] group-hover:text-[var(--accent)]">
                        {app.name}
                      </h2>
                    </div>
                    <p className="line-clamp-2 min-h-[2.5rem] text-sm leading-relaxed text-[var(--ink-muted)]">
                      {app.description ||
                        "Buka aplikasi melalui gerbang portal terpadu."}
                    </p>
                  </div>
                </div>

                <div className="mt-5 flex items-center justify-between gap-2 border-t border-[var(--border)] pt-3.5">
                  <div className="flex min-w-0 flex-wrap items-center gap-1.5">
                    <span className="truncate text-xs font-medium text-[var(--ink-subtle)]">
                      {app.category}
                    </span>
                    <span className="text-[var(--border-strong)]" aria-hidden="true">
                      ·
                    </span>
                    <span className="rounded-md bg-[var(--surface-subtle)] px-2 py-0.5 font-mono text-[11px] font-medium text-[var(--ink-muted)]">
                      {app.role}
                    </span>
                    {userType === "internal" && app.stackLabel ? (
                      <span className="rounded-md border border-[var(--border)] px-1.5 py-0.5 text-[10px] font-medium text-[var(--ink-subtle)]">
                        {app.stackLabel}
                      </span>
                    ) : null}
                  </div>

                  <span className="inline-flex shrink-0 items-center gap-1 text-xs font-semibold text-[var(--accent)]">
                    <span>Buka</span>
                    <ArrowUpRight
                      className="h-3.5 w-3.5 transition-transform group-hover:translate-x-0.5 group-hover:-translate-y-0.5"
                      aria-hidden="true"
                    />
                  </span>
                </div>
              </Link>
            );
          })}
        </div>
      )}
    </section>
  );
}
