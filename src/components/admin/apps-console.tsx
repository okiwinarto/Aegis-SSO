"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useMemo, useState, type FormEvent } from "react";
import {
  ChevronRight,
  Code2,
  Loader2,
  Plus,
  Search,
  ShieldCheck,
  X,
} from "lucide-react";
import { AdminBanner, AudienceBadge } from "@/components/admin/admin-ui";
import { OneTimeSecretModal } from "@/components/admin/one-time-secret-modal";
import { sanitizeAccentColor } from "@/lib/portal/url";

export interface AppsConsoleItem {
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
  audience: "internal_only" | "external_allowed";
  launchUrl: string;
  oauthClientId: string | null;
  allowOfflineAccess: boolean;
  availableRoles: string[];
  defaultRole: string;
  status: "active" | "maintenance" | "archived";
  sortOrder: number;
  redirectUris: string[];
  oauthDisabled: boolean;
  assignedUserCount: number;
  assignedGroupCount: number;
}

function slugify(value: string): string {
  return value
    .toLowerCase()
    .trim()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 64);
}

function parseLines(raw: string): string[] {
  return raw
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean);
}

function parseRolesCsv(raw: string): string[] {
  return raw
    .split(",")
    .map((part) => part.trim())
    .filter(Boolean);
}

export function AppsConsole({
  actorSystemRole,
  initialApps,
}: {
  actorSystemRole: "admin" | "super_admin";
  initialApps: AppsConsoleItem[];
}) {
  const router = useRouter();
  const isSuperAdmin = actorSystemRole === "super_admin";

  const [query, setQuery] = useState("");
  const [modeFilter, setModeFilter] = useState<"all" | "sso" | "bookmark">("all");
  const [statusFilter, setStatusFilter] = useState<
    "all" | "active" | "maintenance" | "archived"
  >("all");
  const [feedback, setFeedback] = useState<{
    tone: "success" | "error";
    message: string;
  } | null>(null);

  const [modalOpen, setModalOpen] = useState(false);
  const [creating, setCreating] = useState(false);
  const [modalError, setModalError] = useState<string | null>(null);

  const [name, setName] = useState("");
  const [slug, setSlug] = useState("");
  const [slugTouched, setSlugTouched] = useState(false);
  const [description, setDescription] = useState("");
  const [category, setCategory] = useState("Umum");
  const [stackLabel, setStackLabel] = useState("");
  const [iconText, setIconText] = useState("APP");
  const [iconUrl, setIconUrl] = useState("");
  const [accentColor, setAccentColor] = useState("#0F5132");
  const [mode, setMode] = useState<"sso" | "bookmark">(
    isSuperAdmin ? "sso" : "bookmark",
  );
  const [audience, setAudience] = useState<"internal_only" | "external_allowed">(
    "internal_only",
  );
  const [launchUrl, setLaunchUrl] = useState("");
  const [redirectUrisText, setRedirectUrisText] = useState("");
  const [postLogoutText, setPostLogoutText] = useState("");
  const [backchannelUri, setBackchannelUri] = useState("");
  const [allowOfflineAccess, setAllowOfflineAccess] = useState(false);
  const [rolesText, setRolesText] = useState("admin, member");
  const [defaultRole, setDefaultRole] = useState("member");
  const [sortOrder, setSortOrder] = useState("0");

  const [createdSecret, setCreatedSecret] = useState<{
    appName: string;
    clientId: string;
    secret: string;
  } | null>(null);

  const filteredApps = useMemo(() => {
    const q = query.trim().toLowerCase();
    return initialApps.filter((app) => {
      if (modeFilter !== "all" && app.mode !== modeFilter) return false;
      if (statusFilter !== "all" && app.status !== statusFilter) return false;
      if (!q) return true;
      return (
        app.name.toLowerCase().includes(q) ||
        app.slug.toLowerCase().includes(q) ||
        app.category.toLowerCase().includes(q) ||
        (app.oauthClientId?.toLowerCase().includes(q) ?? false)
      );
    });
  }, [initialApps, query, modeFilter, statusFilter]);

  const counts = useMemo(() => {
    let sso = 0;
    let bookmark = 0;
    let archived = 0;
    for (const app of initialApps) {
      if (app.mode === "sso") sso += 1;
      else bookmark += 1;
      if (app.status === "archived") archived += 1;
    }
    return { total: initialApps.length, sso, bookmark, archived };
  }, [initialApps]);

  function openCreateModal() {
    setName("");
    setSlug("");
    setSlugTouched(false);
    setDescription("");
    setCategory("Umum");
    setStackLabel("");
    setIconText("APP");
    setIconUrl("");
    setAccentColor("#0F5132");
    setMode(isSuperAdmin ? "sso" : "bookmark");
    setAudience("internal_only");
    setLaunchUrl("");
    setRedirectUrisText("");
    setPostLogoutText("");
    setBackchannelUri("");
    setAllowOfflineAccess(false);
    setRolesText("admin, member");
    setDefaultRole("member");
    setSortOrder("0");
    setModalError(null);
    setModalOpen(true);
  }

  async function handleCreate(event: FormEvent) {
    event.preventDefault();
    setModalError(null);
    setCreating(true);

    try {
      const availableRoles = parseRolesCsv(rolesText);
      const parsedSort = Number.parseInt(sortOrder, 10);
      const payload: Record<string, unknown> = {
        name: name.trim(),
        slug: slug.trim().toLowerCase(),
        description: description.trim() || null,
        category: category.trim() || "Umum",
        stackLabel: stackLabel.trim() || null,
        iconText: iconText.trim().toUpperCase(),
        iconUrl: iconUrl.trim() || null,
        accentColor: accentColor.trim() || "#0F5132",
        mode,
        audience,
        launchUrl: launchUrl.trim(),
        availableRoles,
        defaultRole: defaultRole.trim(),
        sortOrder: Number.isNaN(parsedSort) ? 0 : parsedSort,
      };

      if (mode === "sso") {
        payload.redirectUris = parseLines(redirectUrisText);
        payload.postLogoutRedirectUris = parseLines(postLogoutText);
        payload.backchannelLogoutUri = backchannelUri.trim() || null;
        payload.allowOfflineAccess = allowOfflineAccess;
      }

      const res = await fetch("/api/admin/apps", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      const json = (await res.json().catch(() => ({}))) as {
        error?: string;
        app?: { id: string; name: string; oauthClientId?: string | null };
        oneTimeClientSecret?: string;
      };

      if (!res.ok) {
        setModalError(json.error ?? "Gagal membuat aplikasi.");
        return;
      }

      setModalOpen(false);
      setFeedback({
        tone: "success",
        message: `Aplikasi "${json.app?.name ?? name.trim()}" berhasil ditambahkan.`,
      });

      if (json.oneTimeClientSecret && json.app?.oauthClientId) {
        setCreatedSecret({
          appName: json.app.name,
          clientId: json.app.oauthClientId,
          secret: json.oneTimeClientSecret,
        });
      }
      router.refresh();
    } catch {
      setModalError("Gagal terhubung ke server.");
    } finally {
      setCreating(false);
    }
  }

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
        {[
          { label: "Total Aplikasi", value: counts.total },
          { label: "OIDC SSO", value: counts.sso },
          { label: "Bookmark", value: counts.bookmark },
          { label: "Diarsipkan", value: counts.archived },
        ].map((metric) => (
          <div
            key={metric.label}
            className="editorial-card rounded-2xl px-4 py-3.5"
          >
            <p className="text-xs font-medium text-[var(--ink-muted)]">
              {metric.label}
            </p>
            <p className="mt-1 text-2xl font-bold tabular-nums text-[var(--ink)]">
              {metric.value}
            </p>
          </div>
        ))}
      </div>

      {feedback ? (
        <AdminBanner tone={feedback.tone} message={feedback.message} />
      ) : null}

      <div className="editorial-card rounded-2xl p-5">
        <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div className="flex flex-1 flex-wrap items-center gap-2">
            <div className="relative min-w-[200px] flex-1">
              <Search
                className="pointer-events-none absolute top-1/2 left-3 h-4 w-4 -translate-y-1/2 text-[var(--ink-subtle)]"
                aria-hidden="true"
              />
              <input
                type="search"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Cari nama, slug, kategori, atau client ID..."
                aria-label="Cari aplikasi"
                className="sso-input pl-9 text-sm"
              />
            </div>

            <select
              value={modeFilter}
              onChange={(e) =>
                setModeFilter(e.target.value as "all" | "sso" | "bookmark")
              }
              aria-label="Filter mode aplikasi"
              className="sso-input w-auto text-sm"
            >
              <option value="all">Semua Mode</option>
              <option value="sso">OIDC SSO</option>
              <option value="bookmark">Bookmark</option>
            </select>

            <select
              value={statusFilter}
              onChange={(e) =>
                setStatusFilter(
                  e.target.value as
                    | "all"
                    | "active"
                    | "maintenance"
                    | "archived",
                )
              }
              aria-label="Filter status aplikasi"
              className="sso-input w-auto text-sm"
            >
              <option value="all">Semua Status</option>
              <option value="active">Aktif</option>
              <option value="maintenance">Pemeliharaan</option>
              <option value="archived">Diarsipkan</option>
            </select>
          </div>

          <button
            type="button"
            onClick={openCreateModal}
            className="sso-btn-primary shrink-0 text-sm"
          >
            <Plus className="h-4 w-4" aria-hidden="true" />
            <span>Tambah Aplikasi</span>
          </button>
        </div>

        <div className="mt-5 divide-y divide-[var(--border)]">
          {filteredApps.length === 0 ? (
            <div className="py-12 text-center text-sm text-[var(--ink-muted)]">
              Belum ada aplikasi yang cocok dengan filter saat ini.
            </div>
          ) : (
            filteredApps.map((app) => {
              const safeColor = sanitizeAccentColor(app.accentColor);
              const statusCls =
                app.status === "active"
                  ? "border-[var(--accent-border)] bg-[var(--accent-soft)] text-[var(--accent)]"
                  : app.status === "maintenance"
                    ? "border-[var(--amber-border)] bg-[var(--amber-soft)] text-[var(--amber-ink)]"
                    : "border-[var(--danger-border)] bg-[var(--danger-soft)] text-[var(--danger-ink)]";
              const statusLabel =
                app.status === "active"
                  ? "Aktif"
                  : app.status === "maintenance"
                    ? "Pemeliharaan"
                    : "Diarsipkan";

              return (
                <div
                  key={app.id}
                  className="flex flex-col gap-4 py-4 first:pt-2 last:pb-1 sm:flex-row sm:items-center sm:justify-between"
                >
                  <div className="flex min-w-0 items-start gap-3.5">
                    <div
                      className="flex h-11 w-11 shrink-0 items-center justify-center rounded-xl text-xs font-bold text-white"
                      style={{ backgroundColor: safeColor }}
                      aria-hidden="true"
                    >
                      {app.iconText.slice(0, 4)}
                    </div>
                    <div className="min-w-0 space-y-1">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <Link
                          href={`/admin/apps/${encodeURIComponent(app.id)}`}
                          className="truncate text-sm font-bold text-[var(--ink)] hover:text-[var(--accent)]"
                        >
                          {app.name}
                        </Link>
                        <span
                          className={`inline-flex items-center rounded-full border px-2 py-0.5 text-[10px] font-semibold ${statusCls}`}
                        >
                          {statusLabel}
                        </span>
                        <span className="inline-flex items-center rounded-full border border-[var(--border)] bg-[var(--surface-subtle)] px-2 py-0.5 text-[10px] font-semibold text-[var(--ink-muted)]">
                          {app.mode === "sso" ? "OIDC SSO" : "Bookmark"}
                        </span>
                        <AudienceBadge audience={app.audience} />
                      </div>
                      <p className="truncate text-xs text-[var(--ink-muted)]">
                        {app.category}
                        {app.stackLabel ? ` · ${app.stackLabel}` : ""} ·{" "}
                        <span className="font-mono">{app.slug}</span>
                        {app.oauthClientId
                          ? ` · ${app.oauthClientId}`
                          : ""}
                      </p>
                      <p className="text-[11px] text-[var(--ink-subtle)]">
                        {app.assignedUserCount} pengguna langsung ·{" "}
                        {app.assignedGroupCount} grup · Peran:{" "}
                        {app.availableRoles.join(", ")}
                      </p>
                    </div>
                  </div>

                  <div className="flex shrink-0 flex-wrap items-center gap-2">
                    <Link
                      href={`/admin/apps/${encodeURIComponent(app.id)}/access`}
                      className="sso-btn-secondary px-3 py-1.5 text-xs"
                    >
                      <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
                      <span>Akses</span>
                    </Link>
                    {app.mode === "sso" ? (
                      <Link
                        href={`/admin/apps/${encodeURIComponent(app.id)}/integration`}
                        className="sso-btn-secondary px-3 py-1.5 text-xs"
                      >
                        <Code2 className="h-3.5 w-3.5" aria-hidden="true" />
                        <span>Kit AI</span>
                      </Link>
                    ) : null}
                    <Link
                      href={`/admin/apps/${encodeURIComponent(app.id)}`}
                      className="sso-btn-secondary px-3 py-1.5 text-xs"
                    >
                      <span>Kelola</span>
                      <ChevronRight className="h-3.5 w-3.5" aria-hidden="true" />
                    </Link>
                  </div>
                </div>
              );
            })
          )}
        </div>
      </div>

      {modalOpen ? (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4 backdrop-blur-[2px]"
          role="dialog"
          aria-modal="true"
          aria-labelledby="create-app-title"
        >
          <div className="editorial-card max-h-[90vh] w-full max-w-2xl overflow-y-auto rounded-2xl p-6">
            <div className="flex items-start justify-between gap-3">
              <div>
                <h3
                  id="create-app-title"
                  className="text-base font-bold text-[var(--ink)]"
                >
                  Tambah Aplikasi Baru
                </h3>
                <p className="mt-0.5 text-xs text-[var(--ink-muted)]">
                  {isSuperAdmin
                    ? "Daftarkan aplikasi OIDC SSO confidential atau tautan bookmark."
                    : "Admin reguler dapat mendaftarkan aplikasi bookmark."}
                </p>
              </div>
              <button
                type="button"
                onClick={() => setModalOpen(false)}
                aria-label="Tutup dialog"
                className="rounded-lg p-1.5 text-[var(--ink-muted)] hover:bg-[var(--surface-subtle)] hover:text-[var(--ink)] cursor-pointer"
              >
                <X className="h-4 w-4" aria-hidden="true" />
              </button>
            </div>

            {modalError ? (
              <div className="mt-4">
                <AdminBanner tone="error" message={modalError} />
              </div>
            ) : null}

            <form onSubmit={handleCreate} className="mt-5 space-y-4">
              <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                <div className="space-y-1.5">
                  <label
                    htmlFor="new-app-name"
                    className="text-xs font-semibold text-[var(--ink)]"
                  >
                    Nama Aplikasi
                  </label>
                  <input
                    id="new-app-name"
                    required
                    value={name}
                    onChange={(e) => {
                      const val = e.target.value;
                      setName(val);
                      if (!slugTouched) setSlug(slugify(val));
                    }}
                    placeholder="Contoh: ERP Keuangan"
                    className="sso-input text-sm"
                  />
                </div>
                <div className="space-y-1.5">
                  <label
                    htmlFor="new-app-slug"
                    className="text-xs font-semibold text-[var(--ink)]"
                  >
                    Slug
                  </label>
                  <input
                    id="new-app-slug"
                    required
                    value={slug}
                    onChange={(e) => {
                      setSlugTouched(true);
                      setSlug(e.target.value.toLowerCase());
                    }}
                    placeholder="erp-keuangan"
                    className="sso-input font-mono text-sm"
                  />
                </div>
              </div>

              <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                <div className="space-y-1.5">
                  <label
                    htmlFor="new-app-mode"
                    className="text-xs font-semibold text-[var(--ink)]"
                  >
                    Mode Aplikasi
                  </label>
                  <select
                    id="new-app-mode"
                    value={mode}
                    disabled={!isSuperAdmin}
                    onChange={(e) => setMode(e.target.value as "sso" | "bookmark")}
                    className="sso-input text-sm disabled:opacity-70"
                  >
                    {isSuperAdmin ? <option value="sso">OIDC SSO</option> : null}
                    <option value="bookmark">Bookmark</option>
                  </select>
                </div>
                <div className="space-y-1.5">
                  <label
                    htmlFor="new-app-audience"
                    className="text-xs font-semibold text-[var(--ink)]"
                  >
                    Audiens Pengguna
                  </label>
                  <select
                    id="new-app-audience"
                    value={audience}
                    onChange={(e) =>
                      setAudience(
                        e.target.value as "internal_only" | "external_allowed",
                      )
                    }
                    className="sso-input text-sm"
                  >
                    <option value="internal_only">Khusus Internal</option>
                    <option value="external_allowed">Boleh Eksternal</option>
                  </select>
                </div>
              </div>

              <div className="space-y-1.5">
                <label
                  htmlFor="new-app-launch-url"
                  className="text-xs font-semibold text-[var(--ink)]"
                >
                  Launch URL
                </label>
                <input
                  id="new-app-launch-url"
                  type="url"
                  required
                  value={launchUrl}
                  onChange={(e) => setLaunchUrl(e.target.value)}
                  placeholder="https://erp.example.id"
                  className="sso-input font-mono text-sm"
                />
              </div>

              <div className="space-y-1.5">
                <label
                  htmlFor="new-app-desc"
                  className="text-xs font-semibold text-[var(--ink)]"
                >
                  Deskripsi (Opsional)
                </label>
                <textarea
                  id="new-app-desc"
                  rows={2}
                  value={description}
                  onChange={(e) => setDescription(e.target.value)}
                  placeholder="Penjelasan singkat fungsi aplikasi."
                  className="sso-input text-sm"
                />
              </div>

              <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
                <div className="space-y-1.5">
                  <label
                    htmlFor="new-app-category"
                    className="text-xs font-semibold text-[var(--ink)]"
                  >
                    Kategori
                  </label>
                  <input
                    id="new-app-category"
                    value={category}
                    onChange={(e) => setCategory(e.target.value)}
                    placeholder="Operasional"
                    className="sso-input text-sm"
                  />
                </div>
                <div className="space-y-1.5">
                  <label
                    htmlFor="new-app-stack"
                    className="text-xs font-semibold text-[var(--ink)]"
                  >
                    Label Stack
                  </label>
                  <input
                    id="new-app-stack"
                    value={stackLabel}
                    onChange={(e) => setStackLabel(e.target.value)}
                    placeholder="Laravel 12"
                    className="sso-input text-sm"
                  />
                </div>
                <div className="space-y-1.5">
                  <label
                    htmlFor="new-app-sort"
                    className="text-xs font-semibold text-[var(--ink)]"
                  >
                    Urutan Tampil
                  </label>
                  <input
                    id="new-app-sort"
                    type="number"
                    min={0}
                    max={9999}
                    value={sortOrder}
                    onChange={(e) => setSortOrder(e.target.value)}
                    className="sso-input text-sm"
                  />
                </div>
              </div>

              <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
                <div className="space-y-1.5">
                  <label
                    htmlFor="new-app-icon-text"
                    className="text-xs font-semibold text-[var(--ink)]"
                  >
                    Teks Ikon (1–6 huruf)
                  </label>
                  <input
                    id="new-app-icon-text"
                    required
                    maxLength={6}
                    value={iconText}
                    onChange={(e) => setIconText(e.target.value.toUpperCase())}
                    className="sso-input font-mono text-sm uppercase"
                  />
                </div>
                <div className="space-y-1.5">
                  <label
                    htmlFor="new-app-accent"
                    className="text-xs font-semibold text-[var(--ink)]"
                  >
                    Warna Aksen
                  </label>
                  <input
                    id="new-app-accent"
                    value={accentColor}
                    onChange={(e) => setAccentColor(e.target.value)}
                    placeholder="#0F5132"
                    className="sso-input font-mono text-sm"
                  />
                </div>
                <div className="space-y-1.5">
                  <label
                    htmlFor="new-app-icon-url"
                    className="text-xs font-semibold text-[var(--ink)]"
                  >
                    URL Ikon (Opsional)
                  </label>
                  <input
                    id="new-app-icon-url"
                    type="url"
                    value={iconUrl}
                    onChange={(e) => setIconUrl(e.target.value)}
                    placeholder="https://..."
                    className="sso-input font-mono text-sm"
                  />
                </div>
              </div>

              <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                <div className="space-y-1.5">
                  <label
                    htmlFor="new-app-roles"
                    className="text-xs font-semibold text-[var(--ink)]"
                  >
                    Peran Tersedia (pisahkan koma)
                  </label>
                  <input
                    id="new-app-roles"
                    required
                    value={rolesText}
                    onChange={(e) => setRolesText(e.target.value)}
                    placeholder="admin, editor, viewer"
                    className="sso-input font-mono text-sm"
                  />
                </div>
                <div className="space-y-1.5">
                  <label
                    htmlFor="new-app-default-role"
                    className="text-xs font-semibold text-[var(--ink)]"
                  >
                    Peran Bawaan
                  </label>
                  <input
                    id="new-app-default-role"
                    required
                    value={defaultRole}
                    onChange={(e) => setDefaultRole(e.target.value)}
                    placeholder="member"
                    className="sso-input font-mono text-sm"
                  />
                </div>
              </div>

              {mode === "sso" ? (
                <div className="space-y-4 rounded-xl border border-[var(--border)] bg-[var(--surface-subtle)] p-4">
                  <p className="text-xs font-semibold text-[var(--ink)]">
                    Konfigurasi Klien OIDC Confidential (PKCE Wajib, Skip Consent)
                  </p>
                  <div className="space-y-1.5">
                    <label
                      htmlFor="new-app-redirects"
                      className="text-xs font-semibold text-[var(--ink)]"
                    >
                      Redirect URIs (satu URL per baris)
                    </label>
                    <textarea
                      id="new-app-redirects"
                      required
                      rows={2}
                      value={redirectUrisText}
                      onChange={(e) => setRedirectUrisText(e.target.value)}
                      placeholder="https://erp.example.id/auth/callback"
                      className="sso-input font-mono text-xs"
                    />
                  </div>
                  <div className="space-y-1.5">
                    <label
                      htmlFor="new-app-post-logout"
                      className="text-xs font-semibold text-[var(--ink)]"
                    >
                      Post-Logout Redirect URIs (Opsional, satu per baris)
                    </label>
                    <textarea
                      id="new-app-post-logout"
                      rows={2}
                      value={postLogoutText}
                      onChange={(e) => setPostLogoutText(e.target.value)}
                      placeholder="https://erp.example.id/logged-out"
                      className="sso-input font-mono text-xs"
                    />
                  </div>
                  <div className="space-y-1.5">
                    <label
                      htmlFor="new-app-bcl"
                      className="text-xs font-semibold text-[var(--ink)]"
                    >
                      Back-Channel Logout URI (Opsional, HTTPS publik)
                    </label>
                    <input
                      id="new-app-bcl"
                      type="url"
                      value={backchannelUri}
                      onChange={(e) => setBackchannelUri(e.target.value)}
                      placeholder="https://erp.example.id/oidc/backchannel-logout"
                      className="sso-input font-mono text-xs"
                    />
                  </div>
                  <label className="flex items-center gap-2 text-xs text-[var(--ink)]">
                    <input
                      type="checkbox"
                      checked={allowOfflineAccess}
                      onChange={(e) => setAllowOfflineAccess(e.target.checked)}
                      className="h-4 w-4 rounded border-[var(--border-strong)] accent-[var(--accent)]"
                    />
                    <span>
                      Izinkan scope <code className="font-mono">offline_access</code>{" "}
                      (refresh token)
                    </span>
                  </label>
                </div>
              ) : null}

              <div className="flex justify-end gap-2 pt-2">
                <button
                  type="button"
                  onClick={() => setModalOpen(false)}
                  className="sso-btn-secondary text-sm"
                >
                  Batal
                </button>
                <button
                  type="submit"
                  disabled={creating}
                  className="sso-btn-primary text-sm"
                >
                  {creating ? (
                    <>
                      <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
                      <span>Menyimpan...</span>
                    </>
                  ) : (
                    <span>Simpan Aplikasi</span>
                  )}
                </button>
              </div>
            </form>
          </div>
        </div>
      ) : null}

      {createdSecret ? (
        <OneTimeSecretModal
          title="Kredensial Klien OIDC Dibuat"
          appName={createdSecret.appName}
          clientId={createdSecret.clientId}
          oneTimeClientSecret={createdSecret.secret}
          onClose={() => setCreatedSecret(null)}
        />
      ) : null}
    </div>
  );
}
