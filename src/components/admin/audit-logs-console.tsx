"use client";

import { useCallback, useEffect, useMemo, useRef, useState, type FormEvent } from "react";
import {
  CheckCircle2,
  ChevronDown,
  ChevronLeft,
  ChevronRight,
  ChevronUp,
  FileText,
  Loader2,
  RefreshCw,
  RotateCcw,
  Search,
  ShieldAlert,
  XCircle,
} from "lucide-react";
import { AdminBanner } from "@/components/admin/admin-ui";
import { formatDateTimeId } from "@/lib/portal/url";

export interface AuditLogsConsoleItem {
  id: string;
  eventType: string;
  outcome: "success" | "denied" | "failed";
  actorUserId: string | null;
  actorEmail: string | null;
  actorName: string | null;
  targetUserId: string | null;
  targetEmail: string | null;
  targetName: string | null;
  appId: string | null;
  appName: string | null;
  appSlug: string | null;
  ipAddress: string | null;
  userAgent: string | null;
  metadata: Record<string, unknown>;
  createdAt: string;
}

export interface AuditLogsConsoleData {
  items: AuditLogsConsoleItem[];
  pagination: {
    page: number;
    limit: number;
    total: number;
    totalPages: number;
  };
}

export interface AuditLogsConsoleAppOption {
  id: string;
  slug: string;
  name: string;
}

export interface AuditLogsConsoleProps {
  initialData: AuditLogsConsoleData;
  eventTypes: string[];
  apps: AuditLogsConsoleAppOption[];
}

const KNOWN_EVENT_TYPES = [
  "auth.login.success",
  "auth.login.failed",
  "auth.mfa.enrolled",
  "auth.mfa.verified",
  "auth.mfa.failed",
  "auth.mfa.reset",
  "invite.created",
  "invite.accepted",
  "invite.resent",
  "invite.revoked",
  "oidc.authorize.granted",
  "oidc.authorize.denied",
  "oidc.token.issued",
  "oidc.backchannel_logout.sent",
  "user.app_access.revoked",
  "user.revoked_all",
  "user.mfa_rotated",
  "user.mfa_rotate.start_failed",
  "user.mfa_rotate.confirm_failed",
  "user.mfa_rotate.confirm_exhausted",
  "user.mfa_rotate.locked",
  "user.mfa_rotate.rate_limited",
  "admin.access.user_updated",
  "admin.access.group_updated",
  "admin.access.user_removed",
  "admin.access.group_removed",
  "admin.access.updated",
  "admin.user.updated",
  "admin.user.suspended",
  "admin.user.reactivated",
  "admin.user.sessions_revoked",
  "admin.app.created",
  "admin.app.updated",
  "admin.app.archived",
  "admin.app.secret_rotated",
  "admin.group.created",
  "admin.group.updated",
  "admin.group.deleted",
  "admin.auth_settings.updated",
] as const;

const EVENT_TYPE_LABELS: Record<string, string> = {
  "auth.login.success": "Login berhasil",
  "auth.login.failed": "Login gagal",
  "auth.mfa.enrolled": "2FA Authenticator diaktifkan",
  "auth.mfa.verified": "Verifikasi 2FA berhasil",
  "auth.mfa.failed": "Verifikasi 2FA gagal",
  "auth.mfa.reset": "2FA direset oleh admin",
  "invite.created": "Undangan dibuat",
  "invite.accepted": "Undangan diterima",
  "invite.resent": "Undangan dikirim ulang",
  "invite.revoked": "Undangan dicabut",
  "oidc.authorize.granted": "Otorisasi OIDC diizinkan",
  "oidc.authorize.denied": "Otorisasi OIDC ditolak",
  "oidc.token.issued": "Token OIDC diterbitkan",
  "oidc.backchannel_logout.sent": "Back-channel logout",
  "user.app_access.revoked": "Akses aplikasi dicabut",
  "user.revoked_all": "Semua sesi dicabut",
  "user.mfa_rotated": "2FA Authenticator diganti",
  "user.mfa_rotate.start_failed": "Gagal memulai rotasi 2FA",
  "user.mfa_rotate.confirm_failed": "Gagal konfirmasi rotasi 2FA",
  "user.mfa_rotate.confirm_exhausted": "Batas percobaan rotasi 2FA tercapai",
  "user.mfa_rotate.locked": "Rotasi 2FA dikunci sementara",
  "user.mfa_rotate.rate_limited": "Rotasi 2FA dibatasi",
  "admin.access.user_updated": "Akses pengguna diperbarui",
  "admin.access.group_updated": "Akses grup diperbarui",
  "admin.access.user_removed": "Akses pengguna dihapus",
  "admin.access.group_removed": "Akses grup dihapus",
  "admin.access.updated": "Kebijakan akses diperbarui",
  "admin.user.updated": "Profil pengguna diperbarui",
  "admin.user.suspended": "Pengguna ditangguhkan",
  "admin.user.reactivated": "Pengguna diaktifkan kembali",
  "admin.user.sessions_revoked": "Sesi pengguna dicabut",
  "admin.app.created": "Aplikasi ditambahkan",
  "admin.app.updated": "Aplikasi diperbarui",
  "admin.app.archived": "Aplikasi diarsipkan",
  "admin.app.secret_rotated": "Secret OAuth diputar",
  "admin.group.created": "Grup dibuat",
  "admin.group.updated": "Grup diperbarui",
  "admin.group.deleted": "Grup dihapus",
  "admin.auth_settings.updated": "Pengaturan metode login diubah",
};

interface ActiveFilters {
  q: string;
  eventType: string;
  outcome: "" | "success" | "denied" | "failed";
  appId: string;
  from: string;
  to: string;
  limit: number;
}

const DEFAULT_FILTERS: ActiveFilters = {
  q: "",
  eventType: "",
  outcome: "",
  appId: "",
  from: "",
  to: "",
  limit: 25,
};

function OutcomePill({
  outcome,
}: {
  outcome: "success" | "denied" | "failed";
}) {
  if (outcome === "success") {
    return (
      <span className="inline-flex items-center gap-1 rounded-full border border-[var(--accent-border)] bg-[var(--accent-soft)] px-2.5 py-0.5 text-[11px] font-semibold text-[var(--accent)]">
        <CheckCircle2 className="h-3 w-3" aria-hidden="true" />
        <span>Berhasil</span>
      </span>
    );
  }
  if (outcome === "denied") {
    return (
      <span className="inline-flex items-center gap-1 rounded-full border border-[var(--amber-border)] bg-[var(--amber-soft)] px-2.5 py-0.5 text-[11px] font-semibold text-[var(--amber-ink)]">
        <ShieldAlert className="h-3 w-3" aria-hidden="true" />
        <span>Ditolak</span>
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1 rounded-full border border-[var(--danger-border)] bg-[var(--danger-soft)] px-2.5 py-0.5 text-[11px] font-semibold text-[var(--danger-ink)]">
      <XCircle className="h-3 w-3" aria-hidden="true" />
      <span>Gagal</span>
    </span>
  );
}

function MetadataDrawer({ item }: { item: AuditLogsConsoleItem }) {
  const prettyMetadata = useMemo(
    () => JSON.stringify(item.metadata ?? {}, null, 2),
    [item.metadata],
  );

  return (
    <div className="space-y-3 border-t border-[var(--border)] bg-[var(--surface-subtle)] p-4">
      <div className="grid gap-3 text-xs sm:grid-cols-2 lg:grid-cols-3">
        <div className="space-y-0.5">
          <p className="font-medium text-[var(--ink-subtle)]">ID Log</p>
          <p className="break-all font-mono text-[var(--ink)]">{item.id}</p>
        </div>
        <div className="space-y-0.5">
          <p className="font-medium text-[var(--ink-subtle)]">Alamat IP</p>
          <p className="font-mono text-[var(--ink)]">
            {item.ipAddress ?? "—"}
          </p>
        </div>
        <div className="space-y-0.5">
          <p className="font-medium text-[var(--ink-subtle)]">Aplikasi</p>
          <p className="text-[var(--ink)]">
            {item.appName
              ? `${item.appName}${item.appSlug ? ` (${item.appSlug})` : ""}`
              : item.appId ?? "—"}
          </p>
        </div>
        <div className="space-y-0.5 sm:col-span-2 lg:col-span-3">
          <p className="font-medium text-[var(--ink-subtle)]">User Agent</p>
          <p className="break-words font-mono text-[11px] text-[var(--ink-muted)]">
            {item.userAgent ?? "—"}
          </p>
        </div>
      </div>

      <div className="space-y-1.5">
        <p className="text-xs font-semibold text-[var(--ink)]">
          Metadata JSONB
        </p>
        <pre className="max-h-72 overflow-auto rounded-xl border border-[var(--border)] bg-[var(--surface)] p-3 font-mono text-xs leading-relaxed text-[var(--ink)]">
          {prettyMetadata}
        </pre>
      </div>
    </div>
  );
}

export function AuditLogsConsole({
  initialData,
  eventTypes,
  apps,
}: AuditLogsConsoleProps) {
  const [data, setData] = useState<AuditLogsConsoleData>(initialData);
  const [draft, setDraft] = useState<ActiveFilters>(DEFAULT_FILTERS);
  const [applied, setApplied] = useState<ActiveFilters>(DEFAULT_FILTERS);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const abortRef = useRef<AbortController | null>(null);

  const eventTypeOptions = useMemo(() => {
    const merged = new Set<string>([...eventTypes, ...KNOWN_EVENT_TYPES]);
    return Array.from(merged).sort((a, b) => a.localeCompare(b));
  }, [eventTypes]);

  useEffect(() => {
    return () => {
      abortRef.current?.abort();
    };
  }, []);

  const fetchLogs = useCallback(async (filters: ActiveFilters, page: number) => {
    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;

    setLoading(true);
    setError(null);

    const params = new URLSearchParams();
    params.set("page", String(page));
    params.set("limit", String(filters.limit));
    if (filters.q.trim()) params.set("q", filters.q.trim());
    if (filters.eventType) params.set("eventType", filters.eventType);
    if (filters.outcome) params.set("outcome", filters.outcome);
    if (filters.appId) params.set("appId", filters.appId);
    if (filters.from) params.set("from", filters.from);
    if (filters.to) params.set("to", filters.to);

    try {
      const res = await fetch(`/api/admin/audit-logs?${params.toString()}`, {
        method: "GET",
        cache: "no-store",
        signal: controller.signal,
      });

      const payload = (await res.json().catch(() => null)) as
        | (AuditLogsConsoleData & { error?: string })
        | null;

      if (!res.ok) {
        setError(
          payload?.error ?? "Gagal memuat catatan log audit. Silakan coba lagi.",
        );
        return;
      }

      if (payload && Array.isArray(payload.items) && payload.pagination) {
        setData({
          items: payload.items,
          pagination: payload.pagination,
        });
        setApplied(filters);
        setExpandedId(null);
      }
    } catch (err) {
      if (err instanceof DOMException && err.name === "AbortError") {
        return;
      }
      setError("Koneksi terputus saat memuat log audit.");
    } finally {
      if (abortRef.current === controller) {
        setLoading(false);
      }
    }
  }, []);

  function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (draft.from && draft.to && draft.from > draft.to) {
      setError("Tanggal awal tidak boleh melebihi tanggal akhir.");
      return;
    }
    void fetchLogs(draft, 1);
  }

  function handleReset() {
    setDraft(DEFAULT_FILTERS);
    void fetchLogs(DEFAULT_FILTERS, 1);
  }

  function handleRefresh() {
    void fetchLogs(applied, data.pagination.page);
  }

  function handlePageChange(nextPage: number) {
    if (
      nextPage < 1 ||
      (data.pagination.totalPages > 0 && nextPage > data.pagination.totalPages)
    ) {
      return;
    }
    void fetchLogs(applied, nextPage);
  }

  const hasActiveFilters = Boolean(
    applied.q.trim() ||
      applied.eventType ||
      applied.outcome ||
      applied.appId ||
      applied.from ||
      applied.to ||
      applied.limit !== 25,
  );

  const rangeStart =
    data.pagination.total === 0
      ? 0
      : (data.pagination.page - 1) * data.pagination.limit + 1;
  const rangeEnd = Math.min(
    data.pagination.page * data.pagination.limit,
    data.pagination.total,
  );

  return (
    <div className="space-y-5">
      <section
        aria-label="Filter log audit"
        className="editorial-card rounded-2xl p-4 sm:p-5"
      >
        <form onSubmit={handleSubmit} className="space-y-4">
          <div className="grid gap-3 md:grid-cols-2 lg:grid-cols-4">
            <div className="space-y-1.5 lg:col-span-2">
              <label
                htmlFor="audit-search"
                className="block text-xs font-semibold text-[var(--ink)]"
              >
                Cari Pelaku, Target, atau Aplikasi
              </label>
              <div className="relative">
                <Search
                  className="pointer-events-none absolute top-1/2 left-3 h-4 w-4 -translate-y-1/2 text-[var(--ink-subtle)]"
                  aria-hidden="true"
                />
                <input
                  id="audit-search"
                  type="search"
                  value={draft.q}
                  onChange={(e) =>
                    setDraft((prev) => ({ ...prev, q: e.target.value }))
                  }
                  maxLength={120}
                  placeholder="Contoh: rina@team.id atau Operasional"
                  className="sso-input pl-9"
                />
              </div>
            </div>

            <div className="space-y-1.5">
              <label
                htmlFor="audit-event-type"
                className="block text-xs font-semibold text-[var(--ink)]"
              >
                Jenis Kejadian
              </label>
              <select
                id="audit-event-type"
                value={draft.eventType}
                onChange={(e) =>
                  setDraft((prev) => ({ ...prev, eventType: e.target.value }))
                }
                className="sso-input"
              >
                <option value="">Semua kejadian</option>
                {eventTypeOptions.map((ev) => (
                  <option key={ev} value={ev}>
                    {EVENT_TYPE_LABELS[ev]
                      ? `${EVENT_TYPE_LABELS[ev]} (${ev})`
                      : ev}
                  </option>
                ))}
              </select>
            </div>

            <div className="space-y-1.5">
              <label
                htmlFor="audit-outcome"
                className="block text-xs font-semibold text-[var(--ink)]"
              >
                Status
              </label>
              <select
                id="audit-outcome"
                value={draft.outcome}
                onChange={(e) =>
                  setDraft((prev) => ({
                    ...prev,
                    outcome: e.target.value as ActiveFilters["outcome"],
                  }))
                }
                className="sso-input"
              >
                <option value="">Semua status</option>
                <option value="success">Berhasil (success)</option>
                <option value="denied">Ditolak (denied)</option>
                <option value="failed">Gagal (failed)</option>
              </select>
            </div>

            <div className="space-y-1.5">
              <label
                htmlFor="audit-app"
                className="block text-xs font-semibold text-[var(--ink)]"
              >
                Aplikasi
              </label>
              <select
                id="audit-app"
                value={draft.appId}
                onChange={(e) =>
                  setDraft((prev) => ({ ...prev, appId: e.target.value }))
                }
                className="sso-input"
              >
                <option value="">Semua aplikasi</option>
                {apps.map((app) => (
                  <option key={app.id} value={app.id}>
                    {app.name}
                  </option>
                ))}
              </select>
            </div>

            <div className="space-y-1.5">
              <label
                htmlFor="audit-from"
                className="block text-xs font-semibold text-[var(--ink)]"
              >
                Dari Tanggal (WIB)
              </label>
              <input
                id="audit-from"
                type="date"
                value={draft.from}
                onChange={(e) =>
                  setDraft((prev) => ({ ...prev, from: e.target.value }))
                }
                className="sso-input tabular-nums"
              />
            </div>

            <div className="space-y-1.5">
              <label
                htmlFor="audit-to"
                className="block text-xs font-semibold text-[var(--ink)]"
              >
                Sampai Tanggal (WIB)
              </label>
              <input
                id="audit-to"
                type="date"
                value={draft.to}
                onChange={(e) =>
                  setDraft((prev) => ({ ...prev, to: e.target.value }))
                }
                className="sso-input tabular-nums"
              />
            </div>

            <div className="space-y-1.5">
              <label
                htmlFor="audit-limit"
                className="block text-xs font-semibold text-[var(--ink)]"
              >
                Baris per Halaman
              </label>
              <select
                id="audit-limit"
                value={draft.limit}
                onChange={(e) =>
                  setDraft((prev) => ({
                    ...prev,
                    limit: Number(e.target.value),
                  }))
                }
                className="sso-input tabular-nums"
              >
                <option value={25}>25 baris</option>
                <option value={50}>50 baris</option>
                <option value={100}>100 baris</option>
              </select>
            </div>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-3 border-t border-[var(--border)] pt-3.5">
            <p className="text-xs text-[var(--ink-muted)] tabular-nums">
              {loading
                ? "Memuat catatan audit..."
                : `${data.pagination.total} catatan ditemukan${hasActiveFilters ? " (difilter)" : ""}`}
            </p>

            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={handleRefresh}
                disabled={loading}
                className="sso-btn-secondary py-2 text-xs"
              >
                <RefreshCw
                  className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`}
                  aria-hidden="true"
                />
                <span>Muat Ulang</span>
              </button>
              <button
                type="button"
                onClick={handleReset}
                disabled={loading}
                className="sso-btn-secondary py-2 text-xs"
              >
                <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Reset</span>
              </button>
              <button
                type="submit"
                disabled={loading}
                className="sso-btn-primary py-2 text-xs"
              >
                {loading ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
                ) : (
                  <Search className="h-3.5 w-3.5" aria-hidden="true" />
                )}
                <span>Terapkan Filter</span>
              </button>
            </div>
          </div>
        </form>
      </section>

      {error ? <AdminBanner tone="error" message={error} /> : null}

      <section
        aria-label="Daftar log audit"
        className="editorial-card overflow-hidden rounded-2xl"
      >
        {data.items.length === 0 ? (
          <div className="flex flex-col items-center justify-center gap-2 px-6 py-14 text-center">
            <div className="flex h-11 w-11 items-center justify-center rounded-xl border border-[var(--border)] bg-[var(--surface-subtle)] text-[var(--ink-subtle)]">
              <FileText className="h-5 w-5" aria-hidden="true" />
            </div>
            <p className="text-sm font-semibold text-[var(--ink)]">
              Belum ada log audit yang cocok
            </p>
            <p className="max-w-md text-xs text-[var(--ink-muted)]">
              {hasActiveFilters
                ? "Ubah kata kunci pencarian, rentang tanggal, atau filter status untuk melihat catatan lainnya."
                : "Aktivitas autentikasi, undangan, perubahan akses, dan pencabutan sesi akan tercatat di sini."}
            </p>
          </div>
        ) : (
          <div className="divide-y divide-[var(--border)]">
            <div className="hidden grid-cols-[150px_minmax(0,1.4fr)_110px_minmax(0,1fr)_minmax(0,1fr)_minmax(0,0.9fr)_72px] items-center gap-3 bg-[var(--surface-subtle)] px-4 py-2.5 text-[11px] font-semibold uppercase tracking-wide text-[var(--ink-muted)] lg:grid">
              <span>Waktu (WIB)</span>
              <span>Kejadian</span>
              <span>Status</span>
              <span>Pelaku</span>
              <span>Target</span>
              <span>Aplikasi</span>
              <span className="text-right">Detail</span>
            </div>

            {data.items.map((item) => {
              const isExpanded = expandedId === item.id;
              const drawerId = `audit-drawer-${item.id}`;
              const label = EVENT_TYPE_LABELS[item.eventType];

              return (
                <article key={item.id} className="bg-[var(--surface)]">
                  <div className="grid gap-3 px-4 py-3.5 transition-colors hover:bg-[var(--surface-elevated)] lg:grid-cols-[150px_minmax(0,1.4fr)_110px_minmax(0,1fr)_minmax(0,1fr)_minmax(0,0.9fr)_72px] lg:items-center">
                    <div className="flex items-center justify-between gap-2 lg:block">
                      <time
                        dateTime={item.createdAt}
                        className="text-xs font-medium text-[var(--ink)] tabular-nums"
                      >
                        {formatDateTimeId(item.createdAt)}
                      </time>
                      <div className="lg:hidden">
                        <OutcomePill outcome={item.outcome} />
                      </div>
                    </div>

                    <div className="min-w-0 space-y-0.5">
                      {label ? (
                        <p className="truncate text-sm font-semibold text-[var(--ink)]">
                          {label}
                        </p>
                      ) : null}
                      <p className="truncate font-mono text-[11px] text-[var(--ink-muted)]">
                        {item.eventType}
                      </p>
                    </div>

                    <div className="hidden lg:block">
                      <OutcomePill outcome={item.outcome} />
                    </div>

                    <div className="min-w-0 text-xs">
                      <span className="font-medium text-[var(--ink-subtle)] lg:hidden">
                        Pelaku:{" "}
                      </span>
                      <span className="block truncate font-medium text-[var(--ink)]">
                        {item.actorEmail ?? (item.actorUserId ? item.actorUserId : "Sistem")}
                      </span>
                      {item.actorName ? (
                        <span className="block truncate text-[11px] text-[var(--ink-muted)]">
                          {item.actorName}
                        </span>
                      ) : null}
                    </div>

                    <div className="min-w-0 text-xs">
                      <span className="font-medium text-[var(--ink-subtle)] lg:hidden">
                        Target:{" "}
                      </span>
                      <span className="block truncate text-[var(--ink)]">
                        {item.targetEmail ?? item.targetUserId ?? "—"}
                      </span>
                      {item.targetName ? (
                        <span className="block truncate text-[11px] text-[var(--ink-muted)]">
                          {item.targetName}
                        </span>
                      ) : null}
                    </div>

                    <div className="min-w-0 text-xs">
                      <span className="font-medium text-[var(--ink-subtle)] lg:hidden">
                        Aplikasi:{" "}
                      </span>
                      <span className="block truncate text-[var(--ink)]">
                        {item.appName ?? "—"}
                      </span>
                    </div>

                    <div className="flex justify-end">
                      <button
                        type="button"
                        aria-expanded={isExpanded}
                        aria-controls={drawerId}
                        onClick={() =>
                          setExpandedId((prev) =>
                            prev === item.id ? null : item.id,
                          )
                        }
                        className="inline-flex items-center gap-1 rounded-lg border border-[var(--border)] bg-[var(--surface)] px-2.5 py-1.5 text-xs font-medium text-[var(--ink)] transition-colors hover:bg-[var(--surface-subtle)] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[var(--accent)] cursor-pointer"
                      >
                        <span className="lg:sr-only">
                          {isExpanded ? "Tutup metadata" : "Lihat metadata"}
                        </span>
                        {isExpanded ? (
                          <ChevronUp className="h-3.5 w-3.5" aria-hidden="true" />
                        ) : (
                          <ChevronDown className="h-3.5 w-3.5" aria-hidden="true" />
                        )}
                      </button>
                    </div>
                  </div>

                  {isExpanded ? (
                    <div id={drawerId}>
                      <MetadataDrawer item={item} />
                    </div>
                  ) : null}
                </article>
              );
            })}
          </div>
        )}

        <footer className="flex flex-col items-center justify-between gap-3 border-t border-[var(--border)] bg-[var(--surface-subtle)] px-4 py-3 text-xs text-[var(--ink-muted)] sm:flex-row">
          <p className="tabular-nums">
            Menampilkan {rangeStart}–{rangeEnd} dari {data.pagination.total} log
          </p>

          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => handlePageChange(data.pagination.page - 1)}
              disabled={loading || data.pagination.page <= 1}
              className="sso-btn-secondary px-2.5 py-1.5 text-xs"
            >
              <ChevronLeft className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Sebelumnya</span>
            </button>
            <span className="px-2 font-medium text-[var(--ink)] tabular-nums">
              Halaman {data.pagination.page} /{" "}
              {Math.max(1, data.pagination.totalPages)}
            </span>
            <button
              type="button"
              onClick={() => handlePageChange(data.pagination.page + 1)}
              disabled={
                loading ||
                data.pagination.totalPages === 0 ||
                data.pagination.page >= data.pagination.totalPages
              }
              className="sso-btn-secondary px-2.5 py-1.5 text-xs"
            >
              <span>Berikutnya</span>
              <ChevronRight className="h-3.5 w-3.5" aria-hidden="true" />
            </button>
          </div>
        </footer>
      </section>
    </div>
  );
}
