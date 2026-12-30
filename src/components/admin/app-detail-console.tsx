"use client";

import { useRouter } from "next/navigation";
import { useState, type FormEvent } from "react";
import {
  Archive,
  KeyRound,
  Loader2,
  Lock,
  Save,
  ShieldAlert,
} from "lucide-react";
import { AdminBanner, CopyableLinkBox } from "@/components/admin/admin-ui";
import { OneTimeSecretModal } from "@/components/admin/one-time-secret-modal";

export interface AppDetailConsoleData {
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
  oauth: {
    clientId: string;
    disabled: boolean;
    redirectUris: string[];
    postLogoutRedirectUris: string[];
    backchannelLogoutUri: string | null;
    requirePKCE: boolean;
    skipConsent: boolean;
    enableEndSession: boolean;
    tokenEndpointAuthMethod: string | null;
    applicationType: string | null;
  } | null;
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

export function AppDetailConsole({
  actorSystemRole,
  initialApp,
}: {
  actorSystemRole: "admin" | "super_admin";
  initialApp: AppDetailConsoleData;
}) {
  const router = useRouter();
  const isSuperAdmin = actorSystemRole === "super_admin";
  const isSso = initialApp.mode === "sso";
  const canArchive = isSuperAdmin || !isSso;
  const canChangeStatus =
    isSuperAdmin || !isSso || initialApp.status !== "archived";
  const canEditRoles = isSuperAdmin || !isSso;

  const [name, setName] = useState(initialApp.name);
  const [description, setDescription] = useState(initialApp.description ?? "");
  const [category, setCategory] = useState(initialApp.category);
  const [stackLabel, setStackLabel] = useState(initialApp.stackLabel ?? "");
  const [iconText, setIconText] = useState(initialApp.iconText);
  const [iconUrl, setIconUrl] = useState(initialApp.iconUrl ?? "");
  const [accentColor, setAccentColor] = useState(initialApp.accentColor);
  const [launchUrl, setLaunchUrl] = useState(initialApp.launchUrl);
  const [sortOrder, setSortOrder] = useState(String(initialApp.sortOrder));
  const [status, setStatus] = useState<"active" | "maintenance" | "archived">(
    initialApp.status,
  );
  const [rolesText, setRolesText] = useState(
    initialApp.availableRoles.join(", "),
  );
  const [defaultRole, setDefaultRole] = useState(initialApp.defaultRole);

  const [audience, setAudience] = useState<"internal_only" | "external_allowed">(
    initialApp.audience,
  );
  const [redirectUrisText, setRedirectUrisText] = useState(
    (initialApp.oauth?.redirectUris ?? []).join("\n"),
  );
  const [postLogoutText, setPostLogoutText] = useState(
    (initialApp.oauth?.postLogoutRedirectUris ?? []).join("\n"),
  );
  const [backchannelUri, setBackchannelUri] = useState(
    initialApp.oauth?.backchannelLogoutUri ?? "",
  );
  const [allowOfflineAccess, setAllowOfflineAccess] = useState(
    initialApp.allowOfflineAccess,
  );

  const [saving, setSaving] = useState(false);
  const [rotating, setRotating] = useState(false);
  const [archiving, setArchiving] = useState(false);
  const [confirmRotate, setConfirmRotate] = useState(false);
  const [confirmArchive, setConfirmArchive] = useState(false);
  const [rotatedSecret, setRotatedSecret] = useState<{
    clientId: string;
    secret: string;
  } | null>(null);
  const [feedback, setFeedback] = useState<{
    tone: "success" | "warning" | "error";
    message: string;
  } | null>(null);

  const willDowngradeAudience =
    initialApp.audience === "external_allowed" && audience === "internal_only";

  async function handleSave(event: FormEvent) {
    event.preventDefault();
    setFeedback(null);
    setSaving(true);

    try {
      const parsedSort = Number.parseInt(sortOrder, 10);
      const payload: Record<string, unknown> = {
        name: name.trim(),
        description: description.trim() || null,
        category: category.trim() || "Umum",
        stackLabel: stackLabel.trim() || null,
        iconText: iconText.trim().toUpperCase(),
        iconUrl: iconUrl.trim() || null,
        accentColor: accentColor.trim(),
        launchUrl: launchUrl.trim(),
        sortOrder: Number.isNaN(parsedSort) ? 0 : parsedSort,
      };

      if (canEditRoles) {
        payload.availableRoles = parseRolesCsv(rolesText);
        payload.defaultRole = defaultRole.trim();
      }

      if (canChangeStatus && (status !== "archived" || canArchive)) {
        payload.status = status;
      }

      if (isSuperAdmin) {
        payload.audience = audience;
        if (isSso) {
          payload.redirectUris = parseLines(redirectUrisText);
          payload.postLogoutRedirectUris = parseLines(postLogoutText);
          payload.backchannelLogoutUri = backchannelUri.trim() || null;
          payload.allowOfflineAccess = allowOfflineAccess;
        }
      }

      const res = await fetch(
        `/api/admin/apps/${encodeURIComponent(initialApp.id)}`,
        {
          method: "PATCH",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(payload),
        },
      );
      const json = (await res.json().catch(() => ({}))) as {
        error?: string;
        rolesInUse?: string[];
        purgedExternalCount?: number;
      };

      if (!res.ok) {
        const extra =
          json.rolesInUse && json.rolesInUse.length > 0
            ? ` (Peran aktif: ${json.rolesInUse.join(", ")})`
            : "";
        setFeedback({
          tone: "error",
          message: `${json.error ?? "Gagal menyimpan perubahan aplikasi."}${extra}`,
        });
        return;
      }

      const purged = json.purgedExternalCount ?? 0;
      setFeedback({
        tone: purged > 0 ? "warning" : "success",
        message:
          purged > 0
            ? `Perubahan disimpan. ${purged} penetapan pengguna/grup eksternal telah dihapus dan akses aktifnya dicabut.`
            : "Perubahan aplikasi berhasil disimpan.",
      });
      router.refresh();
    } catch {
      setFeedback({ tone: "error", message: "Gagal terhubung ke server." });
    } finally {
      setSaving(false);
    }
  }

  async function handleRotateSecret() {
    setFeedback(null);
    setRotating(true);
    try {
      const res = await fetch(
        `/api/admin/apps/${encodeURIComponent(initialApp.id)}/rotate-secret`,
        { method: "POST" },
      );
      const json = (await res.json().catch(() => ({}))) as {
        error?: string;
        clientId?: string;
        oneTimeClientSecret?: string;
      };

      if (!res.ok || !json.clientId || !json.oneTimeClientSecret) {
        setFeedback({
          tone: "error",
          message: json.error ?? "Gagal merotasi client secret.",
        });
        return;
      }

      setConfirmRotate(false);
      setRotatedSecret({
        clientId: json.clientId,
        secret: json.oneTimeClientSecret,
      });
      setFeedback({
        tone: "success",
        message: "Client secret baru telah dibuat. Segera perbarui file .env aplikasi target.",
      });
      router.refresh();
    } catch {
      setFeedback({ tone: "error", message: "Gagal terhubung ke server." });
    } finally {
      setRotating(false);
    }
  }

  async function handleArchive() {
    setFeedback(null);
    setArchiving(true);
    try {
      const res = await fetch(
        `/api/admin/apps/${encodeURIComponent(initialApp.id)}`,
        {
          method: "PATCH",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ status: "archived" }),
        },
      );
      const json = (await res.json().catch(() => ({}))) as { error?: string };
      if (!res.ok) {
        setFeedback({
          tone: "error",
          message: json.error ?? "Gagal mengarsipkan aplikasi.",
        });
        return;
      }

      setConfirmArchive(false);
      setStatus("archived");
      setFeedback({
        tone: "warning",
        message: isSso
          ? "Aplikasi diarsipkan, klien OAuth dinonaktifkan, dan seluruh token aktif dicabut."
          : "Aplikasi bookmark telah diarsipkan.",
      });
      router.refresh();
    } catch {
      setFeedback({ tone: "error", message: "Gagal terhubung ke server." });
    } finally {
      setArchiving(false);
    }
  }

  return (
    <div className="space-y-6">
      {feedback ? (
        <AdminBanner tone={feedback.tone} message={feedback.message} />
      ) : null}

      <form onSubmit={handleSave} className="space-y-6">
        <section className="editorial-card space-y-4 rounded-2xl p-6">
          <div>
            <h3 className="text-base font-bold text-[var(--ink)]">
              Informasi Tampilan & Peran
            </h3>
            <p className="mt-0.5 text-xs text-[var(--ink-muted)]">
              Ubah metadata portal, status operasional, dan daftar peran aplikasi.
            </p>
          </div>

          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <div className="space-y-1.5">
              <label
                htmlFor="app-name"
                className="text-xs font-semibold text-[var(--ink)]"
              >
                Nama Aplikasi
              </label>
              <input
                id="app-name"
                required
                value={name}
                onChange={(e) => setName(e.target.value)}
                className="sso-input text-sm"
              />
            </div>
            <div className="space-y-1.5">
              <label
                htmlFor="app-status"
                className="text-xs font-semibold text-[var(--ink)]"
              >
                Status
              </label>
              <select
                id="app-status"
                value={status}
                disabled={!canChangeStatus}
                onChange={(e) =>
                  setStatus(
                    e.target.value as "active" | "maintenance" | "archived",
                  )
                }
                className="sso-input text-sm disabled:opacity-70"
              >
                <option value="active">Aktif</option>
                <option value="maintenance">Pemeliharaan</option>
                {canArchive || initialApp.status === "archived" ? (
                  <option value="archived">Diarsipkan</option>
                ) : null}
              </select>
              {!canChangeStatus ? (
                <p className="text-[11px] text-[var(--ink-subtle)]">
                  Mengaktifkan kembali aplikasi SSO yang diarsipkan hanya dapat
                  dilakukan oleh Super Admin.
                </p>
              ) : null}
            </div>
          </div>

          <div className="space-y-1.5">
            <label
              htmlFor="app-launch-url"
              className="text-xs font-semibold text-[var(--ink)]"
            >
              Launch URL
            </label>
            <input
              id="app-launch-url"
              type="url"
              required
              value={launchUrl}
              onChange={(e) => setLaunchUrl(e.target.value)}
              className="sso-input font-mono text-sm"
            />
          </div>

          <div className="space-y-1.5">
            <label
              htmlFor="app-desc"
              className="text-xs font-semibold text-[var(--ink)]"
            >
              Deskripsi
            </label>
            <textarea
              id="app-desc"
              rows={2}
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              className="sso-input text-sm"
            />
          </div>

          <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
            <div className="space-y-1.5">
              <label
                htmlFor="app-category"
                className="text-xs font-semibold text-[var(--ink)]"
              >
                Kategori
              </label>
              <input
                id="app-category"
                value={category}
                onChange={(e) => setCategory(e.target.value)}
                className="sso-input text-sm"
              />
            </div>
            <div className="space-y-1.5">
              <label
                htmlFor="app-stack"
                className="text-xs font-semibold text-[var(--ink)]"
              >
                Label Stack
              </label>
              <input
                id="app-stack"
                value={stackLabel}
                onChange={(e) => setStackLabel(e.target.value)}
                className="sso-input text-sm"
              />
            </div>
            <div className="space-y-1.5">
              <label
                htmlFor="app-sort"
                className="text-xs font-semibold text-[var(--ink)]"
              >
                Urutan Tampil
              </label>
              <input
                id="app-sort"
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
                htmlFor="app-icon-text"
                className="text-xs font-semibold text-[var(--ink)]"
              >
                Teks Ikon
              </label>
              <input
                id="app-icon-text"
                required
                maxLength={6}
                value={iconText}
                onChange={(e) => setIconText(e.target.value.toUpperCase())}
                className="sso-input font-mono text-sm uppercase"
              />
            </div>
            <div className="space-y-1.5">
              <label
                htmlFor="app-accent"
                className="text-xs font-semibold text-[var(--ink)]"
              >
                Warna Aksen
              </label>
              <input
                id="app-accent"
                value={accentColor}
                onChange={(e) => setAccentColor(e.target.value)}
                className="sso-input font-mono text-sm"
              />
            </div>
            <div className="space-y-1.5">
              <label
                htmlFor="app-icon-url"
                className="text-xs font-semibold text-[var(--ink)]"
              >
                URL Ikon (Opsional)
              </label>
              <input
                id="app-icon-url"
                type="url"
                value={iconUrl}
                onChange={(e) => setIconUrl(e.target.value)}
                className="sso-input font-mono text-sm"
              />
            </div>
          </div>

          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <div className="space-y-1.5">
              <label
                htmlFor="app-roles"
                className="text-xs font-semibold text-[var(--ink)]"
              >
                Peran Tersedia (pisahkan koma)
              </label>
              <input
                id="app-roles"
                required
                disabled={!canEditRoles}
                value={rolesText}
                onChange={(e) => setRolesText(e.target.value)}
                className="sso-input font-mono text-sm disabled:opacity-70"
              />
              <p className="text-[11px] text-[var(--ink-subtle)]">
                {canEditRoles
                  ? "Peran yang masih digunakan oleh pengguna/grup aktif tidak dapat dihapus (ditolak 409)."
                  : "Daftar peran aplikasi SSO hanya dapat diubah oleh Super Admin."}
              </p>
            </div>
            <div className="space-y-1.5">
              <label
                htmlFor="app-default-role"
                className="text-xs font-semibold text-[var(--ink)]"
              >
                Peran Bawaan
              </label>
              <input
                id="app-default-role"
                required
                disabled={!canEditRoles}
                value={defaultRole}
                onChange={(e) => setDefaultRole(e.target.value)}
                className="sso-input font-mono text-sm disabled:opacity-70"
              />
            </div>
          </div>
        </section>

        <section className="editorial-card space-y-4 rounded-2xl p-6">
          <div className="flex flex-wrap items-start justify-between gap-2">
            <div>
              <h3 className="text-base font-bold text-[var(--ink)]">
                Keamanan & Klien OIDC
              </h3>
              <p className="mt-0.5 text-xs text-[var(--ink-muted)]">
                Perubahan audiens, redirect URI, back-channel logout, dan
                offline access khusus Super Admin.
              </p>
            </div>
            {!isSuperAdmin ? (
              <span className="inline-flex items-center gap-1 rounded-full border border-[var(--border)] bg-[var(--surface-subtle)] px-2.5 py-1 text-[11px] font-semibold text-[var(--ink-muted)]">
                <Lock className="h-3 w-3" aria-hidden="true" />
                <span>Hanya Baca</span>
              </span>
            ) : null}
          </div>

          {initialApp.oauthClientId ? (
            <CopyableLinkBox
              label="OAuth Client ID"
              url={initialApp.oauthClientId}
              hint={`Metode auth: ${initialApp.oauth?.tokenEndpointAuthMethod ?? "client_secret_basic"} · PKCE: ${initialApp.oauth?.requirePKCE !== false ? "Wajib" : "Opsional"} · Skip Consent: ${initialApp.oauth?.skipConsent ? "Ya" : "Tidak"} · End Session: ${initialApp.oauth?.enableEndSession ? "Ya" : "Tidak"}`}
            />
          ) : null}

          <div className="space-y-1.5">
            <label
              htmlFor="app-audience"
              className="text-xs font-semibold text-[var(--ink)]"
            >
              Audiens Pengguna
            </label>
            <select
              id="app-audience"
              value={audience}
              disabled={!isSuperAdmin}
              onChange={(e) =>
                setAudience(
                  e.target.value as "internal_only" | "external_allowed",
                )
              }
              className="sso-input text-sm disabled:opacity-70"
            >
              <option value="internal_only">Khusus Internal</option>
              <option value="external_allowed">Boleh Eksternal</option>
            </select>
            {willDowngradeAudience ? (
              <div className="mt-2 flex items-start gap-2 rounded-xl border border-[var(--amber-border)] bg-[var(--amber-soft)] px-3 py-2 text-xs text-[var(--amber-ink)]">
                <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
                <span>
                  Menurunkan audiens ke <strong>Khusus Internal</strong> akan
                  menghapus otomatis semua penetapan pengguna & grup eksternal
                  serta mencabut token/grant aktif mereka.
                </span>
              </div>
            ) : null}
          </div>

          {isSso ? (
            <>
              <div className="space-y-1.5">
                <label
                  htmlFor="app-redirects"
                  className="text-xs font-semibold text-[var(--ink)]"
                >
                  Redirect URIs (satu URL per baris)
                </label>
                <textarea
                  id="app-redirects"
                  rows={2}
                  disabled={!isSuperAdmin}
                  value={redirectUrisText}
                  onChange={(e) => setRedirectUrisText(e.target.value)}
                  className="sso-input font-mono text-xs disabled:opacity-70"
                />
              </div>
              <div className="space-y-1.5">
                <label
                  htmlFor="app-post-logout"
                  className="text-xs font-semibold text-[var(--ink)]"
                >
                  Post-Logout Redirect URIs (satu URL per baris)
                </label>
                <textarea
                  id="app-post-logout"
                  rows={2}
                  disabled={!isSuperAdmin}
                  value={postLogoutText}
                  onChange={(e) => setPostLogoutText(e.target.value)}
                  className="sso-input font-mono text-xs disabled:opacity-70"
                />
              </div>
              <div className="space-y-1.5">
                <label
                  htmlFor="app-bcl"
                  className="text-xs font-semibold text-[var(--ink)]"
                >
                  Back-Channel Logout URI (Opsional)
                </label>
                <input
                  id="app-bcl"
                  type="url"
                  disabled={!isSuperAdmin}
                  value={backchannelUri}
                  onChange={(e) => setBackchannelUri(e.target.value)}
                  placeholder="https://app.example.id/oidc/backchannel-logout"
                  className="sso-input font-mono text-xs disabled:opacity-70"
                />
              </div>
              <label className="flex items-center gap-2 text-xs text-[var(--ink)]">
                <input
                  type="checkbox"
                  disabled={!isSuperAdmin}
                  checked={allowOfflineAccess}
                  onChange={(e) => setAllowOfflineAccess(e.target.checked)}
                  className="h-4 w-4 rounded border-[var(--border-strong)] accent-[var(--accent)] disabled:opacity-60"
                />
                <span>
                  Izinkan scope <code className="font-mono">offline_access</code>{" "}
                  (refresh token)
                </span>
              </label>
            </>
          ) : null}

          <div className="flex justify-end pt-2">
            <button
              type="submit"
              disabled={saving}
              className="sso-btn-primary text-sm"
            >
              {saving ? (
                <>
                  <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
                  <span>Menyimpan...</span>
                </>
              ) : (
                <>
                  <Save className="h-4 w-4" aria-hidden="true" />
                  <span>Simpan Perubahan</span>
                </>
              )}
            </button>
          </div>
        </section>
      </form>

      {isSso && isSuperAdmin ? (
        <section className="editorial-card flex flex-col gap-4 rounded-2xl p-6 sm:flex-row sm:items-center sm:justify-between">
          <div className="space-y-1">
            <h3 className="text-sm font-bold text-[var(--ink)]">
              Rotasi Client Secret
            </h3>
            <p className="text-xs text-[var(--ink-muted)]">
              Secret lama langsung tidak berlaku setelah rotasi. Secret baru
              hanya ditampilkan sekali.
            </p>
          </div>
          {!confirmRotate ? (
            <button
              type="button"
              onClick={() => setConfirmRotate(true)}
              className="sso-btn-secondary shrink-0 text-xs"
            >
              <KeyRound className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Rotasi Secret</span>
            </button>
          ) : (
            <div className="flex shrink-0 items-center gap-2">
              <button
                type="button"
                onClick={() => setConfirmRotate(false)}
                className="sso-btn-secondary text-xs"
              >
                Batal
              </button>
              <button
                type="button"
                disabled={rotating}
                onClick={handleRotateSecret}
                className="inline-flex items-center gap-1.5 rounded-lg bg-[var(--amber)] px-3 py-2 text-xs font-semibold text-white hover:opacity-90 disabled:opacity-60 cursor-pointer"
              >
                {rotating ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
                ) : (
                  <KeyRound className="h-3.5 w-3.5" aria-hidden="true" />
                )}
                <span>Konfirmasi Rotasi</span>
              </button>
            </div>
          )}
        </section>
      ) : null}

      {canArchive && initialApp.status !== "archived" ? (
        <section className="editorial-card flex flex-col gap-4 rounded-2xl border-[var(--danger-border)] p-6 sm:flex-row sm:items-center sm:justify-between">
          <div className="space-y-1">
            <h3 className="text-sm font-bold text-[var(--danger-ink)]">
              Arsipkan Aplikasi
            </h3>
            <p className="text-xs text-[var(--ink-muted)]">
              {isSso
                ? "Menonaktifkan klien OAuth dan mencabut seluruh access/refresh token serta grant aktif aplikasi ini."
                : "Menyembunyikan aplikasi bookmark dari peluncur pengguna."}
            </p>
          </div>
          {!confirmArchive ? (
            <button
              type="button"
              onClick={() => setConfirmArchive(true)}
              className="inline-flex shrink-0 items-center gap-1.5 rounded-lg border border-[var(--danger-border)] bg-[var(--danger-soft)] px-3.5 py-2 text-xs font-semibold text-[var(--danger-ink)] hover:opacity-90 cursor-pointer"
            >
              <Archive className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Arsipkan</span>
            </button>
          ) : (
            <div className="flex shrink-0 items-center gap-2">
              <button
                type="button"
                onClick={() => setConfirmArchive(false)}
                className="sso-btn-secondary text-xs"
              >
                Batal
              </button>
              <button
                type="button"
                disabled={archiving}
                onClick={handleArchive}
                className="inline-flex items-center gap-1.5 rounded-lg bg-[var(--danger)] px-3.5 py-2 text-xs font-semibold text-white hover:opacity-90 disabled:opacity-60 cursor-pointer"
              >
                {archiving ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
                ) : (
                  <Archive className="h-3.5 w-3.5" aria-hidden="true" />
                )}
                <span>Ya, Arsipkan</span>
              </button>
            </div>
          )}
        </section>
      ) : null}

      {rotatedSecret ? (
        <OneTimeSecretModal
          title="Client Secret Baru (Hasil Rotasi)"
          appName={initialApp.name}
          clientId={rotatedSecret.clientId}
          oneTimeClientSecret={rotatedSecret.secret}
          onClose={() => setRotatedSecret(null)}
        />
      ) : null}
    </div>
  );
}
