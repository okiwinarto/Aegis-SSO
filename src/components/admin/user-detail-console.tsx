"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useState, type FormEvent } from "react";
import {
  ArrowLeft,
  Ban,
  CheckCircle2,
  KeyRound,
  Loader2,
  Lock,
  LogOut,
  Plus,
  RotateCcw,
  Save,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  UsersRound,
} from "lucide-react";
import {
  AdminBanner,
  AudienceBadge,
  SystemRoleBadge,
  UserStatusBadge,
  UserTypeBadge,
} from "@/components/admin/admin-ui";
import { formatDateTimeId, getInitials } from "@/lib/portal/url";

export interface UserDetailData {
  id: string;
  name: string;
  email: string;
  userType: "internal" | "external";
  systemRole: "super_admin" | "admin" | "user";
  status: "invited" | "active" | "suspended";
  twoFactorEnabled: boolean;
  createdAt: string;
  updatedAt: string;
}

export interface UserDetailGroupItem {
  id: string;
  slug: string;
  name: string;
  groupType: "internal" | "external";
  createdAt: string;
}

export interface AllGroupOption {
  id: string;
  slug: string;
  name: string;
  groupType: "internal" | "external";
}

export interface EffectiveAppRow {
  appId: string;
  slug: string;
  name: string;
  category: string;
  mode: "sso" | "bookmark";
  audience: "internal_only" | "external_allowed";
  status: "active" | "maintenance" | "archived";
  availableRoles: string[];
  defaultRole: string;
  directAssignment: {
    accessEffect: "allow" | "deny";
    role: string | null;
  } | null;
  groupRoles: Array<{
    groupId: string;
    groupName: string;
    role: string;
  }>;
  effective:
    | { allowed: true; role: string; source: "direct" | "group" }
    | {
        allowed: false;
        reason:
          | "user_inactive"
          | "audience_blocked"
          | "explicit_deny"
          | "not_assigned"
          | "app_archived"
          | "app_maintenance";
      };
}

export interface UserDetailConsoleProps {
  actorId: string;
  actorSystemRole: "admin" | "super_admin";
  initialUser: UserDetailData;
  initialGroups: UserDetailGroupItem[];
  allGroups: AllGroupOption[];
  initialActiveSessionCount: number;
  initialEffectiveApps: EffectiveAppRow[];
}

type DirectMode = "inherit" | "allow" | "deny";

const DENIAL_REASON_ID: Record<string, string> = {
  user_inactive: "Akun tidak aktif",
  audience_blocked: "Khusus internal",
  explicit_deny: "Ditolak eksplisit",
  not_assigned: "Belum ditetapkan",
  app_archived: "Diarsipkan",
  app_maintenance: "Pemeliharaan",
};

function initialDirectDrafts(apps: EffectiveAppRow[]) {
  const drafts: Record<string, { mode: DirectMode; role: string }> = {};
  for (const app of apps) {
    if (!app.directAssignment) {
      drafts[app.appId] = { mode: "inherit", role: app.defaultRole };
    } else if (app.directAssignment.accessEffect === "deny") {
      drafts[app.appId] = { mode: "deny", role: app.defaultRole };
    } else {
      drafts[app.appId] = {
        mode: "allow",
        role: app.directAssignment.role ?? app.defaultRole,
      };
    }
  }
  return drafts;
}

export function UserDetailConsole({
  actorId,
  actorSystemRole,
  initialUser,
  initialGroups,
  allGroups,
  initialActiveSessionCount,
  initialEffectiveApps,
}: UserDetailConsoleProps) {
  const router = useRouter();
  const isSuperAdmin = actorSystemRole === "super_admin";
  const isSelf = actorId === initialUser.id;
  const canManage = isSuperAdmin || initialUser.systemRole === "user";
  const canAssignAccess =
    isSuperAdmin || (initialUser.systemRole === "user" && !isSelf);

  const [name, setName] = useState(initialUser.name);
  const [userType, setUserType] = useState<"internal" | "external">(
    initialUser.userType,
  );
  const [systemRole, setSystemRole] = useState<"super_admin" | "admin" | "user">(
    initialUser.systemRole,
  );

  const [savingProfile, setSavingProfile] = useState(false);
  const [actionBusy, setActionBusy] = useState<string | null>(null);
  const [confirmReset2fa, setConfirmReset2fa] = useState(false);
  const [confirmSuspend, setConfirmSuspend] = useState(false);
  const [selectedGroupId, setSelectedGroupId] = useState("");
  const [groupBusy, setGroupBusy] = useState(false);
  const [appBusyId, setAppBusyId] = useState<string | null>(null);
  const [drafts, setDrafts] = useState<
    Record<string, { mode: DirectMode; role: string }>
  >(() => initialDirectDrafts(initialEffectiveApps));

  const [feedback, setFeedback] = useState<{
    tone: "success" | "warning" | "error";
    message: string;
  } | null>(null);

  const currentGroupIds = new Set(initialGroups.map((g) => g.id));
  const addableGroups = allGroups.filter(
    (g) =>
      !currentGroupIds.has(g.id) &&
      (initialUser.userType === "external" ? g.groupType === "external" : true),
  );

  async function handleSaveProfile(event: FormEvent) {
    event.preventDefault();
    setFeedback(null);
    setSavingProfile(true);
    try {
      const payload: Record<string, string> = {
        name: name.trim(),
        userType,
      };
      if (isSuperAdmin && userType === "internal") {
        payload.systemRole = systemRole;
      } else if (isSuperAdmin && userType === "external") {
        payload.systemRole = "user";
      }

      const res = await fetch(
        `/api/admin/users/${encodeURIComponent(initialUser.id)}`,
        {
          method: "PATCH",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(payload),
        },
      );
      const json = (await res.json().catch(() => ({}))) as { error?: string };
      if (!res.ok) {
        setFeedback({
          tone: "error",
          message: json.error ?? "Gagal memperbarui profil pengguna.",
        });
        return;
      }

      setFeedback({
        tone: "success",
        message: "Profil dan peran pengguna berhasil disimpan.",
      });
      router.refresh();
    } catch {
      setFeedback({ tone: "error", message: "Gagal terhubung ke server." });
    } finally {
      setSavingProfile(false);
    }
  }

  async function handleSecurityAction(
    action: "suspend" | "reactivate" | "revoke_sessions" | "reset_2fa",
  ) {
    setFeedback(null);
    setActionBusy(action);
    try {
      const res = await fetch(
        `/api/admin/users/${encodeURIComponent(initialUser.id)}`,
        {
          method: "PATCH",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ action }),
        },
      );
      const json = (await res.json().catch(() => ({}))) as {
        error?: string;
        revokedSessions?: number;
        revokedTokens?: number;
      };
      if (!res.ok) {
        setFeedback({
          tone: "error",
          message: json.error ?? "Gagal menjalankan tindakan keamanan.",
        });
        return;
      }

      setConfirmReset2fa(false);
      setConfirmSuspend(false);

      if (action === "suspend") {
        setFeedback({
          tone: "success",
          message: `Akun ditangguhkan (${json.revokedSessions ?? 0} sesi & ${json.revokedTokens ?? 0} token OAuth dicabut).`,
        });
      } else if (action === "reactivate") {
        setFeedback({
          tone: "success",
          message: "Akun berhasil diaktifkan kembali.",
        });
      } else if (action === "revoke_sessions") {
        setFeedback({
          tone: "success",
          message: `Semua sesi dicabut (${json.revokedSessions ?? 0} sesi & ${json.revokedTokens ?? 0} token OAuth).`,
        });
      } else {
        setFeedback({
          tone: "success",
          message: `2FA berhasil direset (${json.revokedSessions ?? 0} sesi & ${json.revokedTokens ?? 0} token OAuth dicabut). Pengguna wajib mengatur ulang 2FA saat login berikutnya.`,
        });
      }
      router.refresh();
    } catch {
      setFeedback({ tone: "error", message: "Gagal terhubung ke server." });
    } finally {
      setActionBusy(null);
    }
  }

  async function handleAddToGroup() {
    if (!selectedGroupId) return;
    setFeedback(null);
    setGroupBusy(true);
    try {
      const res = await fetch(
        `/api/admin/groups/${encodeURIComponent(selectedGroupId)}`,
        {
          method: "PATCH",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ action: "add_member", userId: initialUser.id }),
        },
      );
      const json = (await res.json().catch(() => ({}))) as { error?: string };
      if (!res.ok) {
        setFeedback({
          tone: "error",
          message: json.error ?? "Gagal menambahkan pengguna ke grup.",
        });
        return;
      }
      setSelectedGroupId("");
      setFeedback({
        tone: "success",
        message: "Pengguna berhasil ditambahkan ke grup.",
      });
      router.refresh();
    } catch {
      setFeedback({ tone: "error", message: "Gagal terhubung ke server." });
    } finally {
      setGroupBusy(false);
    }
  }

  async function handleRemoveFromGroup(group: UserDetailGroupItem) {
    setFeedback(null);
    setGroupBusy(true);
    try {
      const res = await fetch(`/api/admin/groups/${encodeURIComponent(group.id)}`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          action: "remove_member",
          userId: initialUser.id,
        }),
      });
      const json = (await res.json().catch(() => ({}))) as {
        error?: string;
        revokedApps?: string[];
      };
      if (!res.ok) {
        setFeedback({
          tone: "error",
          message: json.error ?? "Gagal mengeluarkan pengguna dari grup.",
        });
        return;
      }
      const revokedCount = json.revokedApps?.length ?? 0;
      setFeedback({
        tone: "success",
        message:
          revokedCount > 0
            ? `Pengguna dikeluarkan dari ${group.name}. Token pada ${revokedCount} aplikasi terkait dicabut (sesi SSO pusat tetap aktif).`
            : `Pengguna dikeluarkan dari ${group.name}.`,
      });
      router.refresh();
    } catch {
      setFeedback({ tone: "error", message: "Gagal terhubung ke server." });
    } finally {
      setGroupBusy(false);
    }
  }

  async function handleSaveAppAssignment(app: EffectiveAppRow) {
    const draft = drafts[app.appId] ?? {
      mode: "inherit" as DirectMode,
      role: app.defaultRole,
    };
    setFeedback(null);
    setAppBusyId(app.appId);
    try {
      if (draft.mode === "inherit") {
        const res = await fetch("/api/admin/access", {
          method: "DELETE",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            targetType: "user",
            appId: app.appId,
            userId: initialUser.id,
          }),
        });
        const json = (await res.json().catch(() => ({}))) as {
          error?: string;
          revoked?: boolean;
        };
        if (!res.ok) {
          setFeedback({
            tone: "error",
            message: json.error ?? "Gagal menghapus override akses aplikasi.",
          });
          return;
        }
        setFeedback({
          tone: "success",
          message: json.revoked
            ? `Override langsung untuk ${app.name} dihapus dan token aplikasi dicabut.`
            : `Override langsung untuk ${app.name} dihapus.`,
        });
      } else {
        const res = await fetch("/api/admin/access", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            targetType: "user",
            appId: app.appId,
            userId: initialUser.id,
            accessEffect: draft.mode,
            ...(draft.mode === "allow" ? { role: draft.role } : {}),
          }),
        });
        const json = (await res.json().catch(() => ({}))) as {
          error?: string;
          revoked?: boolean;
        };
        if (!res.ok) {
          setFeedback({
            tone: "error",
            message: json.error ?? "Gagal menyimpan penetapan akses aplikasi.",
          });
          return;
        }
        setFeedback({
          tone: "success",
          message: json.revoked
            ? `Akses ${app.name} diperbarui dan token aplikasi lama dicabut (sesi SSO pusat tetap aktif).`
            : `Akses ${app.name} berhasil diperbarui.`,
        });
      }
      router.refresh();
    } catch {
      setFeedback({ tone: "error", message: "Gagal terhubung ke server." });
    } finally {
      setAppBusyId(null);
    }
  }

  return (
    <div className="space-y-6">
      <div>
        <Link
          href="/admin/users"
          className="inline-flex items-center gap-1.5 text-xs font-medium text-[var(--ink-muted)] hover:text-[var(--ink)]"
        >
          <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" />
          <span>Kembali ke Daftar Pengguna</span>
        </Link>
      </div>

      <section className="editorial-card rounded-2xl p-6">
        <div className="flex flex-col gap-5 sm:flex-row sm:items-center sm:justify-between">
          <div className="flex items-center gap-4 min-w-0">
            <span className="inline-flex h-14 w-14 shrink-0 items-center justify-center rounded-2xl bg-[var(--accent-soft)] text-lg font-bold text-[var(--accent)]">
              {getInitials(initialUser.name)}
            </span>
            <div className="min-w-0 space-y-1">
              <h2 className="truncate text-xl font-bold text-[var(--ink)]">
                {initialUser.name}
              </h2>
              <p className="truncate text-sm text-[var(--ink-muted)]">
                {initialUser.email}
              </p>
              <div className="flex flex-wrap items-center gap-1.5 pt-0.5">
                <UserTypeBadge userType={initialUser.userType} />
                <SystemRoleBadge role={initialUser.systemRole} />
                <UserStatusBadge status={initialUser.status} />
                {initialUser.twoFactorEnabled ? (
                  <span className="inline-flex items-center gap-1 rounded-full border border-[var(--accent-border)] bg-[var(--accent-soft)] px-2 py-0.5 text-[11px] font-semibold text-[var(--accent)]">
                    <ShieldCheck className="h-3 w-3" aria-hidden="true" />
                    <span>2FA Aktif</span>
                  </span>
                ) : (
                  <span className="inline-flex items-center gap-1 rounded-full border border-[var(--amber-border)] bg-[var(--amber-soft)] px-2 py-0.5 text-[11px] font-semibold text-[var(--amber-ink)]">
                    <ShieldAlert className="h-3 w-3" aria-hidden="true" />
                    <span>2FA Belum Diatur</span>
                  </span>
                )}
              </div>
            </div>
          </div>

          <div className="flex shrink-0 gap-3">
            <div className="rounded-xl border border-[var(--border)] bg-[var(--surface-subtle)] px-4 py-2.5 text-center">
              <p className="text-lg font-bold tabular-nums text-[var(--ink)]">
                {initialActiveSessionCount}
              </p>
              <p className="text-[11px] text-[var(--ink-muted)]">Sesi Aktif</p>
            </div>
            <div className="rounded-xl border border-[var(--border)] bg-[var(--surface-subtle)] px-4 py-2.5 text-center">
              <p className="text-lg font-bold tabular-nums text-[var(--ink)]">
                {initialGroups.length}
              </p>
              <p className="text-[11px] text-[var(--ink-muted)]">Grup</p>
            </div>
          </div>
        </div>
        <p className="mt-4 border-t border-[var(--border)] pt-3 text-xs text-[var(--ink-subtle)]">
          Dibuat: {formatDateTimeId(initialUser.createdAt)} WIB · Diperbarui:{" "}
          {formatDateTimeId(initialUser.updatedAt)} WIB
        </p>
      </section>

      {feedback ? (
        <AdminBanner tone={feedback.tone} message={feedback.message} />
      ) : null}

      {!canManage ? (
        <AdminBanner
          tone="warning"
          message="Akun ini adalah Admin atau Super Admin. Anda hanya memiliki akses lihat karena pengelolaan akun istimewa khusus Super Admin."
        />
      ) : null}

      <div className="grid gap-6 lg:grid-cols-2">
        <section className="editorial-card rounded-2xl p-6 space-y-4">
          <h3 className="text-base font-bold text-[var(--ink)]">
            Profil &amp; Peran Sistem
          </h3>
          <form onSubmit={handleSaveProfile} className="space-y-4">
            <div className="space-y-1.5">
              <label
                htmlFor="detail-name"
                className="block text-xs font-semibold text-[var(--ink)]"
              >
                Nama Lengkap
              </label>
              <input
                id="detail-name"
                type="text"
                required
                maxLength={120}
                disabled={!canManage || savingProfile}
                value={name}
                onChange={(e) => setName(e.target.value)}
                className="sso-input text-sm disabled:cursor-not-allowed disabled:opacity-60"
              />
            </div>

            <div className="grid gap-4 sm:grid-cols-2">
              <div className="space-y-1.5">
                <label
                  htmlFor="detail-user-type"
                  className="block text-xs font-semibold text-[var(--ink)]"
                >
                  Tipe Akun
                </label>
                <select
                  id="detail-user-type"
                  disabled={!canManage || savingProfile}
                  value={userType}
                  onChange={(e) => {
                    const nextType = e.target.value as "internal" | "external";
                    setUserType(nextType);
                    if (nextType === "external") {
                      setSystemRole("user");
                    }
                  }}
                  className="sso-input text-sm disabled:cursor-not-allowed disabled:opacity-60"
                >
                  <option value="internal">Internal</option>
                  <option value="external">Eksternal</option>
                </select>
              </div>

              <div className="space-y-1.5">
                <label
                  htmlFor="detail-system-role"
                  className="block text-xs font-semibold text-[var(--ink)]"
                >
                  Peran Sistem
                </label>
                <select
                  id="detail-system-role"
                  disabled={!isSuperAdmin || userType === "external" || savingProfile}
                  value={userType === "external" ? "user" : systemRole}
                  onChange={(e) =>
                    setSystemRole(
                      e.target.value as "super_admin" | "admin" | "user",
                    )
                  }
                  className="sso-input text-sm disabled:cursor-not-allowed disabled:opacity-60"
                >
                  <option value="user">Pengguna Biasa</option>
                  <option value="admin">Admin</option>
                  <option value="super_admin">Super Admin</option>
                </select>
              </div>
            </div>

            {canManage ? (
              <div className="flex justify-end">
                <button
                  type="submit"
                  disabled={savingProfile}
                  className="sso-btn-primary text-sm"
                >
                  {savingProfile ? (
                    <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
                  ) : (
                    <Save className="h-4 w-4" aria-hidden="true" />
                  )}
                  <span>Simpan Perubahan</span>
                </button>
              </div>
            ) : null}
          </form>
        </section>

        <section className="editorial-card rounded-2xl p-6 space-y-4">
          <div className="flex items-center gap-2">
            <KeyRound className="h-4 w-4 text-[var(--accent)]" aria-hidden="true" />
            <h3 className="text-base font-bold text-[var(--ink)]">
              Tindakan Keamanan
            </h3>
          </div>

          <div className="space-y-3">
            <div className="flex flex-col gap-2 rounded-xl border border-[var(--border)] bg-[var(--surface-subtle)] p-3.5 sm:flex-row sm:items-center sm:justify-between">
              <div>
                <p className="text-xs font-semibold text-[var(--ink)]">
                  Cabut Semua Sesi
                </p>
                <p className="text-[11px] text-[var(--ink-muted)]">
                  Akhiri semua sesi SSO &amp; token OAuth di seluruh aplikasi.
                </p>
              </div>
              <button
                type="button"
                disabled={!canManage || actionBusy !== null}
                onClick={() => handleSecurityAction("revoke_sessions")}
                className="sso-btn-secondary shrink-0 text-xs"
              >
                {actionBusy === "revoke_sessions" ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
                ) : (
                  <LogOut className="h-3.5 w-3.5" aria-hidden="true" />
                )}
                <span>Cabut Sesi</span>
              </button>
            </div>

            <div className="space-y-2 rounded-xl border border-[var(--border)] bg-[var(--surface-subtle)] p-3.5">
              <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
                <div>
                  <p className="text-xs font-semibold text-[var(--ink)]">
                    Reset 2FA (Authenticator)
                  </p>
                  <p className="text-[11px] text-[var(--ink-muted)]">
                    Hapus rahasia TOTP &amp; paksa pengguna menyiapkan 2FA baru saat login berikutnya.
                  </p>
                </div>
                <button
                  type="button"
                  disabled={!canManage || actionBusy !== null}
                  onClick={() => setConfirmReset2fa((prev) => !prev)}
                  className="sso-btn-secondary shrink-0 text-xs"
                >
                  <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>Reset 2FA</span>
                </button>
              </div>
              {confirmReset2fa ? (
                <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-[var(--amber-border)] bg-[var(--amber-soft)] px-3 py-2 text-xs text-[var(--amber-ink)]">
                  <span>
                    Konfirmasi reset 2FA? Semua sesi aktif pengguna akan segera dicabut.
                  </span>
                  <div className="flex items-center gap-1.5">
                    <button
                      type="button"
                      onClick={() => setConfirmReset2fa(false)}
                      className="rounded-md border border-[var(--border)] bg-[var(--surface)] px-2 py-1 text-[11px] font-medium text-[var(--ink)] cursor-pointer"
                    >
                      Batal
                    </button>
                    <button
                      type="button"
                      disabled={actionBusy !== null}
                      onClick={() => handleSecurityAction("reset_2fa")}
                      className="rounded-md bg-[var(--amber)] px-2.5 py-1 text-[11px] font-semibold text-white cursor-pointer"
                    >
                      {actionBusy === "reset_2fa" ? "Memproses..." : "Ya, Reset 2FA"}
                    </button>
                  </div>
                </div>
              ) : null}
            </div>

            {initialUser.status === "suspended" ? (
              <div className="flex flex-col gap-2 rounded-xl border border-[var(--accent-border)] bg-[var(--accent-soft)] p-3.5 sm:flex-row sm:items-center sm:justify-between">
                <div>
                  <p className="text-xs font-semibold text-[var(--accent)]">
                    Aktifkan Kembali Akun
                  </p>
                  <p className="text-[11px] text-[var(--ink-muted)]">
                    Izinkan pengguna masuk kembali ke portal dan aplikasi yang ditetapkan.
                  </p>
                </div>
                <button
                  type="button"
                  disabled={!canManage || actionBusy !== null}
                  onClick={() => handleSecurityAction("reactivate")}
                  className="sso-btn-primary shrink-0 text-xs"
                >
                  {actionBusy === "reactivate" ? (
                    <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
                  ) : (
                    <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" />
                  )}
                  <span>Aktifkan</span>
                </button>
              </div>
            ) : (
              <div className="space-y-2 rounded-xl border border-[var(--danger-border)] bg-[var(--danger-soft)] p-3.5">
                <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
                  <div>
                    <p className="text-xs font-semibold text-[var(--danger-ink)]">
                      Tangguhkan Akun
                    </p>
                    <p className="text-[11px] text-[var(--danger-ink)]/85">
                      Blokir login dan cabut semua sesi SSO serta token aplikasi.
                    </p>
                  </div>
                  <button
                    type="button"
                    disabled={!canManage || actionBusy !== null}
                    onClick={() => setConfirmSuspend((prev) => !prev)}
                    className="inline-flex shrink-0 items-center gap-1.5 rounded-lg bg-[var(--danger)] px-3 py-2 text-xs font-semibold text-white transition-opacity hover:opacity-90 disabled:opacity-50 cursor-pointer"
                  >
                    <Ban className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>Tangguhkan</span>
                  </button>
                </div>
                {confirmSuspend ? (
                  <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-[var(--danger-border)] bg-[var(--surface)] px-3 py-2 text-xs text-[var(--ink)]">
                    <span>Yakin ingin menangguhkan {initialUser.name}?</span>
                    <div className="flex items-center gap-1.5">
                      <button
                        type="button"
                        onClick={() => setConfirmSuspend(false)}
                        className="rounded-md border border-[var(--border)] px-2 py-1 text-[11px] font-medium cursor-pointer"
                      >
                        Batal
                      </button>
                      <button
                        type="button"
                        disabled={actionBusy !== null}
                        onClick={() => handleSecurityAction("suspend")}
                        className="rounded-md bg-[var(--danger)] px-2.5 py-1 text-[11px] font-semibold text-white cursor-pointer"
                      >
                        {actionBusy === "suspend" ? "Memproses..." : "Ya, Tangguhkan"}
                      </button>
                    </div>
                  </div>
                ) : null}
              </div>
            )}
          </div>
        </section>
      </div>

      <section className="editorial-card rounded-2xl p-6 space-y-4">
        <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div className="flex items-center gap-2">
            <UsersRound className="h-4 w-4 text-[var(--accent)]" aria-hidden="true" />
            <h3 className="text-base font-bold text-[var(--ink)]">
              Keanggotaan Grup
            </h3>
          </div>
          {canAssignAccess && addableGroups.length > 0 ? (
            <div className="flex items-center gap-2">
              <select
                value={selectedGroupId}
                onChange={(e) => setSelectedGroupId(e.target.value)}
                aria-label="Pilih grup untuk ditambahkan"
                className="rounded-lg border border-[var(--border)] bg-[var(--surface)] px-3 py-1.5 text-xs text-[var(--ink)]"
              >
                <option value="">Pilih grup...</option>
                {addableGroups.map((g) => (
                  <option key={g.id} value={g.id}>
                    {g.name} ({g.groupType === "external" ? "Eksternal" : "Internal"})
                  </option>
                ))}
              </select>
              <button
                type="button"
                disabled={!selectedGroupId || groupBusy}
                onClick={handleAddToGroup}
                className="sso-btn-secondary px-3 py-1.5 text-xs"
              >
                {groupBusy ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
                ) : (
                  <Plus className="h-3.5 w-3.5" aria-hidden="true" />
                )}
                <span>Tambah</span>
              </button>
            </div>
          ) : null}
        </div>

        {initialGroups.length === 0 ? (
          <p className="text-xs text-[var(--ink-muted)]">
            Pengguna ini belum bergabung dengan grup mana pun.
          </p>
        ) : (
          <div className="flex flex-wrap gap-2">
            {initialGroups.map((group) => (
              <div
                key={group.id}
                className="inline-flex items-center gap-2 rounded-full border border-[var(--border)] bg-[var(--surface-subtle)] py-1 pr-1.5 pl-3 text-xs"
              >
                <span className="font-semibold text-[var(--ink)]">
                  {group.name}
                </span>
                <span className="text-[10px] font-medium text-[var(--ink-muted)]">
                  {group.groupType === "external" ? "Eksternal" : "Internal"}
                </span>
                {canAssignAccess ? (
                  <button
                    type="button"
                    disabled={groupBusy}
                    onClick={() => handleRemoveFromGroup(group)}
                    aria-label={`Keluarkan dari grup ${group.name}`}
                    className="inline-flex h-5 w-5 items-center justify-center rounded-full text-[var(--ink-muted)] hover:bg-[var(--danger-soft)] hover:text-[var(--danger-ink)] cursor-pointer"
                  >
                    <Trash2 className="h-3 w-3" aria-hidden="true" />
                  </button>
                ) : null}
              </div>
            ))}
          </div>
        )}
      </section>

      <section className="editorial-card overflow-hidden rounded-2xl">
        <div className="border-b border-[var(--border)] p-6">
          <h3 className="text-base font-bold text-[var(--ink)]">
            Pratinjau Akses Efektif &amp; Matriks Peran Aplikasi
          </h3>
          <p className="mt-1 text-xs text-[var(--ink-muted)]">
            Override langsung menimpa peran dari grup. Menurunkan peran atau
            mengubah ke Tolak Eksplisit akan mencabut token aplikasi terkait
            tanpa memutuskan sesi SSO pusat.
          </p>
          {!canAssignAccess && isSelf && !isSuperAdmin ? (
            <p className="mt-2 inline-flex items-center gap-1.5 text-xs font-medium text-[var(--amber-ink)]">
              <Lock className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Admin reguler tidak dapat menetapkan akses aplikasi ke dirinya sendiri.</span>
            </p>
          ) : null}
        </div>

        {initialEffectiveApps.length === 0 ? (
          <div className="px-6 py-10 text-center text-xs text-[var(--ink-muted)]">
            Belum ada aplikasi aktif di katalog portal.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[880px] border-collapse text-left text-sm">
              <thead>
                <tr className="border-b border-[var(--border)] bg-[var(--surface-subtle)] text-[11px] font-semibold tracking-wide text-[var(--ink-muted)] uppercase">
                  <th className="px-4 py-3">Aplikasi</th>
                  <th className="px-4 py-3">Akses Efektif</th>
                  <th className="px-4 py-3">Dari Grup</th>
                  <th className="px-4 py-3">Override Langsung</th>
                  <th className="px-4 py-3 text-right">Simpan</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--border)]">
                {initialEffectiveApps.map((app) => {
                  const audienceBlocked =
                    initialUser.userType === "external" &&
                    app.audience === "internal_only";
                  const draft = drafts[app.appId] ?? {
                    mode: "inherit" as DirectMode,
                    role: app.defaultRole,
                  };
                  const busy = appBusyId === app.appId;

                  return (
                    <tr
                      key={app.appId}
                      className="transition-colors hover:bg-[var(--surface-elevated)]"
                    >
                      <td className="px-4 py-3">
                        <p className="font-semibold text-[var(--ink)]">
                          {app.name}
                        </p>
                        <div className="mt-1 flex flex-wrap items-center gap-1.5">
                          <AudienceBadge audience={app.audience} />
                          {app.status === "maintenance" ? (
                            <span className="rounded-full border border-[var(--amber-border)] bg-[var(--amber-soft)] px-2 py-0.5 text-[10px] font-semibold text-[var(--amber-ink)]">
                              Pemeliharaan
                            </span>
                          ) : null}
                        </div>
                      </td>

                      <td className="px-4 py-3">
                        {app.effective.allowed ? (
                          <div className="space-y-0.5">
                            <span className="inline-flex items-center gap-1 rounded-full border border-[var(--accent-border)] bg-[var(--accent-soft)] px-2 py-0.5 text-[11px] font-semibold text-[var(--accent)]">
                              Diizinkan · {app.effective.role}
                            </span>
                            <p className="text-[11px] text-[var(--ink-muted)]">
                              Sumber:{" "}
                              {app.effective.source === "direct"
                                ? "Langsung"
                                : "Grup"}
                            </p>
                          </div>
                        ) : (
                          <span className="inline-flex items-center rounded-full border border-[var(--border-strong)] bg-[var(--surface-subtle)] px-2 py-0.5 text-[11px] font-medium text-[var(--ink-muted)]">
                            Ditolak ·{" "}
                            {DENIAL_REASON_ID[app.effective.reason] ??
                              app.effective.reason}
                          </span>
                        )}
                      </td>

                      <td className="px-4 py-3">
                        {app.groupRoles.length === 0 ? (
                          <span className="text-xs text-[var(--ink-subtle)]">—</span>
                        ) : (
                          <div className="flex flex-wrap gap-1">
                            {app.groupRoles.map((gr) => (
                              <span
                                key={`${gr.groupId}-${gr.role}`}
                                className="rounded-md border border-[var(--border)] bg-[var(--surface-subtle)] px-2 py-0.5 text-[11px] text-[var(--ink)]"
                              >
                                {gr.groupName}: <strong>{gr.role}</strong>
                              </span>
                            ))}
                          </div>
                        )}
                      </td>

                      <td className="px-4 py-3">
                        {audienceBlocked ? (
                          <span className="inline-flex items-center gap-1 text-xs text-[var(--ink-subtle)]">
                            <Lock className="h-3.5 w-3.5" aria-hidden="true" />
                            <span>Diblokir (khusus internal)</span>
                          </span>
                        ) : (
                          <div className="flex flex-wrap items-center gap-2">
                            <select
                              disabled={!canAssignAccess || busy}
                              value={draft.mode}
                              onChange={(e) =>
                                setDrafts((prev) => ({
                                  ...prev,
                                  [app.appId]: {
                                    ...draft,
                                    mode: e.target.value as DirectMode,
                                  },
                                }))
                              }
                              aria-label={`Override akses untuk ${app.name}`}
                              className="rounded-lg border border-[var(--border)] bg-[var(--surface)] px-2.5 py-1.5 text-xs text-[var(--ink)] disabled:opacity-60"
                            >
                              <option value="inherit">Ikuti Grup</option>
                              <option value="allow">Izinkan Langsung</option>
                              <option value="deny">Tolak Eksplisit</option>
                            </select>

                            {draft.mode === "allow" ? (
                              <select
                                disabled={!canAssignAccess || busy}
                                value={draft.role}
                                onChange={(e) =>
                                  setDrafts((prev) => ({
                                    ...prev,
                                    [app.appId]: {
                                      ...draft,
                                      role: e.target.value,
                                    },
                                  }))
                                }
                                aria-label={`Peran untuk ${app.name}`}
                                className="rounded-lg border border-[var(--border)] bg-[var(--surface)] px-2.5 py-1.5 text-xs text-[var(--ink)] disabled:opacity-60"
                              >
                                {app.availableRoles.map((role) => (
                                  <option key={role} value={role}>
                                    {role}
                                  </option>
                                ))}
                              </select>
                            ) : null}
                          </div>
                        )}
                      </td>

                      <td className="px-4 py-3 text-right">
                        {!audienceBlocked && canAssignAccess ? (
                          <button
                            type="button"
                            disabled={busy}
                            onClick={() => handleSaveAppAssignment(app)}
                            className="sso-btn-secondary px-3 py-1.5 text-xs"
                          >
                            {busy ? (
                              <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
                            ) : (
                              <Save className="h-3.5 w-3.5" aria-hidden="true" />
                            )}
                            <span>Simpan</span>
                          </button>
                        ) : (
                          <span className="text-xs text-[var(--ink-subtle)]">—</span>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
