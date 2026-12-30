"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useMemo, useState, type FormEvent } from "react";
import {
  ChevronRight,
  Loader2,
  Mail,
  Plus,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  UserPlus,
  X,
} from "lucide-react";
import {
  AdminBanner,
  AudienceBadge,
  CopyableLinkBox,
  InviteStatusBadge,
  SystemRoleBadge,
  UserStatusBadge,
  UserTypeBadge,
} from "@/components/admin/admin-ui";
import { formatDateTimeId, getInitials } from "@/lib/portal/url";

export interface UsersConsoleUser {
  id: string;
  name: string;
  email: string;
  userType: "internal" | "external";
  systemRole: "super_admin" | "admin" | "user";
  status: "invited" | "active" | "suspended";
  twoFactorEnabled: boolean;
  createdAt: string;
  updatedAt: string;
  groupCount: number;
  appAssignmentCount: number;
  activeSessionCount: number;
  lastActiveAt: string | null;
}

export interface UsersConsoleInvite {
  id: string;
  email: string;
  name: string;
  userType: "internal" | "external";
  systemRole: "super_admin" | "admin" | "user";
  presetGroupIds: string[];
  presetAppRoles: Array<{ appId: string; role: string }>;
  expiresAt: string;
  acceptedAt: string | null;
  revokedAt: string | null;
  createdAt: string;
  status: "pending" | "accepted" | "expired" | "revoked";
}

export interface UsersConsoleGroupOption {
  id: string;
  slug: string;
  name: string;
  groupType: "internal" | "external";
}

export interface UsersConsoleAppOption {
  id: string;
  slug: string;
  name: string;
  category: string;
  audience: "internal_only" | "external_allowed";
  status: "active" | "maintenance" | "archived";
  availableRoles: string[];
  defaultRole: string;
}

export interface UsersConsoleProps {
  actorSystemRole: "admin" | "super_admin";
  initialUsers: UsersConsoleUser[];
  initialInvites: UsersConsoleInvite[];
  groups: UsersConsoleGroupOption[];
  apps: UsersConsoleAppOption[];
}

interface InviteResultState {
  email: string;
  inviteUrl: string;
  expiresAt: string;
  emailSent: boolean;
  warning?: string;
}

export function UsersConsole({
  actorSystemRole,
  initialUsers,
  initialInvites,
  groups,
  apps,
}: UsersConsoleProps) {
  const router = useRouter();
  const isSuperAdmin = actorSystemRole === "super_admin";

  const [activeTab, setActiveTab] = useState<"users" | "invites">("users");
  const [invites, setInvites] = useState<UsersConsoleInvite[]>(initialInvites);

  const [query, setQuery] = useState("");
  const [userTypeFilter, setUserTypeFilter] = useState<"all" | "internal" | "external">("all");
  const [statusFilter, setStatusFilter] = useState<"all" | "active" | "invited" | "suspended">("all");

  const [feedback, setFeedback] = useState<{
    tone: "success" | "warning" | "error";
    message: string;
  } | null>(null);
  const [lastInviteResult, setLastInviteResult] = useState<InviteResultState | null>(null);
  const [inviteBusyId, setInviteBusyId] = useState<string | null>(null);

  const [modalOpen, setModalOpen] = useState(false);
  const [invName, setInvName] = useState("");
  const [invEmail, setInvEmail] = useState("");
  const [invUserType, setInvUserType] = useState<"internal" | "external">("internal");
  const [invSystemRole, setInvSystemRole] = useState<"user" | "admin" | "super_admin">("user");
  const [invGroupIds, setInvGroupIds] = useState<string[]>([]);
  const [invAppRoles, setInvAppRoles] = useState<Record<string, string>>({});
  const [submitting, setSubmitting] = useState(false);
  const [modalError, setModalError] = useState<string | null>(null);

  const compatibleGroups = useMemo(
    () =>
      groups.filter((g) =>
        invUserType === "external" ? g.groupType === "external" : true,
      ),
    [groups, invUserType],
  );

  const compatibleApps = useMemo(
    () =>
      apps.filter((a) =>
        invUserType === "external" ? a.audience === "external_allowed" : true,
      ),
    [apps, invUserType],
  );

  const filteredUsers = useMemo(() => {
    const q = query.trim().toLowerCase();
    return initialUsers.filter((u) => {
      if (userTypeFilter !== "all" && u.userType !== userTypeFilter) {
        return false;
      }
      if (statusFilter !== "all" && u.status !== statusFilter) {
        return false;
      }
      if (q) {
        return (
          u.name.toLowerCase().includes(q) || u.email.toLowerCase().includes(q)
        );
      }
      return true;
    });
  }, [initialUsers, query, userTypeFilter, statusFilter]);

  const pendingInviteCount = useMemo(
    () => invites.filter((i) => i.status === "pending").length,
    [invites],
  );

  function openInviteModal() {
    setInvName("");
    setInvEmail("");
    setInvUserType("internal");
    setInvSystemRole("user");
    setInvGroupIds([]);
    setInvAppRoles({});
    setModalError(null);
    setModalOpen(true);
  }

  function handleUserTypeChange(nextType: "internal" | "external") {
    setInvUserType(nextType);
    if (nextType === "external") {
      setInvSystemRole("user");
      setInvGroupIds((prev) =>
        prev.filter((id) => groups.find((g) => g.id === id)?.groupType === "external"),
      );
      setInvAppRoles((prev) => {
        const next: Record<string, string> = {};
        for (const [appId, role] of Object.entries(prev)) {
          if (apps.find((a) => a.id === appId)?.audience === "external_allowed") {
            next[appId] = role;
          }
        }
        return next;
      });
    }
  }

  function togglePresetGroup(groupId: string) {
    setInvGroupIds((prev) =>
      prev.includes(groupId)
        ? prev.filter((id) => id !== groupId)
        : [...prev, groupId],
    );
  }

  function setPresetAppRole(appId: string, role: string) {
    setInvAppRoles((prev) => {
      if (!role) {
        const copy = { ...prev };
        delete copy[appId];
        return copy;
      }
      return { ...prev, [appId]: role };
    });
  }

  async function refreshInvitesList() {
    const res = await fetch("/api/admin/invites", { cache: "no-store" });
    if (res.ok) {
      const json = (await res.json()) as { invites?: UsersConsoleInvite[] };
      if (json.invites) {
        setInvites(json.invites);
      }
    }
  }

  async function handleInviteSubmit(event: FormEvent) {
    event.preventDefault();
    setModalError(null);
    setSubmitting(true);

    try {
      const presetAppRoles = Object.entries(invAppRoles).map(([appId, role]) => ({
        appId,
        role,
      }));

      const res = await fetch("/api/admin/invites", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          name: invName.trim(),
          email: invEmail.trim(),
          userType: invUserType,
          systemRole: isSuperAdmin && invUserType === "internal" ? invSystemRole : "user",
          presetGroupIds: invGroupIds,
          presetAppRoles,
        }),
      });

      const json = (await res.json().catch(() => ({}))) as {
        error?: string;
        inviteId?: string;
        inviteUrl?: string;
        expiresAt?: string;
        emailSent?: boolean;
        emailWarning?: string;
      };

      if (!res.ok) {
        setModalError(json.error ?? "Gagal membuat undangan.");
        setSubmitting(false);
        return;
      }

      setModalOpen(false);
      setActiveTab("invites");
      setLastInviteResult(
        json.inviteUrl && json.expiresAt
          ? {
              email: invEmail.trim().toLowerCase(),
              inviteUrl: json.inviteUrl,
              expiresAt: json.expiresAt,
              emailSent: json.emailSent === true,
              warning: json.emailWarning,
            }
          : null,
      );
      setFeedback({
        tone: json.emailSent ? "success" : "warning",
        message: json.emailSent
          ? `Undangan berhasil dibuat dan dikirim ke ${invEmail.trim().toLowerCase()}.`
          : (json.emailWarning ??
              "Undangan berhasil dibuat, tetapi email belum terkirim otomatis. Gunakan tautan manual di bawah."),
      });

      await refreshInvitesList();
      router.refresh();
    } catch {
      setModalError("Gagal terhubung ke server. Silakan coba lagi.");
    } finally {
      setSubmitting(false);
    }
  }

  async function handleResendInvite(invite: UsersConsoleInvite) {
    setFeedback(null);
    setInviteBusyId(invite.id);
    try {
      const res = await fetch(`/api/admin/invites/${encodeURIComponent(invite.id)}`, {
        method: "POST",
      });
      const json = (await res.json().catch(() => ({}))) as {
        error?: string;
        inviteUrl?: string;
        expiresAt?: string;
        emailSent?: boolean;
        emailWarning?: string;
      };

      if (!res.ok) {
        setFeedback({
          tone: "error",
          message: json.error ?? "Gagal mengirim ulang undangan.",
        });
        return;
      }

      if (json.inviteUrl && json.expiresAt) {
        setLastInviteResult({
          email: invite.email,
          inviteUrl: json.inviteUrl,
          expiresAt: json.expiresAt,
          emailSent: json.emailSent === true,
          warning: json.emailWarning,
        });
      }

      setFeedback({
        tone: json.emailSent ? "success" : "warning",
        message: json.emailSent
          ? `Tautan baru telah diperbarui dan dikirim ulang ke ${invite.email}.`
          : (json.emailWarning ??
              "Tautan undangan diperbarui. Salin tautan manual di bawah."),
      });

      await refreshInvitesList();
      router.refresh();
    } catch {
      setFeedback({ tone: "error", message: "Gagal terhubung ke server." });
    } finally {
      setInviteBusyId(null);
    }
  }

  async function handleRevokeInvite(invite: UsersConsoleInvite) {
    setFeedback(null);
    setInviteBusyId(invite.id);
    try {
      const res = await fetch(`/api/admin/invites/${encodeURIComponent(invite.id)}`, {
        method: "DELETE",
      });
      const json = (await res.json().catch(() => ({}))) as { error?: string };
      if (!res.ok) {
        setFeedback({
          tone: "error",
          message: json.error ?? "Gagal mencabut undangan.",
        });
        return;
      }

      setFeedback({
        tone: "success",
        message: `Undangan untuk ${invite.email} berhasil dicabut.`,
      });
      await refreshInvitesList();
      router.refresh();
    } catch {
      setFeedback({ tone: "error", message: "Gagal terhubung ke server." });
    } finally {
      setInviteBusyId(null);
    }
  }

  return (
    <div className="space-y-5">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div className="inline-flex rounded-xl border border-[var(--border)] bg-[var(--surface)] p-1">
          <button
            type="button"
            onClick={() => setActiveTab("users")}
            className={`inline-flex items-center gap-2 rounded-lg px-3 py-1.5 text-sm font-medium transition-colors cursor-pointer ${
              activeTab === "users"
                ? "bg-[var(--accent-soft)] text-[var(--accent)]"
                : "text-[var(--ink-muted)] hover:text-[var(--ink)]"
            }`}
          >
            <span>Daftar Pengguna</span>
            <span className="rounded-full bg-[var(--surface-subtle)] px-2 py-0.5 text-[11px] font-semibold tabular-nums text-[var(--ink)]">
              {initialUsers.length}
            </span>
          </button>
          <button
            type="button"
            onClick={() => setActiveTab("invites")}
            className={`inline-flex items-center gap-2 rounded-lg px-3 py-1.5 text-sm font-medium transition-colors cursor-pointer ${
              activeTab === "invites"
                ? "bg-[var(--accent-soft)] text-[var(--accent)]"
                : "text-[var(--ink-muted)] hover:text-[var(--ink)]"
            }`}
          >
            <span>Undangan</span>
            <span className="rounded-full bg-[var(--surface-subtle)] px-2 py-0.5 text-[11px] font-semibold tabular-nums text-[var(--ink)]">
              {pendingInviteCount}
            </span>
          </button>
        </div>

        <button
          type="button"
          onClick={openInviteModal}
          className="sso-btn-primary text-sm"
        >
          <UserPlus className="h-4 w-4" aria-hidden="true" />
          <span>Undang Pengguna</span>
        </button>
      </div>

      {feedback ? (
        <AdminBanner tone={feedback.tone} message={feedback.message} />
      ) : null}

      {lastInviteResult ? (
        <CopyableLinkBox
          label={`Tautan aktivasi untuk ${lastInviteResult.email}`}
          url={lastInviteResult.inviteUrl}
          hint={`Tautan hanya berlaku satu kali hingga ${formatDateTimeId(lastInviteResult.expiresAt)} WIB. Bagikan hanya melalui kanal aman.`}
        />
      ) : null}

      {activeTab === "users" ? (
        <section className="editorial-card overflow-hidden rounded-2xl">
          <div className="flex flex-col gap-3 border-b border-[var(--border)] p-4 lg:flex-row lg:items-center lg:justify-between">
            <div className="relative flex-1 max-w-md">
              <Search
                className="pointer-events-none absolute top-1/2 left-3 h-4 w-4 -translate-y-1/2 text-[var(--ink-subtle)]"
                aria-hidden="true"
              />
              <input
                type="search"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Cari nama atau email..."
                aria-label="Cari pengguna"
                className="sso-input py-2 pl-9 text-sm"
              />
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <select
                value={userTypeFilter}
                onChange={(e) =>
                  setUserTypeFilter(e.target.value as "all" | "internal" | "external")
                }
                aria-label="Filter tipe akun"
                className="rounded-lg border border-[var(--border)] bg-[var(--surface)] px-3 py-2 text-xs font-medium text-[var(--ink)]"
              >
                <option value="all">Semua Tipe</option>
                <option value="internal">Internal</option>
                <option value="external">Eksternal</option>
              </select>

              <select
                value={statusFilter}
                onChange={(e) =>
                  setStatusFilter(
                    e.target.value as "all" | "active" | "invited" | "suspended",
                  )
                }
                aria-label="Filter status akun"
                className="rounded-lg border border-[var(--border)] bg-[var(--surface)] px-3 py-2 text-xs font-medium text-[var(--ink)]"
              >
                <option value="all">Semua Status</option>
                <option value="active">Aktif</option>
                <option value="invited">Diundang</option>
                <option value="suspended">Ditangguhkan</option>
              </select>
            </div>
          </div>

          {filteredUsers.length === 0 ? (
            <div className="px-6 py-12 text-center">
              <p className="text-sm font-medium text-[var(--ink)]">
                Tidak ada pengguna yang cocok.
              </p>
              <p className="mt-1 text-xs text-[var(--ink-muted)]">
                Ubah filter pencarian atau undang pengguna baru.
              </p>
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full min-w-[780px] border-collapse text-left text-sm">
                <thead>
                  <tr className="border-b border-[var(--border)] bg-[var(--surface-subtle)] text-[11px] font-semibold tracking-wide text-[var(--ink-muted)] uppercase">
                    <th className="px-4 py-3">Pengguna</th>
                    <th className="px-4 py-3">Tipe &amp; Peran</th>
                    <th className="px-4 py-3">Status</th>
                    <th className="px-4 py-3">2FA</th>
                    <th className="px-4 py-3 text-right">Grup / Aplikasi</th>
                    <th className="px-4 py-3 text-right">Sesi Aktif</th>
                    <th className="px-4 py-3 text-right">Aksi</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--border)]">
                  {filteredUsers.map((u) => (
                    <tr
                      key={u.id}
                      className="transition-colors hover:bg-[var(--surface-elevated)]"
                    >
                      <td className="px-4 py-3">
                        <Link
                          href={`/admin/users/${encodeURIComponent(u.id)}`}
                          className="flex items-center gap-3 group"
                        >
                          <span className="inline-flex h-9 w-9 shrink-0 items-center justify-center rounded-full bg-[var(--accent-soft)] text-xs font-bold text-[var(--accent)]">
                            {getInitials(u.name)}
                          </span>
                          <span className="min-w-0">
                            <span className="block truncate font-semibold text-[var(--ink)] group-hover:text-[var(--accent)]">
                              {u.name}
                            </span>
                            <span className="block truncate text-xs text-[var(--ink-muted)]">
                              {u.email}
                            </span>
                          </span>
                        </Link>
                      </td>
                      <td className="px-4 py-3">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <UserTypeBadge userType={u.userType} />
                          <SystemRoleBadge role={u.systemRole} />
                        </div>
                      </td>
                      <td className="px-4 py-3">
                        <UserStatusBadge status={u.status} />
                      </td>
                      <td className="px-4 py-3">
                        {u.twoFactorEnabled ? (
                          <span className="inline-flex items-center gap-1 text-xs font-medium text-[var(--accent)]">
                            <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
                            <span>Aktif</span>
                          </span>
                        ) : (
                          <span className="inline-flex items-center gap-1 text-xs font-medium text-[var(--amber-ink)]">
                            <ShieldAlert className="h-3.5 w-3.5" aria-hidden="true" />
                            <span>Belum diatur</span>
                          </span>
                        )}
                      </td>
                      <td className="px-4 py-3 text-right text-xs tabular-nums text-[var(--ink-muted)]">
                        {u.groupCount} grup · {u.appAssignmentCount} langsung
                      </td>
                      <td className="px-4 py-3 text-right text-xs font-semibold tabular-nums text-[var(--ink)]">
                        {u.activeSessionCount}
                      </td>
                      <td className="px-4 py-3 text-right">
                        <Link
                          href={`/admin/users/${encodeURIComponent(u.id)}`}
                          className="inline-flex items-center gap-1 rounded-lg border border-[var(--border)] bg-[var(--surface)] px-2.5 py-1.5 text-xs font-medium text-[var(--ink)] transition-colors hover:border-[var(--accent-border)] hover:bg-[var(--accent-soft)] hover:text-[var(--accent)]"
                        >
                          <span>Kelola</span>
                          <ChevronRight className="h-3.5 w-3.5" aria-hidden="true" />
                        </Link>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      ) : (
        <section className="editorial-card overflow-hidden rounded-2xl">
          {invites.length === 0 ? (
            <div className="px-6 py-12 text-center">
              <Mail
                className="mx-auto mb-2 h-6 w-6 text-[var(--ink-subtle)]"
                aria-hidden="true"
              />
              <p className="text-sm font-medium text-[var(--ink)]">
                Belum ada undangan.
              </p>
              <p className="mt-1 text-xs text-[var(--ink-muted)]">
                Klik tombol Undang Pengguna untuk menambahkan akun baru.
              </p>
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full min-w-[780px] border-collapse text-left text-sm">
                <thead>
                  <tr className="border-b border-[var(--border)] bg-[var(--surface-subtle)] text-[11px] font-semibold tracking-wide text-[var(--ink-muted)] uppercase">
                    <th className="px-4 py-3">Penerima</th>
                    <th className="px-4 py-3">Tipe &amp; Peran</th>
                    <th className="px-4 py-3">Status</th>
                    <th className="px-4 py-3">Preset</th>
                    <th className="px-4 py-3">Berlaku Hingga</th>
                    <th className="px-4 py-3 text-right">Aksi</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--border)]">
                  {invites.map((invite) => {
                    const canMutate =
                      isSuperAdmin || invite.systemRole === "user";
                    const canResendOrRevoke =
                      canMutate &&
                      (invite.status === "pending" ||
                        invite.status === "expired");
                    const busy = inviteBusyId === invite.id;

                    return (
                      <tr
                        key={invite.id}
                        className="transition-colors hover:bg-[var(--surface-elevated)]"
                      >
                        <td className="px-4 py-3">
                          <p className="font-semibold text-[var(--ink)]">
                            {invite.name}
                          </p>
                          <p className="text-xs text-[var(--ink-muted)]">
                            {invite.email}
                          </p>
                        </td>
                        <td className="px-4 py-3">
                          <div className="flex flex-wrap items-center gap-1.5">
                            <UserTypeBadge userType={invite.userType} />
                            <SystemRoleBadge role={invite.systemRole} />
                          </div>
                        </td>
                        <td className="px-4 py-3">
                          <InviteStatusBadge status={invite.status} />
                        </td>
                        <td className="px-4 py-3 text-xs text-[var(--ink-muted)] tabular-nums">
                          {invite.presetGroupIds.length} grup ·{" "}
                          {invite.presetAppRoles.length} aplikasi
                        </td>
                        <td className="px-4 py-3 text-xs text-[var(--ink-muted)]">
                          {formatDateTimeId(invite.expiresAt)} WIB
                        </td>
                        <td className="px-4 py-3 text-right">
                          {canResendOrRevoke ? (
                            <div className="inline-flex items-center gap-1.5">
                              <button
                                type="button"
                                disabled={busy}
                                onClick={() => handleResendInvite(invite)}
                                className="inline-flex items-center gap-1 rounded-lg border border-[var(--border)] bg-[var(--surface)] px-2.5 py-1.5 text-xs font-medium text-[var(--ink)] transition-colors hover:bg-[var(--surface-subtle)] disabled:opacity-50 cursor-pointer"
                              >
                                {busy ? (
                                  <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
                                ) : (
                                  <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
                                )}
                                <span>Kirim Ulang</span>
                              </button>
                              <button
                                type="button"
                                disabled={busy}
                                onClick={() => handleRevokeInvite(invite)}
                                aria-label={`Cabut undangan ${invite.email}`}
                                className="inline-flex items-center gap-1 rounded-lg border border-[var(--danger-border)] bg-[var(--danger-soft)] px-2.5 py-1.5 text-xs font-medium text-[var(--danger-ink)] transition-opacity hover:opacity-90 disabled:opacity-50 cursor-pointer"
                              >
                                <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                                <span>Cabut</span>
                              </button>
                            </div>
                          ) : (
                            <span className="text-xs text-[var(--ink-subtle)]">
                              {!canMutate && invite.status === "pending"
                                ? "Khusus Super Admin"
                                : "—"}
                            </span>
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
      )}

      {modalOpen ? (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4 backdrop-blur-[2px]"
          role="dialog"
          aria-modal="true"
          aria-labelledby="invite-modal-title"
        >
          <div className="editorial-card max-h-[90vh] w-full max-w-2xl overflow-y-auto rounded-2xl">
            <div className="sticky top-0 flex items-center justify-between border-b border-[var(--border)] bg-[var(--surface)] px-6 py-4">
              <div>
                <h2
                  id="invite-modal-title"
                  className="text-lg font-bold text-[var(--ink)]"
                >
                  Undang Pengguna Baru
                </h2>
                <p className="text-xs text-[var(--ink-muted)]">
                  Tautan aktivasi berlaku satu kali selama 72 jam.
                </p>
              </div>
              <button
                type="button"
                onClick={() => setModalOpen(false)}
                aria-label="Tutup dialog"
                className="inline-flex h-8 w-8 items-center justify-center rounded-lg border border-[var(--border)] text-[var(--ink-muted)] hover:bg-[var(--surface-subtle)] hover:text-[var(--ink)] cursor-pointer"
              >
                <X className="h-4 w-4" aria-hidden="true" />
              </button>
            </div>

            <form onSubmit={handleInviteSubmit} className="space-y-5 p-6">
              {modalError ? (
                <AdminBanner tone="error" message={modalError} />
              ) : null}

              <div className="grid gap-4 sm:grid-cols-2">
                <div className="space-y-1.5">
                  <label
                    htmlFor="invite-name"
                    className="block text-xs font-semibold text-[var(--ink)]"
                  >
                    Nama Lengkap
                  </label>
                  <input
                    id="invite-name"
                    type="text"
                    required
                    maxLength={120}
                    value={invName}
                    onChange={(e) => setInvName(e.target.value)}
                    placeholder="cth. Rina Pratama"
                    className="sso-input text-sm"
                  />
                </div>
                <div className="space-y-1.5">
                  <label
                    htmlFor="invite-email"
                    className="block text-xs font-semibold text-[var(--ink)]"
                  >
                    Alamat Email
                  </label>
                  <input
                    id="invite-email"
                    type="email"
                    required
                    value={invEmail}
                    onChange={(e) => setInvEmail(e.target.value)}
                    placeholder="nama@perusahaan.id"
                    className="sso-input text-sm"
                  />
                </div>
              </div>

              <div className="grid gap-4 sm:grid-cols-2">
                <div className="space-y-1.5">
                  <label
                    htmlFor="invite-user-type"
                    className="block text-xs font-semibold text-[var(--ink)]"
                  >
                    Tipe Akun
                  </label>
                  <select
                    id="invite-user-type"
                    value={invUserType}
                    onChange={(e) =>
                      handleUserTypeChange(
                        e.target.value as "internal" | "external",
                      )
                    }
                    className="sso-input text-sm"
                  >
                    <option value="internal">Internal (Tim)</option>
                    <option value="external">Eksternal (Mitra / Klien)</option>
                  </select>
                </div>

                <div className="space-y-1.5">
                  <label
                    htmlFor="invite-system-role"
                    className="block text-xs font-semibold text-[var(--ink)]"
                  >
                    Peran Sistem
                  </label>
                  <select
                    id="invite-system-role"
                    value={
                      isSuperAdmin && invUserType === "internal"
                        ? invSystemRole
                        : "user"
                    }
                    disabled={!isSuperAdmin || invUserType === "external"}
                    onChange={(e) =>
                      setInvSystemRole(
                        e.target.value as "user" | "admin" | "super_admin",
                      )
                    }
                    className="sso-input text-sm disabled:cursor-not-allowed disabled:opacity-60"
                  >
                    <option value="user">Pengguna Biasa</option>
                    {isSuperAdmin && invUserType === "internal" ? (
                      <>
                        <option value="admin">Admin</option>
                        <option value="super_admin">Super Admin</option>
                      </>
                    ) : null}
                  </select>
                  {invUserType === "external" ? (
                    <p className="text-[11px] text-[var(--ink-muted)]">
                      Akun eksternal selalu menggunakan peran Pengguna Biasa.
                    </p>
                  ) : !isSuperAdmin ? (
                    <p className="text-[11px] text-[var(--ink-muted)]">
                      Hanya Super Admin yang dapat mengundang Admin/Super Admin.
                    </p>
                  ) : null}
                </div>
              </div>

              {compatibleGroups.length > 0 ? (
                <div className="space-y-2">
                  <p className="text-xs font-semibold text-[var(--ink)]">
                    Preset Grup (Opsional)
                  </p>
                  <div className="flex flex-wrap gap-2">
                    {compatibleGroups.map((g) => {
                      const selected = invGroupIds.includes(g.id);
                      return (
                        <button
                          key={g.id}
                          type="button"
                          onClick={() => togglePresetGroup(g.id)}
                          className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1 text-xs font-medium transition-colors cursor-pointer ${
                            selected
                              ? "border-[var(--accent-border)] bg-[var(--accent-soft)] text-[var(--accent)]"
                              : "border-[var(--border)] bg-[var(--surface)] text-[var(--ink-muted)] hover:border-[var(--border-strong)] hover:text-[var(--ink)]"
                          }`}
                        >
                          <Plus
                            className={`h-3 w-3 transition-transform ${
                              selected ? "rotate-45" : ""
                            }`}
                            aria-hidden="true"
                          />
                          <span>{g.name}</span>
                        </button>
                      );
                    })}
                  </div>
                </div>
              ) : null}

              {compatibleApps.length > 0 ? (
                <div className="space-y-2">
                  <p className="text-xs font-semibold text-[var(--ink)]">
                    Preset Akses &amp; Peran Aplikasi (Opsional)
                  </p>
                  <div className="max-h-52 space-y-2 overflow-y-auto rounded-xl border border-[var(--border)] bg-[var(--surface-subtle)] p-2.5">
                    {compatibleApps.map((app) => (
                      <div
                        key={app.id}
                        className="flex items-center justify-between gap-3 rounded-lg border border-[var(--border)] bg-[var(--surface)] px-3 py-2"
                      >
                        <div className="min-w-0">
                          <p className="truncate text-xs font-semibold text-[var(--ink)]">
                            {app.name}
                          </p>
                          <div className="mt-0.5 flex items-center gap-1.5">
                            <AudienceBadge audience={app.audience} />
                          </div>
                        </div>
                        <select
                          value={invAppRoles[app.id] ?? ""}
                          onChange={(e) => setPresetAppRole(app.id, e.target.value)}
                          aria-label={`Preset peran untuk ${app.name}`}
                          className="rounded-lg border border-[var(--border)] bg-[var(--surface)] px-2.5 py-1.5 text-xs text-[var(--ink)]"
                        >
                          <option value="">Tidak ditetapkan</option>
                          {app.availableRoles.map((role) => (
                            <option key={role} value={role}>
                              {role}
                            </option>
                          ))}
                        </select>
                      </div>
                    ))}
                  </div>
                </div>
              ) : null}

              <div className="flex items-center justify-end gap-2.5 border-t border-[var(--border)] pt-4">
                <button
                  type="button"
                  onClick={() => setModalOpen(false)}
                  className="sso-btn-secondary text-sm"
                >
                  Batal
                </button>
                <button
                  type="submit"
                  disabled={submitting}
                  className="sso-btn-primary text-sm"
                >
                  {submitting ? (
                    <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
                  ) : (
                    <UserPlus className="h-4 w-4" aria-hidden="true" />
                  )}
                  <span>Buat Undangan</span>
                </button>
              </div>
            </form>
          </div>
        </div>
      ) : null}
    </div>
  );
}
