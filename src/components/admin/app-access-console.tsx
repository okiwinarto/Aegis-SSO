"use client";

import { useRouter } from "next/navigation";
import { useState, type FormEvent } from "react";
import { Loader2, Plus, Trash2, UsersRound } from "lucide-react";
import {
  AdminBanner,
  GroupTypeBadge,
  SystemRoleBadge,
  UserTypeBadge,
} from "@/components/admin/admin-ui";

export interface AppAccessUserAssignment {
  id: string;
  userId: string;
  name: string;
  email: string;
  userType: "internal" | "external";
  systemRole: "super_admin" | "admin" | "user";
  status: "invited" | "active" | "suspended";
  accessEffect: "allow" | "deny";
  role: string | null;
}

export interface AppAccessGroupAssignment {
  id: string;
  groupId: string;
  slug: string;
  name: string;
  groupType: "internal" | "external";
  role: string;
}

export interface AppAccessUserOption {
  id: string;
  name: string;
  email: string;
  userType: "internal" | "external";
  systemRole: "super_admin" | "admin" | "user";
  status: "invited" | "active" | "suspended";
}

export interface AppAccessGroupOption {
  id: string;
  slug: string;
  name: string;
  groupType: "internal" | "external";
}

export function AppAccessConsole({
  actorId,
  actorSystemRole,
  appId,
  audience,
  status,
  availableRoles,
  defaultRole,
  userAssignments,
  groupAssignments,
  allUsers,
  allGroups,
}: {
  actorId: string;
  actorSystemRole: "admin" | "super_admin";
  appId: string;
  audience: "internal_only" | "external_allowed";
  status: "active" | "maintenance" | "archived";
  availableRoles: string[];
  defaultRole: string;
  userAssignments: AppAccessUserAssignment[];
  groupAssignments: AppAccessGroupAssignment[];
  allUsers: AppAccessUserOption[];
  allGroups: AppAccessGroupOption[];
}) {
  const router = useRouter();
  const isSuperAdmin = actorSystemRole === "super_admin";
  const isArchived = status === "archived";

  const [selectedUserId, setSelectedUserId] = useState("");
  const [userEffect, setUserEffect] = useState<"allow" | "deny">("allow");
  const [userRole, setUserRole] = useState(defaultRole);

  const [selectedGroupId, setSelectedGroupId] = useState("");
  const [groupRole, setGroupRole] = useState(defaultRole);

  const [busyKey, setBusyKey] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<{
    tone: "success" | "warning" | "error";
    message: string;
  } | null>(null);

  const assignedUserIds = new Set(userAssignments.map((a) => a.userId));
  const assignedGroupIds = new Set(groupAssignments.map((a) => a.groupId));

  const addableUsers = allUsers.filter((u) => {
    if (assignedUserIds.has(u.id)) return false;
    if (!isSuperAdmin && (u.systemRole !== "user" || u.id === actorId)) {
      return false;
    }
    if (audience === "internal_only" && u.userType === "external") {
      return false;
    }
    return true;
  });

  const addableGroups = allGroups.filter((g) => {
    if (assignedGroupIds.has(g.id)) return false;
    if (audience === "internal_only" && g.groupType === "external") {
      return false;
    }
    return true;
  });

  async function saveUserAssignment(
    event: FormEvent,
  ) {
    event.preventDefault();
    if (!selectedUserId) return;
    setFeedback(null);
    setBusyKey("add-user");
    try {
      const res = await fetch("/api/admin/access", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          targetType: "user",
          appId,
          userId: selectedUserId,
          accessEffect: userEffect,
          ...(userEffect === "allow" ? { role: userRole } : {}),
        }),
      });
      const json = (await res.json().catch(() => ({}))) as { error?: string };
      if (!res.ok) {
        setFeedback({
          tone: "error",
          message: json.error ?? "Gagal menetapkan akses pengguna.",
        });
        return;
      }
      setSelectedUserId("");
      setFeedback({
        tone: userEffect === "deny" ? "warning" : "success",
        message:
          userEffect === "deny"
            ? "Penolakan eksplisit (deny) diterapkan dan token aktif dicabut."
            : "Akses pengguna berhasil ditetapkan.",
      });
      router.refresh();
    } catch {
      setFeedback({ tone: "error", message: "Gagal terhubung ke server." });
    } finally {
      setBusyKey(null);
    }
  }

  async function updateUserAssignment(
    userId: string,
    accessEffect: "allow" | "deny",
    role: string,
  ) {
    setFeedback(null);
    setBusyKey(`user:${userId}`);
    try {
      const res = await fetch("/api/admin/access", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          targetType: "user",
          appId,
          userId,
          accessEffect,
          ...(accessEffect === "allow" ? { role } : {}),
        }),
      });
      const json = (await res.json().catch(() => ({}))) as { error?: string };
      if (!res.ok) {
        setFeedback({
          tone: "error",
          message: json.error ?? "Gagal memperbarui akses pengguna.",
        });
        return;
      }
      setFeedback({
        tone: "success",
        message: "Akses pengguna diperbarui.",
      });
      router.refresh();
    } catch {
      setFeedback({ tone: "error", message: "Gagal terhubung ke server." });
    } finally {
      setBusyKey(null);
    }
  }

  async function removeUserAssignment(userId: string) {
    setFeedback(null);
    setBusyKey(`del-user:${userId}`);
    try {
      const res = await fetch("/api/admin/access", {
        method: "DELETE",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          targetType: "user",
          appId,
          userId,
        }),
      });
      const json = (await res.json().catch(() => ({}))) as { error?: string };
      if (!res.ok) {
        setFeedback({
          tone: "error",
          message: json.error ?? "Gagal mencabut penetapan pengguna.",
        });
        return;
      }
      setFeedback({
        tone: "success",
        message: "Penetapan pengguna dicabut.",
      });
      router.refresh();
    } catch {
      setFeedback({ tone: "error", message: "Gagal terhubung ke server." });
    } finally {
      setBusyKey(null);
    }
  }

  async function saveGroupAssignment(event: FormEvent) {
    event.preventDefault();
    if (!selectedGroupId) return;
    setFeedback(null);
    setBusyKey("add-group");
    try {
      const res = await fetch("/api/admin/access", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          targetType: "group",
          appId,
          groupId: selectedGroupId,
          role: groupRole,
        }),
      });
      const json = (await res.json().catch(() => ({}))) as { error?: string };
      if (!res.ok) {
        setFeedback({
          tone: "error",
          message: json.error ?? "Gagal menetapkan akses grup.",
        });
        return;
      }
      setSelectedGroupId("");
      setFeedback({
        tone: "success",
        message: "Akses grup berhasil ditetapkan.",
      });
      router.refresh();
    } catch {
      setFeedback({ tone: "error", message: "Gagal terhubung ke server." });
    } finally {
      setBusyKey(null);
    }
  }

  async function updateGroupAssignment(groupId: string, role: string) {
    setFeedback(null);
    setBusyKey(`group:${groupId}`);
    try {
      const res = await fetch("/api/admin/access", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          targetType: "group",
          appId,
          groupId,
          role,
        }),
      });
      const json = (await res.json().catch(() => ({}))) as { error?: string };
      if (!res.ok) {
        setFeedback({
          tone: "error",
          message: json.error ?? "Gagal memperbarui peran grup.",
        });
        return;
      }
      setFeedback({ tone: "success", message: "Peran grup diperbarui." });
      router.refresh();
    } catch {
      setFeedback({ tone: "error", message: "Gagal terhubung ke server." });
    } finally {
      setBusyKey(null);
    }
  }

  async function removeGroupAssignment(groupId: string) {
    setFeedback(null);
    setBusyKey(`del-group:${groupId}`);
    try {
      const res = await fetch("/api/admin/access", {
        method: "DELETE",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          targetType: "group",
          appId,
          groupId,
        }),
      });
      const json = (await res.json().catch(() => ({}))) as { error?: string };
      if (!res.ok) {
        setFeedback({
          tone: "error",
          message: json.error ?? "Gagal mencabut akses grup.",
        });
        return;
      }
      setFeedback({ tone: "success", message: "Akses grup dicabut." });
      router.refresh();
    } catch {
      setFeedback({ tone: "error", message: "Gagal terhubung ke server." });
    } finally {
      setBusyKey(null);
    }
  }

  return (
    <div className="space-y-6">
      {isArchived ? (
        <AdminBanner
          tone="warning"
          message="Aplikasi ini sudah diarsipkan. Penetapan akses baru dinonaktifkan."
        />
      ) : null}

      {feedback ? (
        <AdminBanner tone={feedback.tone} message={feedback.message} />
      ) : null}

      <section className="editorial-card space-y-4 rounded-2xl p-6">
        <div>
          <h3 className="text-base font-bold text-[var(--ink)]">
            Penetapan Pengguna Langsung (Allow / Deny)
          </h3>
          <p className="mt-0.5 text-xs text-[var(--ink-muted)]">
            Aturan eksplisit pengguna selalu mengalahkan izin dari grup. Pilih{" "}
            <code className="font-mono">deny</code> untuk memblokir anggota
            grup tertentu.
          </p>
        </div>

        {!isArchived ? (
          <form
            onSubmit={saveUserAssignment}
            className="grid grid-cols-1 gap-3 rounded-xl border border-[var(--border)] bg-[var(--surface-subtle)] p-4 sm:grid-cols-12"
          >
            <select
              value={selectedUserId}
              onChange={(e) => setSelectedUserId(e.target.value)}
              aria-label="Pilih pengguna"
              className="sso-input text-sm sm:col-span-5"
            >
              <option value="">Pilih pengguna...</option>
              {addableUsers.map((u) => (
                <option key={u.id} value={u.id}>
                  {u.name} ({u.email})
                </option>
              ))}
            </select>
            <select
              value={userEffect}
              onChange={(e) => setUserEffect(e.target.value as "allow" | "deny")}
              aria-label="Efek akses pengguna"
              className="sso-input text-sm sm:col-span-2"
            >
              <option value="allow">Allow</option>
              <option value="deny">Deny</option>
            </select>
            <select
              value={userRole}
              disabled={userEffect === "deny"}
              onChange={(e) => setUserRole(e.target.value)}
              aria-label="Peran pengguna"
              className="sso-input text-sm disabled:opacity-60 sm:col-span-3"
            >
              {availableRoles.map((r) => (
                <option key={r} value={r}>
                  {r}
                </option>
              ))}
            </select>
            <button
              type="submit"
              disabled={!selectedUserId || busyKey === "add-user"}
              className="sso-btn-primary text-sm sm:col-span-2"
            >
              {busyKey === "add-user" ? (
                <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
              ) : (
                <>
                  <Plus className="h-4 w-4" aria-hidden="true" />
                  <span>Tambah</span>
                </>
              )}
            </button>
          </form>
        ) : null}

        <div className="divide-y divide-[var(--border)]">
          {userAssignments.length === 0 ? (
            <p className="py-6 text-center text-xs text-[var(--ink-muted)]">
              Belum ada penetapan pengguna langsung.
            </p>
          ) : (
            userAssignments.map((row) => {
              const editable =
                !isArchived &&
                (isSuperAdmin ||
                  (row.systemRole === "user" && row.userId !== actorId));
              return (
                <div
                  key={row.id}
                  className="flex flex-col gap-3 py-3.5 sm:flex-row sm:items-center sm:justify-between"
                >
                  <div className="min-w-0 space-y-1">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="truncate text-sm font-semibold text-[var(--ink)]">
                        {row.name}
                      </span>
                      <UserTypeBadge userType={row.userType} />
                      <SystemRoleBadge role={row.systemRole} />
                      <span
                        className={`inline-flex items-center rounded-full border px-2 py-0.5 text-[10px] font-semibold ${
                          row.accessEffect === "deny"
                            ? "border-[var(--danger-border)] bg-[var(--danger-soft)] text-[var(--danger-ink)]"
                            : "border-[var(--accent-border)] bg-[var(--accent-soft)] text-[var(--accent)]"
                        }`}
                      >
                        {row.accessEffect === "deny" ? "Ditolak" : "Diizinkan"}
                      </span>
                    </div>
                    <p className="truncate text-xs text-[var(--ink-muted)]">
                      {row.email}
                    </p>
                  </div>

                  <div className="flex shrink-0 flex-wrap items-center gap-2">
                    <select
                      disabled={!editable || busyKey === `user:${row.userId}`}
                      value={row.accessEffect}
                      aria-label={`Efek akses ${row.name}`}
                      onChange={(e) =>
                        updateUserAssignment(
                          row.userId,
                          e.target.value as "allow" | "deny",
                          row.role ?? defaultRole,
                        )
                      }
                      className="sso-input w-auto py-1.5 text-xs disabled:opacity-60"
                    >
                      <option value="allow">Allow</option>
                      <option value="deny">Deny</option>
                    </select>
                    {row.accessEffect === "allow" ? (
                      <select
                        disabled={!editable || busyKey === `user:${row.userId}`}
                        value={row.role ?? defaultRole}
                        aria-label={`Peran ${row.name}`}
                        onChange={(e) =>
                          updateUserAssignment(
                            row.userId,
                            "allow",
                            e.target.value,
                          )
                        }
                        className="sso-input w-auto py-1.5 font-mono text-xs disabled:opacity-60"
                      >
                        {availableRoles.map((r) => (
                          <option key={r} value={r}>
                            {r}
                          </option>
                        ))}
                      </select>
                    ) : null}
                    {editable ? (
                      <button
                        type="button"
                        disabled={busyKey === `del-user:${row.userId}`}
                        onClick={() => removeUserAssignment(row.userId)}
                        aria-label={`Hapus penetapan ${row.name}`}
                        className="rounded-lg border border-[var(--border)] p-1.5 text-[var(--ink-muted)] transition-colors hover:border-[var(--danger-border)] hover:bg-[var(--danger-soft)] hover:text-[var(--danger-ink)] cursor-pointer disabled:opacity-50"
                      >
                        <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                      </button>
                    ) : null}
                  </div>
                </div>
              );
            })
          )}
        </div>
      </section>

      <section className="editorial-card space-y-4 rounded-2xl p-6">
        <div className="flex items-center gap-2">
          <UsersRound className="h-4.5 w-4.5 text-[var(--accent)]" aria-hidden="true" />
          <div>
            <h3 className="text-base font-bold text-[var(--ink)]">
              Penetapan Grup
            </h3>
            <p className="mt-0.5 text-xs text-[var(--ink-muted)]">
              Jika pengguna tergabung di beberapa grup, sistem memilih peran
              berprioritas tertinggi sesuai urutan daftar{" "}
              <code className="font-mono">available_roles</code>.
            </p>
          </div>
        </div>

        {!isArchived ? (
          <form
            onSubmit={saveGroupAssignment}
            className="grid grid-cols-1 gap-3 rounded-xl border border-[var(--border)] bg-[var(--surface-subtle)] p-4 sm:grid-cols-12"
          >
            <select
              value={selectedGroupId}
              onChange={(e) => setSelectedGroupId(e.target.value)}
              aria-label="Pilih grup"
              className="sso-input text-sm sm:col-span-6"
            >
              <option value="">Pilih grup...</option>
              {addableGroups.map((g) => (
                <option key={g.id} value={g.id}>
                  {g.name} ({g.groupType === "external" ? "Eksternal" : "Internal"})
                </option>
              ))}
            </select>
            <select
              value={groupRole}
              onChange={(e) => setGroupRole(e.target.value)}
              aria-label="Peran grup"
              className="sso-input font-mono text-sm sm:col-span-4"
            >
              {availableRoles.map((r) => (
                <option key={r} value={r}>
                  {r}
                </option>
              ))}
            </select>
            <button
              type="submit"
              disabled={!selectedGroupId || busyKey === "add-group"}
              className="sso-btn-primary text-sm sm:col-span-2"
            >
              {busyKey === "add-group" ? (
                <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
              ) : (
                <>
                  <Plus className="h-4 w-4" aria-hidden="true" />
                  <span>Tambah</span>
                </>
              )}
            </button>
          </form>
        ) : null}

        <div className="divide-y divide-[var(--border)]">
          {groupAssignments.length === 0 ? (
            <p className="py-6 text-center text-xs text-[var(--ink-muted)]">
              Belum ada grup yang diberikan akses ke aplikasi ini.
            </p>
          ) : (
            groupAssignments.map((row) => (
              <div
                key={row.id}
                className="flex flex-col gap-3 py-3.5 sm:flex-row sm:items-center sm:justify-between"
              >
                <div className="min-w-0 space-y-1">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <span className="truncate text-sm font-semibold text-[var(--ink)]">
                      {row.name}
                    </span>
                    <GroupTypeBadge groupType={row.groupType} />
                  </div>
                  <p className="font-mono text-xs text-[var(--ink-subtle)]">
                    {row.slug}
                  </p>
                </div>

                <div className="flex shrink-0 items-center gap-2">
                  <select
                    disabled={isArchived || busyKey === `group:${row.groupId}`}
                    value={row.role}
                    aria-label={`Peran grup ${row.name}`}
                    onChange={(e) =>
                      updateGroupAssignment(row.groupId, e.target.value)
                    }
                    className="sso-input w-auto py-1.5 font-mono text-xs disabled:opacity-60"
                  >
                    {availableRoles.map((r) => (
                      <option key={r} value={r}>
                        {r}
                      </option>
                    ))}
                  </select>
                  {!isArchived ? (
                    <button
                      type="button"
                      disabled={busyKey === `del-group:${row.groupId}`}
                      onClick={() => removeGroupAssignment(row.groupId)}
                      aria-label={`Hapus grup ${row.name}`}
                      className="rounded-lg border border-[var(--border)] p-1.5 text-[var(--ink-muted)] transition-colors hover:border-[var(--danger-border)] hover:bg-[var(--danger-soft)] hover:text-[var(--danger-ink)] cursor-pointer disabled:opacity-50"
                    >
                      <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                    </button>
                  ) : null}
                </div>
              </div>
            ))
          )}
        </div>
      </section>
    </div>
  );
}
