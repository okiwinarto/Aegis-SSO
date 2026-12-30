"use client";

import { useRouter } from "next/navigation";
import { useState, type FormEvent } from "react";
import {
  AppWindow,
  Loader2,
  Pencil,
  Plus,
  Trash2,
  UsersRound,
  X,
} from "lucide-react";
import {
  AdminBanner,
  AudienceBadge,
  GroupTypeBadge,
  SystemRoleBadge,
  UserTypeBadge,
} from "@/components/admin/admin-ui";

export interface GroupConsoleItem {
  id: string;
  slug: string;
  name: string;
  description: string | null;
  groupType: "internal" | "external";
  memberCount: number;
  members: Array<{
    userId: string;
    name: string;
    email: string;
    userType: "internal" | "external";
    systemRole: "super_admin" | "admin" | "user";
    status: "invited" | "active" | "suspended";
  }>;
  assignedApps: Array<{
    appId: string;
    slug: string;
    name: string;
    audience: "internal_only" | "external_allowed";
    status: "active" | "maintenance" | "archived";
    role: string;
    availableRoles: string[];
  }>;
}

export interface GroupConsoleUserOption {
  id: string;
  name: string;
  email: string;
  userType: "internal" | "external";
  systemRole: "super_admin" | "admin" | "user";
  status: "invited" | "active" | "suspended";
}

export interface GroupConsoleAppOption {
  id: string;
  slug: string;
  name: string;
  audience: "internal_only" | "external_allowed";
  status: "active" | "maintenance" | "archived";
  availableRoles: string[];
  defaultRole: string;
}

export interface GroupsConsoleProps {
  actorId: string;
  actorSystemRole: "admin" | "super_admin";
  initialGroups: GroupConsoleItem[];
  users: GroupConsoleUserOption[];
  apps: GroupConsoleAppOption[];
}

function slugify(value: string): string {
  return value
    .toLowerCase()
    .trim()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 64);
}

export function GroupsConsole({
  actorId,
  actorSystemRole,
  initialGroups,
  users,
  apps,
}: GroupsConsoleProps) {
  const router = useRouter();
  const isSuperAdmin = actorSystemRole === "super_admin";

  const [feedback, setFeedback] = useState<{
    tone: "success" | "error";
    message: string;
  } | null>(null);

  const [modalOpen, setModalOpen] = useState(false);
  const [name, setName] = useState("");
  const [slug, setSlug] = useState("");
  const [slugTouched, setSlugTouched] = useState(false);
  const [description, setDescription] = useState("");
  const [groupType, setGroupType] = useState<"internal" | "external">("internal");
  const [creating, setCreating] = useState(false);
  const [modalError, setModalError] = useState<string | null>(null);

  const [editingGroupId, setEditingGroupId] = useState<string | null>(null);
  const [editName, setEditName] = useState("");
  const [editDesc, setEditDesc] = useState("");

  const [memberSelections, setMemberSelections] = useState<Record<string, string>>({});
  const [appSelections, setAppSelections] = useState<Record<string, { appId: string; role: string }>>({});
  const [busyKey, setBusyKey] = useState<string | null>(null);

  function openCreateModal() {
    setName("");
    setSlug("");
    setSlugTouched(false);
    setDescription("");
    setGroupType("internal");
    setModalError(null);
    setModalOpen(true);
  }

  async function handleCreateGroup(event: FormEvent) {
    event.preventDefault();
    setModalError(null);
    setCreating(true);
    try {
      const res = await fetch("/api/admin/groups", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          name: name.trim(),
          slug: slug.trim().toLowerCase(),
          description: description.trim() || null,
          groupType,
        }),
      });
      const json = (await res.json().catch(() => ({}))) as { error?: string };
      if (!res.ok) {
        setModalError(json.error ?? "Gagal membuat grup.");
        return;
      }
      setModalOpen(false);
      setFeedback({ tone: "success", message: `Grup "${name.trim()}" berhasil dibuat.` });
      router.refresh();
    } catch {
      setModalError("Gagal terhubung ke server.");
    } finally {
      setCreating(false);
    }
  }

  async function handleSaveEdit(groupId: string) {
    setFeedback(null);
    setBusyKey(`edit:${groupId}`);
    try {
      const res = await fetch(`/api/admin/groups/${encodeURIComponent(groupId)}`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          name: editName.trim(),
          description: editDesc.trim() || null,
        }),
      });
      const json = (await res.json().catch(() => ({}))) as { error?: string };
      if (!res.ok) {
        setFeedback({ tone: "error", message: json.error ?? "Gagal menyimpan grup." });
        return;
      }
      setEditingGroupId(null);
      setFeedback({ tone: "success", message: "Informasi grup diperbarui." });
      router.refresh();
    } catch {
      setFeedback({ tone: "error", message: "Gagal terhubung ke server." });
    } finally {
      setBusyKey(null);
    }
  }

  async function handleDeleteGroup(group: GroupConsoleItem) {
    setFeedback(null);
    setBusyKey(`delete:${group.id}`);
    try {
      const res = await fetch(`/api/admin/groups/${encodeURIComponent(group.id)}`, {
        method: "DELETE",
      });
      const json = (await res.json().catch(() => ({}))) as { error?: string };
      if (!res.ok) {
        setFeedback({ tone: "error", message: json.error ?? "Gagal menghapus grup." });
        return;
      }
      setFeedback({ tone: "success", message: `Grup "${group.name}" berhasil dihapus.` });
      router.refresh();
    } catch {
      setFeedback({ tone: "error", message: "Gagal terhubung ke server." });
    } finally {
      setBusyKey(null);
    }
  }

  async function handleAddMember(group: GroupConsoleItem) {
    const userId = memberSelections[group.id];
    if (!userId) return;
    setFeedback(null);
    setBusyKey(`add-member:${group.id}`);
    try {
      const res = await fetch(`/api/admin/groups/${encodeURIComponent(group.id)}`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ action: "add_member", userId }),
      });
      const json = (await res.json().catch(() => ({}))) as { error?: string };
      if (!res.ok) {
        setFeedback({ tone: "error", message: json.error ?? "Gagal menambah anggota." });
        return;
      }
      setMemberSelections((prev) => ({ ...prev, [group.id]: "" }));
      setFeedback({ tone: "success", message: "Anggota ditambahkan ke grup." });
      router.refresh();
    } catch {
      setFeedback({ tone: "error", message: "Gagal terhubung ke server." });
    } finally {
      setBusyKey(null);
    }
  }

  async function handleRemoveMember(group: GroupConsoleItem, userId: string) {
    setFeedback(null);
    setBusyKey(`rm-member:${group.id}:${userId}`);
    try {
      const res = await fetch(`/api/admin/groups/${encodeURIComponent(group.id)}`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ action: "remove_member", userId }),
      });
      const json = (await res.json().catch(() => ({}))) as {
        error?: string;
        revokedApps?: string[];
      };
      if (!res.ok) {
        setFeedback({ tone: "error", message: json.error ?? "Gagal mengeluarkan anggota." });
        return;
      }
      const count = json.revokedApps?.length ?? 0;
      setFeedback({
        tone: "success",
        message:
          count > 0
            ? `Anggota dikeluarkan dan token ${count} aplikasi terkait dicabut.`
            : "Anggota dikeluarkan dari grup.",
      });
      router.refresh();
    } catch {
      setFeedback({ tone: "error", message: "Gagal terhubung ke server." });
    } finally {
      setBusyKey(null);
    }
  }

  async function handleAssignApp(group: GroupConsoleItem, appId: string, role: string) {
    if (!appId || !role) return;
    setFeedback(null);
    setBusyKey(`app:${group.id}:${appId}`);
    try {
      const res = await fetch("/api/admin/access", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          targetType: "group",
          groupId: group.id,
          appId,
          role,
        }),
      });
      const json = (await res.json().catch(() => ({}))) as {
        error?: string;
        revokedUsers?: string[];
      };
      if (!res.ok) {
        setFeedback({ tone: "error", message: json.error ?? "Gagal menetapkan aplikasi ke grup." });
        return;
      }
      setAppSelections((prev) => {
        const copy = { ...prev };
        delete copy[group.id];
        return copy;
      });
      const revokedCount = json.revokedUsers?.length ?? 0;
      setFeedback({
        tone: "success",
        message:
          revokedCount > 0
            ? `Peran aplikasi grup diperbarui; token ${revokedCount} anggota dicabut karena penurunan peran.`
            : "Akses aplikasi grup berhasil disimpan.",
      });
      router.refresh();
    } catch {
      setFeedback({ tone: "error", message: "Gagal terhubung ke server." });
    } finally {
      setBusyKey(null);
    }
  }

  async function handleRemoveApp(group: GroupConsoleItem, appId: string) {
    setFeedback(null);
    setBusyKey(`rm-app:${group.id}:${appId}`);
    try {
      const res = await fetch("/api/admin/access", {
        method: "DELETE",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          targetType: "group",
          groupId: group.id,
          appId,
        }),
      });
      const json = (await res.json().catch(() => ({}))) as {
        error?: string;
        revokedUsers?: string[];
      };
      if (!res.ok) {
        setFeedback({ tone: "error", message: json.error ?? "Gagal mencabut akses aplikasi grup." });
        return;
      }
      const revokedCount = json.revokedUsers?.length ?? 0;
      setFeedback({
        tone: "success",
        message:
          revokedCount > 0
            ? `Akses aplikasi dicabut dari grup dan token ${revokedCount} anggota dicabut.`
            : "Akses aplikasi dicabut dari grup.",
      });
      router.refresh();
    } catch {
      setFeedback({ tone: "error", message: "Gagal terhubung ke server." });
    } finally {
      setBusyKey(null);
    }
  }

  return (
    <div className="space-y-5">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <p className="text-sm text-[var(--ink-muted)]">
          Grup mengatur keanggotaan tim/klien dan mempermudah penetapan peran
          aplikasi secara massal.
        </p>
        <button
          type="button"
          onClick={openCreateModal}
          className="sso-btn-primary shrink-0 text-sm"
        >
          <Plus className="h-4 w-4" aria-hidden="true" />
          <span>Buat Grup</span>
        </button>
      </div>

      {feedback ? (
        <AdminBanner tone={feedback.tone} message={feedback.message} />
      ) : null}

      {initialGroups.length === 0 ? (
        <section className="editorial-card rounded-2xl px-6 py-14 text-center">
          <UsersRound
            className="mx-auto mb-2 h-7 w-7 text-[var(--ink-subtle)]"
            aria-hidden="true"
          />
          <p className="text-sm font-semibold text-[var(--ink)]">
            Belum ada grup.
          </p>
          <p className="mt-1 text-xs text-[var(--ink-muted)]">
            Buat grup internal atau eksternal untuk mulai mengelola akses bersama.
          </p>
        </section>
      ) : (
        <div className="space-y-5">
          {initialGroups.map((group) => {
            const memberIds = new Set(group.members.map((m) => m.userId));
            const compatibleUsers = users.filter((u) => {
              if (memberIds.has(u.id)) return false;
              if (group.groupType === "internal" && u.userType === "external") {
                return false;
              }
              if (!isSuperAdmin && (u.systemRole !== "user" || u.id === actorId)) {
                return false;
              }
              return true;
            });

            const assignedAppIds = new Set(group.assignedApps.map((a) => a.appId));
            const compatibleApps = apps.filter(
              (a) =>
                !assignedAppIds.has(a.id) &&
                (group.groupType === "external"
                  ? a.audience === "external_allowed"
                  : true),
            );
            const selectedAppDraft = appSelections[group.id];
            const selectedAppObj = compatibleApps.find(
              (a) => a.id === selectedAppDraft?.appId,
            );
            const hasPrivilegedMember = group.members.some(
              (m) => m.systemRole !== "user" || m.userId === actorId,
            );
            const canManageGroupApps = isSuperAdmin || !hasPrivilegedMember;
            const isEditing = editingGroupId === group.id;

            return (
              <section
                key={group.id}
                className="editorial-card overflow-hidden rounded-2xl"
              >
                <div className="flex flex-col gap-3 border-b border-[var(--border)] bg-[var(--surface-elevated)] p-5 sm:flex-row sm:items-start sm:justify-between">
                  {isEditing ? (
                    <div className="flex-1 space-y-2.5 max-w-lg">
                      <input
                        type="text"
                        value={editName}
                        onChange={(e) => setEditName(e.target.value)}
                        className="sso-input py-1.5 text-sm font-semibold"
                        aria-label="Edit nama grup"
                      />
                      <input
                        type="text"
                        value={editDesc}
                        onChange={(e) => setEditDesc(e.target.value)}
                        placeholder="Deskripsi grup (opsional)"
                        className="sso-input py-1.5 text-xs"
                        aria-label="Edit deskripsi grup"
                      />
                      <div className="flex items-center gap-2">
                        <button
                          type="button"
                          disabled={busyKey === `edit:${group.id}`}
                          onClick={() => handleSaveEdit(group.id)}
                          className="sso-btn-primary px-3 py-1.5 text-xs"
                        >
                          Simpan
                        </button>
                        <button
                          type="button"
                          onClick={() => setEditingGroupId(null)}
                          className="sso-btn-secondary px-3 py-1.5 text-xs"
                        >
                          Batal
                        </button>
                      </div>
                    </div>
                  ) : (
                    <div className="space-y-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <h2 className="text-base font-bold text-[var(--ink)]">
                          {group.name}
                        </h2>
                        <GroupTypeBadge groupType={group.groupType} />
                        <span className="rounded-md bg-[var(--surface-subtle)] px-2 py-0.5 font-mono text-[11px] text-[var(--ink-muted)]">
                          {group.slug}
                        </span>
                      </div>
                      {group.description ? (
                        <p className="text-xs text-[var(--ink-muted)]">
                          {group.description}
                        </p>
                      ) : null}
                    </div>
                  )}

                  {!isEditing ? (
                    <div className="flex shrink-0 items-center gap-1.5">
                      <button
                        type="button"
                        onClick={() => {
                          setEditingGroupId(group.id);
                          setEditName(group.name);
                          setEditDesc(group.description ?? "");
                        }}
                        aria-label={`Edit grup ${group.name}`}
                        className="inline-flex items-center gap-1 rounded-lg border border-[var(--border)] bg-[var(--surface)] px-2.5 py-1.5 text-xs font-medium text-[var(--ink)] hover:bg-[var(--surface-subtle)] cursor-pointer"
                      >
                        <Pencil className="h-3.5 w-3.5" aria-hidden="true" />
                        <span>Edit</span>
                      </button>
                      {canManageGroupApps ? (
                        <button
                          type="button"
                          disabled={busyKey === `delete:${group.id}`}
                          onClick={() => handleDeleteGroup(group)}
                          aria-label={`Hapus grup ${group.name}`}
                          className="inline-flex items-center gap-1 rounded-lg border border-[var(--danger-border)] bg-[var(--danger-soft)] px-2.5 py-1.5 text-xs font-medium text-[var(--danger-ink)] hover:opacity-90 disabled:opacity-50 cursor-pointer"
                        >
                          <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                          <span>Hapus</span>
                        </button>
                      ) : null}
                    </div>
                  ) : null}
                </div>

                <div className="grid divide-y divide-[var(--border)] lg:grid-cols-2 lg:divide-x lg:divide-y-0">
                  <div className="space-y-3 p-5">
                    <div className="flex items-center justify-between">
                      <h3 className="flex items-center gap-1.5 text-xs font-semibold tracking-wide text-[var(--ink-muted)] uppercase">
                        <UsersRound className="h-3.5 w-3.5" aria-hidden="true" />
                        <span>Anggota ({group.memberCount})</span>
                      </h3>
                    </div>

                    {group.members.length === 0 ? (
                      <p className="text-xs text-[var(--ink-subtle)]">
                        Belum ada anggota dalam grup ini.
                      </p>
                    ) : (
                      <ul className="space-y-1.5">
                        {group.members.map((m) => {
                          const canRemove =
                            isSuperAdmin || m.systemRole === "user";
                          return (
                            <li
                              key={m.userId}
                              className="flex items-center justify-between gap-2 rounded-lg border border-[var(--border)] bg-[var(--surface-subtle)] px-3 py-2"
                            >
                              <div className="min-w-0">
                                <p className="truncate text-xs font-semibold text-[var(--ink)]">
                                  {m.name}
                                </p>
                                <p className="truncate text-[11px] text-[var(--ink-muted)]">
                                  {m.email}
                                </p>
                              </div>
                              <div className="flex shrink-0 items-center gap-1.5">
                                <UserTypeBadge userType={m.userType} />
                                {m.systemRole !== "user" ? (
                                  <SystemRoleBadge role={m.systemRole} />
                                ) : null}
                                {canRemove ? (
                                  <button
                                    type="button"
                                    disabled={
                                      busyKey === `rm-member:${group.id}:${m.userId}`
                                    }
                                    onClick={() => handleRemoveMember(group, m.userId)}
                                    aria-label={`Keluarkan ${m.name} dari ${group.name}`}
                                    className="inline-flex h-6 w-6 items-center justify-center rounded-md text-[var(--ink-muted)] hover:bg-[var(--danger-soft)] hover:text-[var(--danger-ink)] cursor-pointer"
                                  >
                                    <X className="h-3.5 w-3.5" aria-hidden="true" />
                                  </button>
                                ) : null}
                              </div>
                            </li>
                          );
                        })}
                      </ul>
                    )}

                    {compatibleUsers.length > 0 ? (
                      <div className="flex items-center gap-2 pt-1">
                        <select
                          value={memberSelections[group.id] ?? ""}
                          onChange={(e) =>
                            setMemberSelections((prev) => ({
                              ...prev,
                              [group.id]: e.target.value,
                            }))
                          }
                          aria-label={`Tambah anggota ke ${group.name}`}
                          className="min-w-0 flex-1 rounded-lg border border-[var(--border)] bg-[var(--surface)] px-2.5 py-1.5 text-xs text-[var(--ink)]"
                        >
                          <option value="">Tambah anggota...</option>
                          {compatibleUsers.map((u) => (
                            <option key={u.id} value={u.id}>
                              {u.name} ({u.email})
                            </option>
                          ))}
                        </select>
                        <button
                          type="button"
                          disabled={
                            !memberSelections[group.id] ||
                            busyKey === `add-member:${group.id}`
                          }
                          onClick={() => handleAddMember(group)}
                          className="sso-btn-secondary shrink-0 px-3 py-1.5 text-xs"
                        >
                          {busyKey === `add-member:${group.id}` ? (
                            <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
                          ) : (
                            <Plus className="h-3.5 w-3.5" aria-hidden="true" />
                          )}
                          <span>Tambah</span>
                        </button>
                      </div>
                    ) : null}
                  </div>

                  <div className="space-y-3 p-5">
                    <h3 className="flex items-center gap-1.5 text-xs font-semibold tracking-wide text-[var(--ink-muted)] uppercase">
                      <AppWindow className="h-3.5 w-3.5" aria-hidden="true" />
                      <span>Aplikasi Terhubung ({group.assignedApps.length})</span>
                    </h3>

                    {!canManageGroupApps ? (
                      <p className="rounded-lg border border-[var(--amber-border)] bg-[var(--amber-soft)] px-3 py-2 text-[11px] leading-snug text-[var(--amber-ink)]">
                        Grup ini memiliki anggota Admin/Super Admin. Perubahan
                        akses aplikasi grup hanya dapat dilakukan oleh Super
                        Admin.
                      </p>
                    ) : null}

                    {group.assignedApps.length === 0 ? (
                      <p className="text-xs text-[var(--ink-subtle)]">
                        Belum ada aplikasi yang ditetapkan ke grup ini.
                      </p>
                    ) : (
                      <ul className="space-y-1.5">
                        {group.assignedApps.map((app) => (
                          <li
                            key={app.appId}
                            className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-[var(--border)] bg-[var(--surface-subtle)] px-3 py-2"
                          >
                            <div className="min-w-0">
                              <p className="truncate text-xs font-semibold text-[var(--ink)]">
                                {app.name}
                              </p>
                              <AudienceBadge audience={app.audience} />
                            </div>
                            <div className="flex items-center gap-1.5">
                              {canManageGroupApps ? (
                                <>
                                  <select
                                    disabled={
                                      busyKey === `app:${group.id}:${app.appId}`
                                    }
                                    value={app.role}
                                    onChange={(e) =>
                                      handleAssignApp(
                                        group,
                                        app.appId,
                                        e.target.value,
                                      )
                                    }
                                    aria-label={`Peran grup ${group.name} di ${app.name}`}
                                    className="rounded-lg border border-[var(--border)] bg-[var(--surface)] px-2 py-1 text-xs text-[var(--ink)]"
                                  >
                                    {app.availableRoles.map((role) => (
                                      <option key={role} value={role}>
                                        {role}
                                      </option>
                                    ))}
                                  </select>
                                  <button
                                    type="button"
                                    disabled={
                                      busyKey ===
                                      `rm-app:${group.id}:${app.appId}`
                                    }
                                    onClick={() =>
                                      handleRemoveApp(group, app.appId)
                                    }
                                    aria-label={`Cabut ${app.name} dari grup ${group.name}`}
                                    className="inline-flex h-6 w-6 items-center justify-center rounded-md text-[var(--ink-muted)] hover:bg-[var(--danger-soft)] hover:text-[var(--danger-ink)] cursor-pointer"
                                  >
                                    <X className="h-3.5 w-3.5" aria-hidden="true" />
                                  </button>
                                </>
                              ) : (
                                <span className="rounded-md border border-[var(--border)] bg-[var(--surface)] px-2 py-0.5 text-xs font-medium text-[var(--ink-muted)]">
                                  {app.role}
                                </span>
                              )}
                            </div>
                          </li>
                        ))}
                      </ul>
                    )}

                    {canManageGroupApps && compatibleApps.length > 0 ? (
                      <div className="flex flex-wrap items-center gap-2 pt-1">
                        <select
                          value={selectedAppDraft?.appId ?? ""}
                          onChange={(e) => {
                            const appId = e.target.value;
                            const chosen = compatibleApps.find(
                              (a) => a.id === appId,
                            );
                            setAppSelections((prev) => ({
                              ...prev,
                              [group.id]: {
                                appId,
                                role: chosen?.defaultRole ?? "",
                              },
                            }));
                          }}
                          aria-label={`Tetapkan aplikasi ke ${group.name}`}
                          className="min-w-[160px] flex-1 rounded-lg border border-[var(--border)] bg-[var(--surface)] px-2.5 py-1.5 text-xs text-[var(--ink)]"
                        >
                          <option value="">Tetapkan aplikasi...</option>
                          {compatibleApps.map((app) => (
                            <option key={app.id} value={app.id}>
                              {app.name}
                            </option>
                          ))}
                        </select>

                        {selectedAppObj ? (
                          <select
                            value={
                              selectedAppDraft?.role || selectedAppObj.defaultRole
                            }
                            onChange={(e) =>
                              setAppSelections((prev) => ({
                                ...prev,
                                [group.id]: {
                                  appId: selectedAppObj.id,
                                  role: e.target.value,
                                },
                              }))
                            }
                            aria-label={`Peran aplikasi untuk ${group.name}`}
                            className="rounded-lg border border-[var(--border)] bg-[var(--surface)] px-2.5 py-1.5 text-xs text-[var(--ink)]"
                          >
                            {selectedAppObj.availableRoles.map((role) => (
                              <option key={role} value={role}>
                                {role}
                              </option>
                            ))}
                          </select>
                        ) : null}

                        <button
                          type="button"
                          disabled={
                            !selectedAppObj ||
                            busyKey === `app:${group.id}:${selectedAppObj?.id}`
                          }
                          onClick={() => {
                            if (selectedAppObj) {
                              handleAssignApp(
                                group,
                                selectedAppObj.id,
                                selectedAppDraft?.role ||
                                  selectedAppObj.defaultRole,
                              );
                            }
                          }}
                          className="sso-btn-secondary shrink-0 px-3 py-1.5 text-xs"
                        >
                          <Plus className="h-3.5 w-3.5" aria-hidden="true" />
                          <span>Tambah</span>
                        </button>
                      </div>
                    ) : null}
                  </div>
                </div>
              </section>
            );
          })}
        </div>
      )}

      {modalOpen ? (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4 backdrop-blur-[2px]"
          role="dialog"
          aria-modal="true"
          aria-labelledby="create-group-title"
        >
          <div className="editorial-card w-full max-w-lg rounded-2xl">
            <div className="flex items-center justify-between border-b border-[var(--border)] px-6 py-4">
              <h2
                id="create-group-title"
                className="text-lg font-bold text-[var(--ink)]"
              >
                Buat Grup Baru
              </h2>
              <button
                type="button"
                onClick={() => setModalOpen(false)}
                aria-label="Tutup dialog"
                className="inline-flex h-8 w-8 items-center justify-center rounded-lg border border-[var(--border)] text-[var(--ink-muted)] hover:bg-[var(--surface-subtle)] cursor-pointer"
              >
                <X className="h-4 w-4" aria-hidden="true" />
              </button>
            </div>

            <form onSubmit={handleCreateGroup} className="space-y-4 p-6">
              {modalError ? (
                <AdminBanner tone="error" message={modalError} />
              ) : null}

              <div className="space-y-1.5">
                <label
                  htmlFor="group-name"
                  className="block text-xs font-semibold text-[var(--ink)]"
                >
                  Nama Grup
                </label>
                <input
                  id="group-name"
                  type="text"
                  required
                  maxLength={80}
                  value={name}
                  onChange={(e) => {
                    setName(e.target.value);
                    if (!slugTouched) {
                      setSlug(slugify(e.target.value));
                    }
                  }}
                  placeholder="cth. Tim Keuangan"
                  className="sso-input text-sm"
                />
              </div>

              <div className="space-y-1.5">
                <label
                  htmlFor="group-slug"
                  className="block text-xs font-semibold text-[var(--ink)]"
                >
                  Slug (Identifier Klaim OIDC)
                </label>
                <input
                  id="group-slug"
                  type="text"
                  required
                  maxLength={64}
                  value={slug}
                  onChange={(e) => {
                    setSlugTouched(true);
                    setSlug(e.target.value.toLowerCase());
                  }}
                  placeholder="tim-keuangan"
                  className="sso-input font-mono text-sm"
                />
              </div>

              <div className="space-y-1.5">
                <label
                  htmlFor="group-type"
                  className="block text-xs font-semibold text-[var(--ink)]"
                >
                  Tipe Grup
                </label>
                <select
                  id="group-type"
                  value={groupType}
                  onChange={(e) =>
                    setGroupType(e.target.value as "internal" | "external")
                  }
                  className="sso-input text-sm"
                >
                  <option value="internal">Internal (Khusus tim internal)</option>
                  <option value="external">Eksternal (Mitra / klien)</option>
                </select>
                <p className="text-[11px] text-[var(--ink-muted)]">
                  Tipe grup menentukan pengguna dan aplikasi yang diizinkan.
                </p>
              </div>

              <div className="space-y-1.5">
                <label
                  htmlFor="group-description"
                  className="block text-xs font-semibold text-[var(--ink)]"
                >
                  Deskripsi (Opsional)
                </label>
                <input
                  id="group-description"
                  type="text"
                  maxLength={300}
                  value={description}
                  onChange={(e) => setDescription(e.target.value)}
                  placeholder="Fungsi atau cakupan akses grup"
                  className="sso-input text-sm"
                />
              </div>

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
                  disabled={creating}
                  className="sso-btn-primary text-sm"
                >
                  {creating ? (
                    <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
                  ) : (
                    <Plus className="h-4 w-4" aria-hidden="true" />
                  )}
                  <span>Buat Grup</span>
                </button>
              </div>
            </form>
          </div>
        </div>
      ) : null}
    </div>
  );
}
