"use client";

import { useState } from "react";
import {
  AlertCircle,
  AlertTriangle,
  Check,
  CheckCircle2,
  Copy,
} from "lucide-react";

export type AdminBannerTone = "success" | "warning" | "error";

export function AdminBanner({
  tone,
  message,
}: {
  tone: AdminBannerTone;
  message: string;
}) {
  const styles =
    tone === "error"
      ? "border-[var(--danger-border)] bg-[var(--danger-soft)] text-[var(--danger-ink)]"
      : tone === "warning"
        ? "border-[var(--amber-border)] bg-[var(--amber-soft)] text-[var(--amber-ink)]"
        : "border-[var(--accent-border)] bg-[var(--accent-soft)] text-[var(--accent)]";

  return (
    <div
      role={tone === "error" ? "alert" : "status"}
      className={`flex items-start gap-2.5 rounded-xl border px-3.5 py-2.5 text-xs leading-relaxed ${styles}`}
    >
      {tone === "error" ? (
        <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
      ) : tone === "warning" ? (
        <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
      ) : (
        <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
      )}
      <span>{message}</span>
    </div>
  );
}

export function CopyableLinkBox({
  label,
  url,
  hint,
}: {
  label: string;
  url: string;
  hint?: string;
}) {
  const [copied, setCopied] = useState(false);

  async function handleCopy() {
    try {
      await navigator.clipboard.writeText(url);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 2000);
    } catch {
      setCopied(false);
    }
  }

  return (
    <div className="space-y-1.5 rounded-xl border border-[var(--border)] bg-[var(--surface-subtle)] p-3">
      <div className="flex items-center justify-between gap-2">
        <span className="text-xs font-semibold text-[var(--ink)]">{label}</span>
        <button
          type="button"
          onClick={handleCopy}
          className="inline-flex items-center gap-1.5 rounded-lg border border-[var(--border)] bg-[var(--surface)] px-2.5 py-1 text-xs font-medium text-[var(--ink)] transition-colors hover:bg-[var(--surface-elevated)] cursor-pointer"
        >
          {copied ? (
            <>
              <Check className="h-3.5 w-3.5 text-[var(--accent)]" aria-hidden="true" />
              <span>Disalin</span>
            </>
          ) : (
            <>
              <Copy className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Salin Tautan</span>
            </>
          )}
        </button>
      </div>
      <input
        type="text"
        readOnly
        value={url}
        onFocus={(e) => e.currentTarget.select()}
        aria-label={label}
        className="w-full rounded-lg border border-[var(--border)] bg-[var(--surface)] px-2.5 py-1.5 font-mono text-xs text-[var(--ink)]"
      />
      {hint ? (
        <p className="text-[11px] leading-snug text-[var(--ink-muted)]">{hint}</p>
      ) : null}
    </div>
  );
}

export function UserTypeBadge({
  userType,
}: {
  userType: "internal" | "external";
}) {
  const isExternal = userType === "external";
  return (
    <span
      className={`inline-flex items-center rounded-full border px-2 py-0.5 text-[11px] font-semibold ${
        isExternal
          ? "border-[var(--amber-border)] bg-[var(--amber-soft)] text-[var(--amber-ink)]"
          : "border-[var(--accent-border)] bg-[var(--accent-soft)] text-[var(--accent)]"
      }`}
    >
      {isExternal ? "Eksternal" : "Internal"}
    </span>
  );
}

export function SystemRoleBadge({
  role,
}: {
  role: "super_admin" | "admin" | "user";
}) {
  const label =
    role === "super_admin"
      ? "Super Admin"
      : role === "admin"
        ? "Admin"
        : "Pengguna";

  const style =
    role === "super_admin"
      ? "border-[var(--accent-border)] bg-[var(--accent-soft)] text-[var(--accent)]"
      : role === "admin"
        ? "border-[var(--border-strong)] bg-[var(--surface-subtle)] text-[var(--ink)]"
        : "border-[var(--border)] bg-[var(--surface)] text-[var(--ink-muted)]";

  return (
    <span
      className={`inline-flex items-center rounded-full border px-2 py-0.5 text-[11px] font-medium ${style}`}
    >
      {label}
    </span>
  );
}

export function UserStatusBadge({
  status,
}: {
  status: "invited" | "active" | "suspended";
}) {
  const meta =
    status === "active"
      ? {
          label: "Aktif",
          cls: "border-[var(--accent-border)] bg-[var(--accent-soft)] text-[var(--accent)]",
        }
      : status === "suspended"
        ? {
            label: "Ditangguhkan",
            cls: "border-[var(--danger-border)] bg-[var(--danger-soft)] text-[var(--danger-ink)]",
          }
        : {
            label: "Diundang",
            cls: "border-[var(--amber-border)] bg-[var(--amber-soft)] text-[var(--amber-ink)]",
          };

  return (
    <span
      className={`inline-flex items-center rounded-full border px-2 py-0.5 text-[11px] font-semibold ${meta.cls}`}
    >
      {meta.label}
    </span>
  );
}

export function GroupTypeBadge({
  groupType,
}: {
  groupType: "internal" | "external";
}) {
  const isExternal = groupType === "external";
  return (
    <span
      className={`inline-flex items-center rounded-full border px-2 py-0.5 text-[11px] font-semibold ${
        isExternal
          ? "border-[var(--amber-border)] bg-[var(--amber-soft)] text-[var(--amber-ink)]"
          : "border-[var(--accent-border)] bg-[var(--accent-soft)] text-[var(--accent)]"
      }`}
    >
      {isExternal ? "Grup Eksternal" : "Grup Internal"}
    </span>
  );
}

export function AudienceBadge({
  audience,
}: {
  audience: "internal_only" | "external_allowed";
}) {
  const isInternal = audience === "internal_only";
  return (
    <span
      className={`inline-flex items-center rounded-full border px-2 py-0.5 text-[10px] font-semibold ${
        isInternal
          ? "border-[var(--border-strong)] bg-[var(--surface-subtle)] text-[var(--ink-muted)]"
          : "border-[var(--amber-border)] bg-[var(--amber-soft)] text-[var(--amber-ink)]"
      }`}
    >
      {isInternal ? "Khusus Internal" : "Boleh Eksternal"}
    </span>
  );
}

export function InviteStatusBadge({
  status,
}: {
  status: "pending" | "accepted" | "expired" | "revoked";
}) {
  const meta =
    status === "accepted"
      ? {
          label: "Diterima",
          cls: "border-[var(--accent-border)] bg-[var(--accent-soft)] text-[var(--accent)]",
        }
      : status === "pending"
        ? {
            label: "Menunggu",
            cls: "border-[var(--amber-border)] bg-[var(--amber-soft)] text-[var(--amber-ink)]",
          }
        : status === "revoked"
          ? {
              label: "Dicabut",
              cls: "border-[var(--danger-border)] bg-[var(--danger-soft)] text-[var(--danger-ink)]",
            }
          : {
              label: "Kedaluwarsa",
              cls: "border-[var(--border-strong)] bg-[var(--surface-subtle)] text-[var(--ink-muted)]",
            };

  return (
    <span
      className={`inline-flex items-center rounded-full border px-2 py-0.5 text-[11px] font-semibold ${meta.cls}`}
    >
      {meta.label}
    </span>
  );
}
