"use client";

import { useRouter } from "next/navigation";
import { useState, type FormEvent } from "react";
import QRCode from "qrcode";
import {
  AlertCircle,
  Check,
  CheckCircle2,
  Copy,
  Download,
  Eye,
  EyeOff,
  Fingerprint,
  KeyRound,
  Laptop,
  Loader2,
  LogOut,
  Pencil,
  Plus,
  RefreshCw,
  ShieldCheck,
  Smartphone,
  Trash2,
  Unlink,
  Users,
} from "lucide-react";
import { TotpCodeInput } from "@/components/auth/totp-code-input";
import { authClient } from "@/lib/auth/client";
import { formatDateTimeId, formatUserAgentSummary } from "@/lib/portal/url";

export interface SecurityPasskeyItem {
  id: string;
  name: string | null;
  deviceType: string;
  backedUp: boolean;
  createdAt: string | null;
}

export interface SecuritySessionItem {
  id: string;
  ipAddress: string | null;
  userAgent: string | null;
  createdAt: string;
  updatedAt: string;
  expiresAt: string;
  authMethod: string | null;
  mfaVerifiedAt: string | null;
  isCurrent: boolean;
}

export interface SecurityGroupItem {
  id: string;
  name: string;
  slug: string;
}

export interface SecurityConsoleProps {
  brandName: string;
  minPasswordLength: number;
  maxPasswordLength: number;
  passkeyEnabled?: boolean;
  googleEnabled?: boolean;
  user: {
    id: string;
    name: string;
    email: string;
    userType: "internal" | "external";
    systemRole: "super_admin" | "admin" | "user";
  };
  groups: SecurityGroupItem[];
  hasPasswordAccount: boolean;
  googleAccount: {
    id: string;
    createdAt: string | null;
  } | null;
  initialPasskeys: SecurityPasskeyItem[];
  initialSessions: SecuritySessionItem[];
}

type BannerTone = "success" | "error";

function StatusBanner({
  tone,
  message,
}: {
  tone: BannerTone;
  message: string;
}) {
  const isError = tone === "error";
  return (
    <div
      role={isError ? "alert" : "status"}
      className={`flex items-start gap-2.5 rounded-xl border px-3.5 py-2.5 text-xs leading-relaxed ${
        isError
          ? "border-[var(--danger-border)] bg-[var(--danger-soft)] text-[var(--danger-ink)]"
          : "border-[var(--accent-border)] bg-[var(--accent-soft)] text-[var(--accent)]"
      }`}
    >
      {isError ? (
        <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
      ) : (
        <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
      )}
      <span>{message}</span>
    </div>
  );
}

function authMethodLabel(method: string | null): string {
  switch (method) {
    case "passkey":
      return "Passkey";
    case "backup_code":
      return "Kode Pemulihan";
    case "totp":
      return "Authenticator";
    default:
      return "Terverifikasi";
  }
}

const SESSION_NOT_FRESH_MESSAGE =
  "Masuk ulang diperlukan untuk aksi keamanan ini. Silakan keluar lalu masuk kembali, lalu ulangi.";

function isSessionNotFreshError(
  error: { status?: number; code?: string; message?: string } | null | undefined,
): boolean {
  if (!error) {
    return false;
  }
  return (
    error.code === "SESSION_NOT_FRESH" ||
    (error.status === 403 && /fresh/i.test(error.message ?? ""))
  );
}

export function SecurityConsole({
  brandName,
  minPasswordLength,
  maxPasswordLength,
  passkeyEnabled = false,
  googleEnabled = false,
  user,
  groups,
  hasPasswordAccount,
  googleAccount: initialGoogleAccount,
  initialPasskeys,
  initialSessions,
}: SecurityConsoleProps) {
  const router = useRouter();

  // Password change state
  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [revokeOthersOnPasswordChange, setRevokeOthersOnPasswordChange] =
    useState(true);
  const [showPasswords, setShowPasswords] = useState(false);
  const [passwordLoading, setPasswordLoading] = useState(false);
  const [passwordNotice, setPasswordNotice] = useState<{
    tone: BannerTone;
    message: string;
  } | null>(null);

  // Backup codes state
  const [backupPassword, setBackupPassword] = useState("");
  const [backupCodes, setBackupCodes] = useState<string[] | null>(null);
  const [backupLoading, setBackupLoading] = useState(false);
  const [copiedCodes, setCopiedCodes] = useState(false);
  const [backupNotice, setBackupNotice] = useState<{
    tone: BannerTone;
    message: string;
  } | null>(null);

  // 2FA rotation state
  const [rotateStep, setRotateStep] = useState<"idle" | "start" | "verify" | "done">("idle");
  const [rotateAuthMode, setRotateAuthMode] = useState<"password" | "totp">(
    hasPasswordAccount ? "password" : "totp",
  );
  const [rotatePassword, setRotatePassword] = useState("");
  const [rotateOldTotp, setRotateOldTotp] = useState("");
  const [rotateQrUrl, setRotateQrUrl] = useState("");
  const [rotateManualSecret, setRotateManualSecret] = useState("");
  const [rotateNewTotp, setRotateNewTotp] = useState("");
  const [rotateBackupCodes, setRotateBackupCodes] = useState<string[]>([]);
  const [copiedRotateSecret, setCopiedRotateSecret] = useState(false);
  const [rotateLoading, setRotateLoading] = useState(false);
  const [rotateNotice, setRotateNotice] = useState<{
    tone: BannerTone;
    message: string;
  } | null>(null);

  // Passkeys state
  const [passkeys, setPasskeys] = useState<SecurityPasskeyItem[]>(initialPasskeys);
  const [newPasskeyName, setNewPasskeyName] = useState("");
  const [passkeyLoading, setPasskeyLoading] = useState(false);
  const [editingPasskeyId, setEditingPasskeyId] = useState<string | null>(null);
  const [editingPasskeyName, setEditingPasskeyName] = useState("");
  const [passkeyNotice, setPasskeyNotice] = useState<{
    tone: BannerTone;
    message: string;
  } | null>(null);

  // Google account state
  const [googleAccount, setGoogleAccount] = useState(initialGoogleAccount);
  const [googleLoading, setGoogleLoading] = useState(false);
  const [googleNotice, setGoogleNotice] = useState<{
    tone: BannerTone;
    message: string;
  } | null>(null);

  // Sessions state
  const [sessions, setSessions] = useState<SecuritySessionItem[]>(initialSessions);
  const [sessionsLoading, setSessionsLoading] = useState(false);
  const [revokingId, setRevokingId] = useState<string | null>(null);
  const [confirmSignOutAll, setConfirmSignOutAll] = useState(false);
  const [sessionsNotice, setSessionsNotice] = useState<{
    tone: BannerTone;
    message: string;
  } | null>(null);

  const isExternal = user.userType === "external";
  const otherSessionCount = sessions.filter((s) => !s.isCurrent).length;

  async function refreshSessions(): Promise<boolean> {
    try {
      const res = await fetch("/api/account/sessions", { cache: "no-store" });
      if (!res.ok) {
        return false;
      }
      const data = (await res.json()) as { sessions?: SecuritySessionItem[] };
      if (!Array.isArray(data.sessions)) {
        return false;
      }
      setSessions(data.sessions);
      return true;
    } catch {
      return false;
    }
  }

  async function handlePasswordSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setPasswordNotice(null);

    if (newPassword.length < minPasswordLength) {
      setPasswordNotice({
        tone: "error",
        message: `Kata sandi baru minimal ${minPasswordLength} karakter.`,
      });
      return;
    }
    if (newPassword.length > maxPasswordLength) {
      setPasswordNotice({
        tone: "error",
        message: `Kata sandi baru maksimal ${maxPasswordLength} karakter.`,
      });
      return;
    }
    if (newPassword !== confirmPassword) {
      setPasswordNotice({
        tone: "error",
        message: "Konfirmasi kata sandi baru tidak cocok.",
      });
      return;
    }

    setPasswordLoading(true);
    try {
      // Keep Better Auth from rotating the current session without OAuth token cleanup;
      // revoke other sessions & their OAuth tokens via DELETE /api/account/sessions.
      const result = await authClient.changePassword({
        currentPassword,
        newPassword,
        revokeOtherSessions: false,
      });

      if (result.error) {
        setPasswordNotice({
          tone: "error",
          message:
            "Kata sandi saat ini salah atau gagal diperbarui. Silakan periksa kembali.",
        });
        return;
      }

      setCurrentPassword("");
      setNewPassword("");
      setConfirmPassword("");

      if (revokeOthersOnPasswordChange) {
        const revokeRes = await fetch("/api/account/sessions", {
          method: "DELETE",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ revokeOthers: true }),
        });
        if (!revokeRes.ok) {
          setPasswordNotice({
            tone: "error",
            message:
              "Kata sandi berhasil diperbarui, tetapi sesi perangkat lain gagal dicabut. Cabut manual melalui bagian Sesi Aktif di bawah.",
          });
          return;
        }
        const refreshed = await refreshSessions();
        setPasswordNotice({
          tone: "success",
          message: refreshed
            ? "Kata sandi berhasil diperbarui dan sesi perangkat lain telah dicabut."
            : "Kata sandi berhasil diperbarui dan sesi perangkat lain telah dicabut. Muat ulang halaman untuk memperbarui daftar sesi.",
        });
      } else {
        setPasswordNotice({
          tone: "success",
          message: "Kata sandi berhasil diperbarui.",
        });
      }
    } catch {
      setPasswordNotice({
        tone: "error",
        message: "Terjadi kesalahan saat mengubah kata sandi.",
      });
    } finally {
      setPasswordLoading(false);
    }
  }

  async function handleViewBackupCodes() {
    if (!backupPassword) {
      setBackupNotice({
        tone: "error",
        message: "Masukkan kata sandi saat ini untuk melihat kode pemulihan.",
      });
      return;
    }

    setBackupNotice(null);
    setBackupLoading(true);
    try {
      const res = await fetch("/api/account/backup-codes", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ password: backupPassword }),
      });
      const json = (await res.json()) as { backupCodes?: string[]; error?: string };
      if (!res.ok || !Array.isArray(json.backupCodes)) {
        setBackupNotice({
          tone: "error",
          message: json.error ?? "Gagal menampilkan kode pemulihan.",
        });
        return;
      }
      setBackupCodes(json.backupCodes);
      setBackupNotice({
        tone: "success",
        message: `Menampilkan ${json.backupCodes.length} kode pemulihan tersisa.`,
      });
    } catch {
      setBackupNotice({
        tone: "error",
        message: "Gagal terhubung ke server untuk memuat kode pemulihan.",
      });
    } finally {
      setBackupLoading(false);
    }
  }

  async function handleRegenerateBackupCodes() {
    if (!backupPassword) {
      setBackupNotice({
        tone: "error",
        message: "Masukkan kata sandi saat ini untuk membuat ulang 10 kode pemulihan.",
      });
      return;
    }

    setBackupNotice(null);
    setBackupLoading(true);
    try {
      const result = await authClient.twoFactor.generateBackupCodes({
        password: backupPassword,
      });
      if (result.error || !result.data || !Array.isArray(result.data.backupCodes)) {
        setBackupNotice({
          tone: "error",
          message:
            "Kata sandi tidak cocok atau gagal membuat ulang kode pemulihan.",
        });
        return;
      }
      setBackupCodes(result.data.backupCodes);
      setBackupPassword("");
      setBackupNotice({
        tone: "success",
        message:
          "10 kode pemulihan baru telah dibuat. Kode lama tidak berlaku lagi — segera simpan.",
      });
    } catch {
      setBackupNotice({
        tone: "error",
        message: "Terjadi kesalahan saat membuat ulang kode pemulihan.",
      });
    } finally {
      setBackupLoading(false);
    }
  }

  function downloadCodes(codes: string[], suffix = "") {
    const content = [
      `${brandName} - Kode Pemulihan 2FA`,
      `Akun: ${user.email}`,
      `Diunduh: ${new Date().toISOString()}`,
      "",
      "Setiap kode hanya berlaku satu kali jika perangkat Authenticator Anda tidak tersedia.",
      "",
      ...codes.map((code, idx) => `${String(idx + 1).padStart(2, "0")}. ${code}`),
      "",
    ].join("\n");

    const blob = new Blob([content], { type: "text/plain;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = `aegis-backup-codes${suffix}.txt`;
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
    URL.revokeObjectURL(url);
  }

  async function copyCodes(codes: string[]) {
    try {
      await navigator.clipboard.writeText(codes.join("\n"));
      setCopiedCodes(true);
      window.setTimeout(() => setCopiedCodes(false), 2000);
    } catch {
      setBackupNotice({
        tone: "error",
        message: "Gagal menyalin ke clipboard. Salin secara manual.",
      });
    }
  }

  async function handleRotateStart(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setRotateNotice(null);

    if (rotateAuthMode === "password" && !rotatePassword) {
      setRotateNotice({ tone: "error", message: "Masukkan kata sandi saat ini." });
      return;
    }
    if (rotateAuthMode === "totp" && rotateOldTotp.length !== 6) {
      setRotateNotice({
        tone: "error",
        message: "Masukkan 6 digit kode dari Authenticator lama.",
      });
      return;
    }

    setRotateLoading(true);
    try {
      const res = await fetch("/api/account/rotate-2fa", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(
          rotateAuthMode === "password"
            ? { action: "start", currentPassword: rotatePassword }
            : { action: "start", currentTotpCode: rotateOldTotp },
        ),
      });
      const json = (await res.json()) as {
        totpURI?: string;
        manualSecret?: string;
        error?: string;
      };
      if (!res.ok || !json.totpURI || !json.manualSecret) {
        setRotateNotice({
          tone: "error",
          message: json.error ?? "Gagal memulai rotasi Authenticator.",
        });
        return;
      }

      const qr = await QRCode.toDataURL(json.totpURI, {
        width: 200,
        margin: 1,
        color: { dark: "#111827", light: "#FFFFFF" },
      });
      setRotateQrUrl(qr);
      setRotateManualSecret(json.manualSecret);
      setRotatePassword("");
      setRotateOldTotp("");
      setRotateNewTotp("");
      setRotateStep("verify");
    } catch {
      setRotateNotice({
        tone: "error",
        message: "Terjadi kesalahan saat menyiapkan kode QR baru.",
      });
    } finally {
      setRotateLoading(false);
    }
  }

  async function handleRotateConfirm(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setRotateNotice(null);
    if (rotateNewTotp.length !== 6) {
      setRotateNotice({
        tone: "error",
        message: "Masukkan 6 digit kode dari Authenticator baru.",
      });
      return;
    }

    setRotateLoading(true);
    try {
      const res = await fetch("/api/account/rotate-2fa", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ action: "confirm", code: rotateNewTotp }),
      });
      const json = (await res.json()) as { backupCodes?: string[]; error?: string };
      if (!res.ok || !Array.isArray(json.backupCodes)) {
        setRotateNotice({
          tone: "error",
          message: json.error ?? "Kode verifikasi belum cocok.",
        });
        return;
      }

      setRotateBackupCodes(json.backupCodes);
      setBackupCodes(json.backupCodes);
      setRotateQrUrl("");
      setRotateManualSecret("");
      setRotateNewTotp("");
      setRotateStep("done");
      setRotateNotice({
        tone: "success",
        message:
          "Perangkat Authenticator berhasil diperbarui beserta 10 kode pemulihan baru.",
      });
    } catch {
      setRotateNotice({
        tone: "error",
        message: "Gagal menyelesaikan rotasi Authenticator.",
      });
    } finally {
      setRotateLoading(false);
    }
  }

  async function reloadPasskeys() {
    const res = await fetch("/api/auth/passkey/list-user-passkeys", {
      cache: "no-store",
    });
    if (!res.ok) {
      return;
    }
    const list = (await res.json()) as SecurityPasskeyItem[];
    if (Array.isArray(list)) {
      setPasskeys(
        list.map((pk) => ({
          id: pk.id,
          name: pk.name ?? null,
          deviceType: pk.deviceType,
          backedUp: Boolean(pk.backedUp),
          createdAt: pk.createdAt ? String(pk.createdAt) : null,
        })),
      );
    }
  }

  async function handleAddPasskey(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setPasskeyNotice(null);
    setPasskeyLoading(true);
    try {
      const result = await authClient.passkey.addPasskey({
        name: newPasskeyName.trim() || undefined,
      });
      if (result.error) {
        setPasskeyNotice({
          tone: "error",
          message: isSessionNotFreshError(result.error)
            ? SESSION_NOT_FRESH_MESSAGE
            : "Pendaftaran Passkey dibatalkan atau gagal. Pastikan perangkat mendukung biometrik / kunci keamanan.",
        });
        return;
      }
      setNewPasskeyName("");
      await reloadPasskeys();
      setPasskeyNotice({
        tone: "success",
        message: "Passkey baru berhasil ditambahkan ke akun Anda.",
      });
    } catch {
      setPasskeyNotice({
        tone: "error",
        message: "Gagal menambahkan Passkey saat ini.",
      });
    } finally {
      setPasskeyLoading(false);
    }
  }

  async function handleRenamePasskey(id: string) {
    const trimmed = editingPasskeyName.trim();
    if (!trimmed) {
      setPasskeyNotice({ tone: "error", message: "Nama Passkey tidak boleh kosong." });
      return;
    }
    setPasskeyNotice(null);
    setPasskeyLoading(true);
    try {
      const res = await fetch("/api/auth/passkey/update-passkey", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ id, name: trimmed }),
      });
      if (!res.ok) {
        const errJson = (await res.json().catch(() => ({}))) as {
          code?: string;
          message?: string;
        };
        setPasskeyNotice({
          tone: "error",
          message: isSessionNotFreshError({
            status: res.status,
            code: errJson.code,
            message: errJson.message,
          })
            ? SESSION_NOT_FRESH_MESSAGE
            : "Gagal mengubah nama Passkey.",
        });
        return;
      }
      setEditingPasskeyId(null);
      setEditingPasskeyName("");
      await reloadPasskeys();
      setPasskeyNotice({ tone: "success", message: "Nama Passkey diperbarui." });
    } catch {
      setPasskeyNotice({ tone: "error", message: "Gagal mengubah nama Passkey." });
    } finally {
      setPasskeyLoading(false);
    }
  }

  async function handleDeletePasskey(id: string) {
    setPasskeyNotice(null);
    setPasskeyLoading(true);
    try {
      const res = await fetch("/api/auth/passkey/delete-passkey", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ id }),
      });
      if (!res.ok) {
        const errJson = (await res.json().catch(() => ({}))) as {
          code?: string;
          message?: string;
        };
        setPasskeyNotice({
          tone: "error",
          message: isSessionNotFreshError({
            status: res.status,
            code: errJson.code,
            message: errJson.message,
          })
            ? SESSION_NOT_FRESH_MESSAGE
            : "Gagal menghapus Passkey.",
        });
        return;
      }
      setPasskeys((prev) => prev.filter((item) => item.id !== id));
      setPasskeyNotice({ tone: "success", message: "Passkey berhasil dihapus." });
    } catch {
      setPasskeyNotice({ tone: "error", message: "Gagal menghapus Passkey." });
    } finally {
      setPasskeyLoading(false);
    }
  }

  async function handleUnlinkGoogle() {
    if (!googleAccount) {
      return;
    }
    setGoogleNotice(null);
    setGoogleLoading(true);
    try {
      const result = await authClient.unlinkAccount({
        accountId: googleAccount.id,
      });
      if (result.error) {
        setGoogleNotice({
          tone: "error",
          message: isSessionNotFreshError(result.error)
            ? SESSION_NOT_FRESH_MESSAGE
            : "Tidak dapat memutuskan tautan Google saat ini. Coba masuk ulang lalu ulangi.",
        });
        return;
      }
      setGoogleAccount(null);
      setGoogleNotice({
        tone: "success",
        message: "Tautan Google Backup telah diputuskan dari akun ini.",
      });
    } catch {
      setGoogleNotice({
        tone: "error",
        message: "Gagal memutuskan tautan Google Backup.",
      });
    } finally {
      setGoogleLoading(false);
    }
  }

  async function handleRevokeSession(sessionId: string) {
    setSessionsNotice(null);
    setRevokingId(sessionId);
    try {
      const res = await fetch("/api/account/sessions", {
        method: "DELETE",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ sessionId }),
      });
      const json = (await res.json()) as { error?: string };
      if (!res.ok) {
        setSessionsNotice({
          tone: "error",
          message: json.error ?? "Gagal mencabut sesi.",
        });
        return;
      }
      setSessions((prev) => prev.filter((item) => item.id !== sessionId));
      setSessionsNotice({
        tone: "success",
        message: "Sesi perangkat berhasil dicabut.",
      });
    } catch {
      setSessionsNotice({ tone: "error", message: "Gagal mencabut sesi." });
    } finally {
      setRevokingId(null);
    }
  }

  async function handleRevokeOtherSessions() {
    setSessionsNotice(null);
    setSessionsLoading(true);
    try {
      const res = await fetch("/api/account/sessions", {
        method: "DELETE",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ revokeOthers: true }),
      });
      const json = (await res.json()) as { revokedCount?: number; error?: string };
      if (!res.ok) {
        setSessionsNotice({
          tone: "error",
          message: json.error ?? "Gagal mengeluarkan sesi perangkat lain.",
        });
        return;
      }
      await refreshSessions();
      setSessionsNotice({
        tone: "success",
        message: `${json.revokedCount ?? 0} sesi perangkat lain berhasil diakhiri.`,
      });
    } catch {
      setSessionsNotice({
        tone: "error",
        message: "Gagal mengeluarkan sesi perangkat lain.",
      });
    } finally {
      setSessionsLoading(false);
    }
  }

  async function handleSignOutAll() {
    setSessionsNotice(null);
    setSessionsLoading(true);
    try {
      const res = await fetch("/api/account/sign-out-all", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
      });
      if (!res.ok) {
        const json = (await res.json()) as { error?: string };
        setSessionsNotice({
          tone: "error",
          message: json.error ?? "Gagal mengeluarkan semua sesi.",
        });
        setSessionsLoading(false);
        return;
      }
      router.push("/login");
      router.refresh();
    } catch {
      setSessionsNotice({
        tone: "error",
        message: "Gagal mengeluarkan semua sesi.",
      });
      setSessionsLoading(false);
    }
  }

  return (
    <div className="space-y-6">
      {/* 1. Profile Summary & Groups */}
      <section className="editorial-card rounded-2xl p-6 sm:p-7">
        <div className="flex flex-col gap-5 sm:flex-row sm:items-start sm:justify-between">
          <div className="space-y-2">
            <div className="flex flex-wrap items-center gap-2">
              <span
                className={`inline-flex items-center rounded-full border px-2.5 py-0.5 text-[11px] font-semibold ${
                  isExternal
                    ? "border-[var(--amber-border)] bg-[var(--amber-soft)] text-[var(--amber-ink)]"
                    : "border-[var(--accent-border)] bg-[var(--accent-soft)] text-[var(--accent)]"
                }`}
              >
                {isExternal ? "Mitra Eksternal" : "Tim Internal"}
              </span>
              {user.systemRole === "super_admin" ? (
                <span className="inline-flex items-center rounded-full border border-[var(--border)] bg-[var(--surface-subtle)] px-2.5 py-0.5 text-[11px] font-semibold text-[var(--ink)]">
                  Super Admin
                </span>
              ) : user.systemRole === "admin" ? (
                <span className="inline-flex items-center rounded-full border border-[var(--border)] bg-[var(--surface-subtle)] px-2.5 py-0.5 text-[11px] font-semibold text-[var(--ink)]">
                  Admin
                </span>
              ) : null}
            </div>
            <h2 className="text-xl font-bold tracking-tight text-[var(--ink)]">
              {user.name}
            </h2>
            <p className="font-mono text-xs text-[var(--ink-muted)]">{user.email}</p>
          </div>

          <div className="space-y-2 sm:max-w-sm sm:text-right">
            <p className="inline-flex items-center gap-1.5 text-xs font-semibold text-[var(--ink-muted)] sm:justify-end">
              <Users className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Grup Terdaftar</span>
            </p>
            {groups.length > 0 ? (
              <div className="flex flex-wrap gap-1.5 sm:justify-end">
                {groups.map((group) => (
                  <span
                    key={group.id}
                    className="rounded-md border border-[var(--border)] bg-[var(--surface-subtle)] px-2.5 py-1 text-xs font-medium text-[var(--ink)]"
                  >
                    {group.name}
                  </span>
                ))}
              </div>
            ) : (
              <p className="text-xs text-[var(--ink-subtle)]">
                Belum tergabung dalam grup mana pun.
              </p>
            )}
          </div>
        </div>
      </section>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        {/* 2. Mandatory Authenticator App (2FA) */}
        <section className="editorial-card flex flex-col gap-5 rounded-2xl p-6">
          <div className="flex items-start justify-between gap-3">
            <div className="space-y-1">
              <div className="flex items-center gap-2">
                <ShieldCheck
                  className="h-5 w-5 text-[var(--accent)]"
                  aria-hidden="true"
                />
                <h2 className="text-base font-bold tracking-tight text-[var(--ink)]">
                  Authenticator App (2FA)
                </h2>
              </div>
              <p className="text-xs leading-relaxed text-[var(--ink-muted)]">
                Verifikasi dua langkah wajib aktif untuk seluruh akun dan tidak
                dapat dimatikan. Jika ponsel hilang, hubungi admin untuk reset
                darurat.
              </p>
            </div>
            <span className="inline-flex shrink-0 items-center rounded-full border border-[var(--accent-border)] bg-[var(--accent-soft)] px-2.5 py-1 text-[11px] font-semibold text-[var(--accent)]">
              Selalu Aktif
            </span>
          </div>

          <div className="space-y-3 rounded-xl border border-[var(--border)] bg-[var(--surface-subtle)] p-4">
            <div className="flex items-center justify-between gap-2">
              <p className="text-xs font-semibold text-[var(--ink)]">
                Kode Pemulihan Cadangan (10 kode sekali pakai)
              </p>
            </div>
            {backupNotice ? (
              <StatusBanner tone={backupNotice.tone} message={backupNotice.message} />
            ) : null}
            <div className="space-y-2.5">
              <input
                type="password"
                autoComplete="current-password"
                value={backupPassword}
                onChange={(e) => setBackupPassword(e.target.value)}
                placeholder="Konfirmasi kata sandi saat ini"
                aria-label="Kata sandi untuk kode pemulihan"
                className="sso-input text-sm"
              />
              <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                <button
                  type="button"
                  disabled={backupLoading || !hasPasswordAccount}
                  onClick={handleViewBackupCodes}
                  className="sso-btn-secondary w-full text-xs"
                >
                  {backupLoading ? (
                    <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
                  ) : (
                    <Eye className="h-3.5 w-3.5" aria-hidden="true" />
                  )}
                  <span>Lihat Kode Tersisa</span>
                </button>
                <button
                  type="button"
                  disabled={backupLoading || !hasPasswordAccount}
                  onClick={handleRegenerateBackupCodes}
                  className="sso-btn-primary w-full text-xs"
                >
                  {backupLoading ? (
                    <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
                  ) : (
                    <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
                  )}
                  <span>Buat Ulang 10 Kode</span>
                </button>
              </div>
            </div>

            {backupCodes && backupCodes.length > 0 ? (
              <div className="space-y-3 pt-2">
                <div className="grid grid-cols-2 gap-1.5">
                  {backupCodes.map((code, idx) => (
                    <div
                      key={code}
                      className="flex items-center justify-between rounded-lg border border-[var(--border)] bg-[var(--surface)] px-2.5 py-1.5 font-mono text-[11px] text-[var(--ink)]"
                    >
                      <span className="text-[10px] text-[var(--ink-subtle)]">
                        {String(idx + 1).padStart(2, "0")}
                      </span>
                      <span>{code}</span>
                    </div>
                  ))}
                </div>
                <div className="flex gap-2">
                  <button
                    type="button"
                    onClick={() => copyCodes(backupCodes)}
                    className="sso-btn-secondary flex-1 py-1.5 text-xs"
                  >
                    {copiedCodes ? (
                      <Check className="h-3.5 w-3.5 text-[var(--accent)]" aria-hidden="true" />
                    ) : (
                      <Copy className="h-3.5 w-3.5" aria-hidden="true" />
                    )}
                    <span>{copiedCodes ? "Tersalin" : "Salin"}</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => downloadCodes(backupCodes)}
                    className="sso-btn-secondary flex-1 py-1.5 text-xs"
                  >
                    <Download className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>Unduh .txt</span>
                  </button>
                </div>
              </div>
            ) : null}
          </div>

          <div className="space-y-3 rounded-xl border border-[var(--border)] bg-[var(--surface-subtle)] p-4">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <Smartphone
                  className="h-4 w-4 text-[var(--accent)]"
                  aria-hidden="true"
                />
                <p className="text-xs font-semibold text-[var(--ink)]">
                  Ganti Perangkat Authenticator
                </p>
              </div>
              {rotateStep === "idle" ? (
                <button
                  type="button"
                  onClick={() => {
                    setRotateNotice(null);
                    setRotateStep("start");
                  }}
                  className="text-xs font-semibold text-[var(--accent)] hover:underline cursor-pointer"
                >
                  Rotasi QR
                </button>
              ) : (
                <button
                  type="button"
                  onClick={() => {
                    setRotateStep("idle");
                    setRotateQrUrl("");
                    setRotateManualSecret("");
                    setRotatePassword("");
                    setRotateOldTotp("");
                    setRotateNewTotp("");
                    setRotateNotice(null);
                  }}
                  className="text-xs font-medium text-[var(--ink-muted)] hover:text-[var(--ink)] cursor-pointer"
                >
                  Tutup
                </button>
              )}
            </div>

            {rotateNotice ? (
              <StatusBanner tone={rotateNotice.tone} message={rotateNotice.message} />
            ) : null}

            {rotateStep === "start" ? (
              <form onSubmit={handleRotateStart} className="space-y-3">
                <p className="text-xs text-[var(--ink-muted)]">
                  Perangkat lama tetap aktif sampai QR baru berhasil dikonfirmasi.
                </p>
                {hasPasswordAccount ? (
                  <div className="inline-flex rounded-lg border border-[var(--border)] bg-[var(--surface)] p-0.5 text-[11px] font-medium">
                    <button
                      type="button"
                      onClick={() => setRotateAuthMode("password")}
                      className={`rounded-md px-2.5 py-1 cursor-pointer ${
                        rotateAuthMode === "password"
                          ? "bg-[var(--accent-soft)] text-[var(--accent)]"
                          : "text-[var(--ink-muted)]"
                      }`}
                    >
                      Pakai Kata Sandi
                    </button>
                    <button
                      type="button"
                      onClick={() => setRotateAuthMode("totp")}
                      className={`rounded-md px-2.5 py-1 cursor-pointer ${
                        rotateAuthMode === "totp"
                          ? "bg-[var(--accent-soft)] text-[var(--accent)]"
                          : "text-[var(--ink-muted)]"
                      }`}
                    >
                      Pakai TOTP Lama
                    </button>
                  </div>
                ) : null}

                {rotateAuthMode === "password" ? (
                  <input
                    type="password"
                    autoComplete="current-password"
                    value={rotatePassword}
                    onChange={(e) => setRotatePassword(e.target.value)}
                    placeholder="Kata sandi saat ini"
                    className="sso-input text-sm"
                    required
                  />
                ) : (
                  <TotpCodeInput
                    value={rotateOldTotp}
                    onChange={setRotateOldTotp}
                    disabled={rotateLoading}
                    idPrefix="rotate-old-totp"
                  />
                )}
                <button
                  type="submit"
                  disabled={rotateLoading}
                  className="sso-btn-primary w-full text-xs"
                >
                  {rotateLoading ? (
                    <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
                  ) : null}
                  <span>Buat QR Authenticator Baru</span>
                </button>
              </form>
            ) : null}

            {rotateStep === "verify" ? (
              <form onSubmit={handleRotateConfirm} className="space-y-3">
                <div className="flex flex-col items-center gap-3 sm:flex-row sm:items-start">
                  {rotateQrUrl ? (
                    <div className="shrink-0 rounded-xl border border-[#e5e7eb] bg-white p-2">
                      {/* eslint-disable-next-line @next/next/no-img-element -- local QR data URL */}
                      <img
                        src={rotateQrUrl}
                        alt="Kode QR Authenticator baru"
                        width={140}
                        height={140}
                        className="h-[140px] w-[140px]"
                      />
                    </div>
                  ) : null}
                  <div className="min-w-0 flex-1 space-y-2 text-xs text-[var(--ink-muted)]">
                    <p>Pindai QR ini di perangkat Authenticator baru.</p>
                    {rotateManualSecret ? (
                      <div className="flex items-center gap-1.5 rounded-lg border border-[var(--border)] bg-[var(--surface)] px-2 py-1.5">
                        <code className="min-w-0 flex-1 break-all font-mono text-[10px] text-[var(--ink)]">
                          {rotateManualSecret}
                        </code>
                        <button
                          type="button"
                          onClick={async () => {
                            await navigator.clipboard.writeText(rotateManualSecret);
                            setCopiedRotateSecret(true);
                            window.setTimeout(() => setCopiedRotateSecret(false), 2000);
                          }}
                          aria-label="Salin kunci rahasia baru"
                          className="inline-flex h-6 w-6 shrink-0 items-center justify-center rounded border border-[var(--border)] text-[var(--ink-muted)] cursor-pointer"
                        >
                          {copiedRotateSecret ? (
                            <Check className="h-3 w-3 text-[var(--accent)]" aria-hidden="true" />
                          ) : (
                            <Copy className="h-3 w-3" aria-hidden="true" />
                          )}
                        </button>
                      </div>
                    ) : null}
                  </div>
                </div>
                <TotpCodeInput
                  value={rotateNewTotp}
                  onChange={setRotateNewTotp}
                  disabled={rotateLoading}
                  idPrefix="rotate-new-totp"
                />
                <button
                  type="submit"
                  disabled={rotateLoading || rotateNewTotp.length !== 6}
                  className="sso-btn-primary w-full text-xs"
                >
                  {rotateLoading ? (
                    <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
                  ) : null}
                  <span>Konfirmasi & Aktifkan Perangkat Baru</span>
                </button>
              </form>
            ) : null}

            {rotateStep === "done" && rotateBackupCodes.length > 0 ? (
              <div className="space-y-2 text-xs text-[var(--ink-muted)]">
                <p className="font-medium text-[var(--ink)]">
                  Kode pemulihan baru sudah ditampilkan di panel di atas. Anda
                  juga dapat langsung mengunduhnya:
                </p>
                <button
                  type="button"
                  onClick={() => downloadCodes(rotateBackupCodes, "-rotated")}
                  className="sso-btn-secondary w-full text-xs"
                >
                  <Download className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>Unduh Kode Pemulihan Baru</span>
                </button>
              </div>
            ) : null}
          </div>
        </section>

        {/* 3. Password Change */}
        <section className="editorial-card flex flex-col gap-5 rounded-2xl p-6">
          <div className="space-y-1">
            <div className="flex items-center gap-2">
              <KeyRound className="h-5 w-5 text-[var(--accent)]" aria-hidden="true" />
              <h2 className="text-base font-bold tracking-tight text-[var(--ink)]">
                Kata Sandi
              </h2>
            </div>
            <p className="text-xs leading-relaxed text-[var(--ink-muted)]">
              Gunakan kata sandi unik sepanjang {minPasswordLength}–{maxPasswordLength}{" "}
              karakter.
            </p>
          </div>

          {passwordNotice ? (
            <StatusBanner tone={passwordNotice.tone} message={passwordNotice.message} />
          ) : null}

          {hasPasswordAccount ? (
            <form onSubmit={handlePasswordSubmit} className="space-y-3.5">
              <div className="space-y-1">
                <label
                  htmlFor="sec-current-password"
                  className="block text-xs font-medium text-[var(--ink)]"
                >
                  Kata Sandi Saat Ini
                </label>
                <div className="relative">
                  <input
                    id="sec-current-password"
                    type={showPasswords ? "text" : "password"}
                    autoComplete="current-password"
                    required
                    value={currentPassword}
                    onChange={(e) => setCurrentPassword(e.target.value)}
                    className="sso-input pr-10 text-sm"
                  />
                  <button
                    type="button"
                    onClick={() => setShowPasswords((prev) => !prev)}
                    aria-label={
                      showPasswords
                        ? "Sembunyikan kata sandi"
                        : "Tampilkan kata sandi"
                    }
                    className="absolute inset-y-0 right-0 inline-flex w-10 items-center justify-center text-[var(--ink-subtle)] hover:text-[var(--ink)] cursor-pointer"
                  >
                    {showPasswords ? (
                      <EyeOff className="h-4 w-4" aria-hidden="true" />
                    ) : (
                      <Eye className="h-4 w-4" aria-hidden="true" />
                    )}
                  </button>
                </div>
              </div>

              <div className="space-y-1">
                <label
                  htmlFor="sec-new-password"
                  className="block text-xs font-medium text-[var(--ink)]"
                >
                  Kata Sandi Baru
                </label>
                <input
                  id="sec-new-password"
                  type={showPasswords ? "text" : "password"}
                  autoComplete="new-password"
                  required
                  minLength={minPasswordLength}
                  maxLength={maxPasswordLength}
                  value={newPassword}
                  onChange={(e) => setNewPassword(e.target.value)}
                  placeholder={`Minimal ${minPasswordLength} karakter`}
                  className="sso-input text-sm"
                />
              </div>

              <div className="space-y-1">
                <label
                  htmlFor="sec-confirm-password"
                  className="block text-xs font-medium text-[var(--ink)]"
                >
                  Ulangi Kata Sandi Baru
                </label>
                <input
                  id="sec-confirm-password"
                  type={showPasswords ? "text" : "password"}
                  autoComplete="new-password"
                  required
                  value={confirmPassword}
                  onChange={(e) => setConfirmPassword(e.target.value)}
                  className="sso-input text-sm"
                />
              </div>

              <label className="flex cursor-pointer items-center gap-2.5 text-xs text-[var(--ink-muted)]">
                <input
                  type="checkbox"
                  checked={revokeOthersOnPasswordChange}
                  onChange={(e) => setRevokeOthersOnPasswordChange(e.target.checked)}
                  className="h-4 w-4 accent-[var(--accent)] cursor-pointer"
                />
                <span>Keluar dari semua sesi perangkat lain setelah diubah</span>
              </label>

              <button
                type="submit"
                disabled={passwordLoading}
                className="sso-btn-primary w-full"
              >
                {passwordLoading ? (
                  <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
                ) : null}
                <span>{passwordLoading ? "Menyimpan..." : "Simpan Kata Sandi Baru"}</span>
              </button>
            </form>
          ) : (
            <div className="rounded-xl border border-[var(--border)] bg-[var(--surface-subtle)] p-4 text-xs leading-relaxed text-[var(--ink-muted)]">
              Akun ini tidak memiliki kredensial kata sandi lokal. Gunakan tautan
              Lupa Kata Sandi atau hubungi admin bila perlu menambahkan kata sandi.
            </div>
          )}

          {/* 4. Same-Email Google Backup Status */}
          {googleEnabled || googleAccount ? (
            <div className="mt-auto space-y-3 border-t border-[var(--border)] pt-5">
              <div className="flex items-center justify-between gap-2">
                <p className="text-sm font-bold tracking-tight text-[var(--ink)]">
                  Tautan Google Backup
                </p>
                <span
                  className={`inline-flex items-center rounded-full border px-2.5 py-0.5 text-[11px] font-semibold ${
                    googleAccount
                      ? "border-[var(--accent-border)] bg-[var(--accent-soft)] text-[var(--accent)]"
                      : "border-[var(--border)] bg-[var(--surface-subtle)] text-[var(--ink-subtle)]"
                  }`}
                >
                  {googleAccount
                    ? googleEnabled
                      ? "Terhubung"
                      : "Terhubung (Login Nonaktif)"
                    : "Belum Terhubung"}
                </span>
              </div>

              {googleNotice ? (
                <StatusBanner tone={googleNotice.tone} message={googleNotice.message} />
              ) : null}

              {googleAccount ? (
                <div className="flex flex-col gap-3 rounded-xl border border-[var(--border)] bg-[var(--surface-subtle)] p-3.5 sm:flex-row sm:items-center sm:justify-between">
                  <div className="min-w-0 space-y-0.5 text-xs">
                    <p className="truncate font-medium text-[var(--ink)]">
                      Google ({user.email})
                    </p>
                    <p className="text-[var(--ink-subtle)]">
                      {googleEnabled
                        ? "Hanya menerima email yang sama persis · Tetap wajib 2FA."
                        : "Login Google sedang dinonaktifkan oleh administrator."}
                    </p>
                  </div>
                  <button
                    type="button"
                    disabled={googleLoading || !hasPasswordAccount}
                    onClick={handleUnlinkGoogle}
                    className="sso-btn-secondary shrink-0 text-xs"
                  >
                    {googleLoading ? (
                      <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
                    ) : (
                      <Unlink className="h-3.5 w-3.5" aria-hidden="true" />
                    )}
                    <span>Putuskan</span>
                  </button>
                </div>
              ) : (
                <p className="text-xs leading-relaxed text-[var(--ink-muted)]">
                  Google hanya dapat dipakai sebagai cadangan masuk bila alamat
                  email Google sama persis dengan <strong>{user.email}</strong>.
                  Menautkan alamat Gmail berbeda tidak diizinkan.
                </p>
              )}
            </div>
          ) : null}
        </section>
      </div>

      {/* 5. Passkeys */}
      {passkeyEnabled || passkeys.length > 0 ? (
        <section className="editorial-card space-y-5 rounded-2xl p-6 sm:p-7">
          <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
            <div className="space-y-1">
              <div className="flex items-center gap-2">
                <Fingerprint
                  className="h-5 w-5 text-[var(--accent)]"
                  aria-hidden="true"
                />
                <h2 className="text-base font-bold tracking-tight text-[var(--ink)]">
                  Passkeys (Sidik Jari / Wajah / Kunci Keamanan)
                </h2>
              </div>
              <p className="text-xs leading-relaxed text-[var(--ink-muted)]">
                {passkeyEnabled
                  ? "Passkey mempercepat login berikutnya di perangkat tepercaya tanpa memasukkan kata sandi."
                  : "Login Passkey sedang dinonaktifkan oleh administrator. Anda tetap dapat menghapus perangkat yang sebelumnya terdaftar."}
              </p>
            </div>
          </div>

          {passkeyNotice ? (
            <StatusBanner tone={passkeyNotice.tone} message={passkeyNotice.message} />
          ) : null}

          {passkeyEnabled ? (
            <form
              onSubmit={handleAddPasskey}
              className="flex flex-col gap-2.5 sm:flex-row sm:items-center"
            >
              <input
                type="text"
                value={newPasskeyName}
                onChange={(e) => setNewPasskeyName(e.target.value)}
                placeholder="Label perangkat (mis. MacBook Kantor, HP Utama)"
                maxLength={80}
                aria-label="Nama label passkey baru"
                className="sso-input text-sm sm:max-w-md"
              />
              <button
                type="submit"
                disabled={passkeyLoading}
                className="sso-btn-primary shrink-0"
              >
                {passkeyLoading ? (
                  <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
                ) : (
                  <Plus className="h-4 w-4" aria-hidden="true" />
                )}
                <span>Tambah Passkey</span>
              </button>
            </form>
          ) : null}

          {passkeys.length === 0 ? (
            <div className="rounded-xl border border-dashed border-[var(--border-strong)] bg-[var(--surface-subtle)] p-5 text-center text-xs text-[var(--ink-muted)]">
              Belum ada Passkey terdaftar. Tambahkan satu untuk login lebih cepat
              menggunakan biometrik perangkat.
            </div>
          ) : (
          <ul className="divide-y divide-[var(--border)] rounded-xl border border-[var(--border)]">
            {passkeys.map((pk) => {
              const isEditing = editingPasskeyId === pk.id;
              return (
                <li
                  key={pk.id}
                  className="flex flex-col gap-3 p-4 sm:flex-row sm:items-center sm:justify-between"
                >
                  <div className="min-w-0 flex-1">
                    {isEditing ? (
                      <div className="flex flex-wrap items-center gap-2">
                        <input
                          type="text"
                          value={editingPasskeyName}
                          onChange={(e) => setEditingPasskeyName(e.target.value)}
                          maxLength={80}
                          aria-label="Ubah nama passkey"
                          className="sso-input max-w-xs py-1.5 text-sm"
                        />
                        <button
                          type="button"
                          disabled={passkeyLoading}
                          onClick={() => handleRenamePasskey(pk.id)}
                          className="sso-btn-primary py-1.5 text-xs"
                        >
                          Simpan
                        </button>
                        <button
                          type="button"
                          onClick={() => {
                            setEditingPasskeyId(null);
                            setEditingPasskeyName("");
                          }}
                          className="sso-btn-secondary py-1.5 text-xs"
                        >
                          Batal
                        </button>
                      </div>
                    ) : (
                      <div className="space-y-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <p className="text-sm font-semibold text-[var(--ink)]">
                            {pk.name || "Passkey Perangkat"}
                          </p>
                          <span className="rounded-md bg-[var(--surface-subtle)] px-2 py-0.5 text-[10px] font-medium text-[var(--ink-muted)]">
                            {pk.deviceType === "multiDevice"
                              ? "Multi-perangkat"
                              : "Satu perangkat"}
                          </span>
                          {pk.backedUp ? (
                            <span className="rounded-md border border-[var(--accent-border)] bg-[var(--accent-soft)] px-2 py-0.5 text-[10px] font-semibold text-[var(--accent)]">
                              Tersinkron
                            </span>
                          ) : null}
                        </div>
                        <p className="text-xs text-[var(--ink-subtle)]">
                          Ditambahkan: {formatDateTimeId(pk.createdAt)}
                        </p>
                      </div>
                    )}
                  </div>

                  {!isEditing ? (
                    <div className="flex shrink-0 items-center gap-2">
                      <button
                        type="button"
                        disabled={passkeyLoading}
                        onClick={() => {
                          setEditingPasskeyId(pk.id);
                          setEditingPasskeyName(pk.name ?? "");
                        }}
                        className="sso-btn-secondary py-1.5 text-xs"
                      >
                        <Pencil className="h-3.5 w-3.5" aria-hidden="true" />
                        <span>Ubah Nama</span>
                      </button>
                      <button
                        type="button"
                        disabled={passkeyLoading}
                        onClick={() => handleDeletePasskey(pk.id)}
                        className="inline-flex items-center gap-1.5 rounded-lg border border-[var(--danger-border)] bg-[var(--surface)] px-3 py-1.5 text-xs font-medium text-[var(--danger-ink)] hover:bg-[var(--danger-soft)] disabled:opacity-50 cursor-pointer"
                      >
                        <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                        <span>Hapus</span>
                      </button>
                    </div>
                  ) : null}
                </li>
              );
            })}
          </ul>
        )}
        </section>
      ) : null}

      {/* 6. Active Sessions & Global Sign Out */}
      <section className="editorial-card space-y-5 rounded-2xl p-6 sm:p-7">
        <div className="flex flex-col gap-4 sm:flex-row sm:items-start sm:justify-between">
          <div className="space-y-1">
            <div className="flex items-center gap-2">
              <Laptop className="h-5 w-5 text-[var(--accent)]" aria-hidden="true" />
              <h2 className="text-base font-bold tracking-tight text-[var(--ink)]">
                Sesi Aktif
              </h2>
            </div>
            <p className="text-xs leading-relaxed text-[var(--ink-muted)]">
              Pantau dan cabut perangkat yang sedang masuk ke akun SSO Anda.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              disabled={sessionsLoading || otherSessionCount === 0}
              onClick={handleRevokeOtherSessions}
              className="sso-btn-secondary text-xs"
            >
              <span>Keluar dari Perangkat Lain</span>
            </button>

            {confirmSignOutAll ? (
              <div className="flex items-center gap-1.5">
                <button
                  type="button"
                  disabled={sessionsLoading}
                  onClick={handleSignOutAll}
                  className="inline-flex items-center gap-1.5 rounded-lg bg-[var(--danger)] px-3 py-2 text-xs font-semibold text-white hover:opacity-90 disabled:opacity-50 cursor-pointer"
                >
                  {sessionsLoading ? (
                    <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
                  ) : (
                    <LogOut className="h-3.5 w-3.5" aria-hidden="true" />
                  )}
                  <span>Ya, Keluar Semua</span>
                </button>
                <button
                  type="button"
                  onClick={() => setConfirmSignOutAll(false)}
                  className="sso-btn-secondary py-2 text-xs"
                >
                  Batal
                </button>
              </div>
            ) : (
              <button
                type="button"
                disabled={sessionsLoading}
                onClick={() => setConfirmSignOutAll(true)}
                className="inline-flex items-center gap-1.5 rounded-lg border border-[var(--danger-border)] bg-[var(--danger-soft)] px-3 py-2 text-xs font-semibold text-[var(--danger-ink)] hover:opacity-90 cursor-pointer"
              >
                <LogOut className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Keluar dari Semua Sesi</span>
              </button>
            )}
          </div>
        </div>

        {sessionsNotice ? (
          <StatusBanner tone={sessionsNotice.tone} message={sessionsNotice.message} />
        ) : null}

        <div className="overflow-x-auto rounded-xl border border-[var(--border)]">
          <table className="w-full min-w-[640px] border-collapse text-left text-xs">
            <thead className="bg-[var(--surface-subtle)] text-[11px] font-semibold tracking-wide text-[var(--ink-muted)] uppercase">
              <tr>
                <th className="px-4 py-3">Perangkat & Browser</th>
                <th className="px-4 py-3">Metode MFA</th>
                <th className="px-4 py-3">Alamat IP</th>
                <th className="px-4 py-3">Aktivitas Terakhir</th>
                <th className="px-4 py-3 text-right">Aksi</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[var(--border)] bg-[var(--surface)]">
              {sessions.map((item) => (
                <tr key={item.id}>
                  <td className="px-4 py-3.5">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-medium text-[var(--ink)]">
                        {formatUserAgentSummary(item.userAgent)}
                      </span>
                      {item.isCurrent ? (
                        <span className="rounded-full border border-[var(--accent-border)] bg-[var(--accent-soft)] px-2 py-0.5 text-[10px] font-semibold text-[var(--accent)]">
                          Perangkat Ini
                        </span>
                      ) : null}
                    </div>
                  </td>
                  <td className="px-4 py-3.5">
                    <span className="rounded-md bg-[var(--surface-subtle)] px-2 py-0.5 font-medium text-[var(--ink-muted)]">
                      {authMethodLabel(item.authMethod)}
                    </span>
                  </td>
                  <td className="px-4 py-3.5 font-mono text-[var(--ink-muted)]">
                    {item.ipAddress || "-"}
                  </td>
                  <td className="px-4 py-3.5 text-[var(--ink-muted)]">
                    {formatDateTimeId(item.updatedAt)}
                  </td>
                  <td className="px-4 py-3.5 text-right">
                    {item.isCurrent ? (
                      <span className="text-[11px] text-[var(--ink-subtle)]">
                        Sesi aktif
                      </span>
                    ) : (
                      <button
                        type="button"
                        disabled={revokingId === item.id}
                        onClick={() => handleRevokeSession(item.id)}
                        className="inline-flex items-center gap-1 rounded-lg border border-[var(--border)] px-2.5 py-1 text-[11px] font-medium text-[var(--danger-ink)] hover:border-[var(--danger-border)] hover:bg-[var(--danger-soft)] disabled:opacity-50 cursor-pointer"
                      >
                        {revokingId === item.id ? (
                          <Loader2 className="h-3 w-3 animate-spin" aria-hidden="true" />
                        ) : null}
                        <span>Cabut</span>
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
