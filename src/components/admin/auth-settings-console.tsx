"use client";

import { useRouter } from "next/navigation";
import { useState, type FormEvent } from "react";
import {
  AlertCircle,
  CheckCircle2,
  Fingerprint,
  Globe,
  Hash,
  KeyRound,
  Loader2,
  Lock,
  Mail,
  Save,
  ShieldCheck,
} from "lucide-react";
import type { AuthMethodSettings } from "@/lib/auth/settings";
import { formatDateTimeId } from "@/lib/portal/url";

export interface AuthSettingsConsoleProps {
  initialSettings: AuthMethodSettings;
  googleConfigured: boolean;
  updatedAt: string | null;
  updatedByEmail: string | null;
}

interface ToggleSwitchProps {
  id: string;
  checked: boolean;
  disabled?: boolean;
  label: string;
  onChange: (next: boolean) => void;
}

function ToggleSwitch({
  id,
  checked,
  disabled = false,
  label,
  onChange,
}: ToggleSwitchProps) {
  return (
    <button
      id={id}
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={label}
      disabled={disabled}
      onClick={() => onChange(!checked)}
      className={`relative inline-flex h-6 w-11 shrink-0 items-center rounded-full border transition-colors focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[var(--accent)] ${
        disabled ? "cursor-not-allowed opacity-50" : "cursor-pointer"
      } ${
        checked
          ? "border-[var(--accent)] bg-[var(--accent)]"
          : "border-[var(--border-strong)] bg-[var(--surface-subtle)]"
      }`}
    >
      <span
        aria-hidden="true"
        className={`inline-block h-4 w-4 transform rounded-full bg-white shadow-xs transition-transform ${
          checked ? "translate-x-5" : "translate-x-1"
        }`}
      />
    </button>
  );
}

export function AuthSettingsConsole({
  initialSettings,
  googleConfigured,
  updatedAt: initialUpdatedAt,
  updatedByEmail: initialUpdatedByEmail,
}: AuthSettingsConsoleProps) {
  const router = useRouter();
  const [savedSettings, setSavedSettings] =
    useState<AuthMethodSettings>(initialSettings);
  const [draft, setDraft] = useState<AuthMethodSettings>(initialSettings);
  const [updatedAt, setUpdatedAt] = useState<string | null>(initialUpdatedAt);
  const [updatedByEmail, setUpdatedByEmail] = useState<string | null>(
    initialUpdatedByEmail,
  );
  const [saving, setSaving] = useState(false);
  const [notice, setNotice] = useState<{
    tone: "success" | "error";
    message: string;
  } | null>(null);

  const hasChanges =
    draft.magicLinkEnabled !== savedSettings.magicLinkEnabled ||
    draft.emailOtpEnabled !== savedSettings.emailOtpEnabled ||
    draft.passkeyEnabled !== savedSettings.passkeyEnabled ||
    draft.googleEnabled !== savedSettings.googleEnabled;

  const activeCount =
    1 +
    (draft.magicLinkEnabled ? 1 : 0) +
    (draft.emailOtpEnabled ? 1 : 0) +
    (draft.passkeyEnabled ? 1 : 0) +
    (draft.googleEnabled && googleConfigured ? 1 : 0);

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setNotice(null);
    setSaving(true);

    try {
      const response = await fetch("/api/admin/auth-settings", {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(draft),
      });

      const json = (await response.json().catch(() => ({}))) as {
        error?: string;
        settings?: AuthMethodSettings;
        updatedAt?: string | null;
        updatedByEmail?: string | null;
      };

      if (!response.ok || !json.settings) {
        setNotice({
          tone: "error",
          message:
            json.error ?? "Gagal menyimpan pengaturan metode login.",
        });
        return;
      }

      setSavedSettings(json.settings);
      setDraft(json.settings);
      setUpdatedAt(json.updatedAt ?? null);
      setUpdatedByEmail(json.updatedByEmail ?? null);
      setNotice({
        tone: "success",
        message:
          "Pengaturan metode login berhasil disimpan dan langsung berlaku pada halaman masuk serta server autentikasi.",
      });
      router.refresh();
    } catch {
      setNotice({
        tone: "error",
        message: "Gagal terhubung ke server. Silakan coba lagi.",
      });
    } finally {
      setSaving(false);
    }
  }

  return (
    <form onSubmit={handleSubmit} className="space-y-6">
      <section className="editorial-card rounded-2xl p-6 sm:p-7">
        <div className="flex flex-col gap-4 sm:flex-row sm:items-start sm:justify-between">
          <div className="space-y-1.5">
            <div className="flex items-center gap-2">
              <ShieldCheck
                className="h-5 w-5 text-[var(--accent)]"
                aria-hidden="true"
              />
              <h2 className="text-lg font-bold tracking-tight text-[var(--ink)]">
                Pengaturan Metode Login
              </h2>
            </div>
            <p className="max-w-2xl text-sm leading-relaxed text-[var(--ink-muted)]">
              Atur metode masuk yang tersedia untuk seluruh pengguna. Perubahan
              langsung diterapkan di halaman{" "}
              <code className="font-mono text-xs">/login</code>,{" "}
              <code className="font-mono text-xs">/settings/security</code>, dan
              gerbang API server secara real-time.
            </p>
          </div>

          <div className="flex shrink-0 flex-col items-start gap-1 text-xs sm:items-end">
            <span className="inline-flex items-center rounded-full border border-[var(--accent-border)] bg-[var(--accent-soft)] px-3 py-1 font-semibold text-[var(--accent)]">
              {activeCount} dari 5 metode aktif
            </span>
            {updatedAt ? (
              <span className="text-[var(--ink-subtle)]">
                Terakhir diubah {formatDateTimeId(updatedAt)}
                {updatedByEmail ? ` oleh ${updatedByEmail}` : ""}
              </span>
            ) : (
              <span className="text-[var(--ink-subtle)]">
                Menggunakan pengaturan bawaan
              </span>
            )}
          </div>
        </div>

        {notice ? (
          <div
            role={notice.tone === "error" ? "alert" : "status"}
            className={`mt-5 flex items-start gap-2.5 rounded-xl border px-4 py-3 text-sm ${
              notice.tone === "error"
                ? "border-[var(--danger-border)] bg-[var(--danger-soft)] text-[var(--danger-ink)]"
                : "border-[var(--accent-border)] bg-[var(--accent-soft)] text-[var(--accent)]"
            }`}
          >
            {notice.tone === "error" ? (
              <AlertCircle
                className="mt-0.5 h-4 w-4 shrink-0"
                aria-hidden="true"
              />
            ) : (
              <CheckCircle2
                className="mt-0.5 h-4 w-4 shrink-0"
                aria-hidden="true"
              />
            )}
            <span>{notice.message}</span>
          </div>
        ) : null}

        <div className="mt-6 divide-y divide-[var(--border)] rounded-xl border border-[var(--border)] bg-[var(--surface)]">
          {/* 1. Email & Password (locked ON) */}
          <div className="flex flex-col gap-4 p-5 sm:flex-row sm:items-center sm:justify-between">
            <div className="flex items-start gap-3.5">
              <span className="mt-0.5 inline-flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border border-[var(--accent-border)] bg-[var(--accent-soft)]">
                <KeyRound
                  className="h-5 w-5 text-[var(--accent)]"
                  aria-hidden="true"
                />
              </span>
              <div className="space-y-1">
                <div className="flex flex-wrap items-center gap-2">
                  <p className="text-sm font-bold text-[var(--ink)]">
                    Email &amp; Kata Sandi
                  </p>
                  <span className="inline-flex items-center gap-1 rounded-full border border-[var(--accent-border)] bg-[var(--accent-soft)] px-2.5 py-0.5 text-[11px] font-semibold text-[var(--accent)]">
                    <Lock className="h-3 w-3" aria-hidden="true" />
                    <span>Selalu Aktif</span>
                  </span>
                </div>
                <p className="text-xs leading-relaxed text-[var(--ink-muted)]">
                  Metode dasar untuk seluruh akun undangan dan perlindungan
                  anti-lockout Super Admin. Tetap mewajibkan verifikasi 2FA
                  Authenticator (TOTP) 6 digit.
                </p>
              </div>
            </div>
            <div className="shrink-0">
              <ToggleSwitch
                id="toggle-password"
                checked={true}
                disabled={true}
                label="Email & Kata Sandi selalu aktif"
                onChange={() => {}}
              />
            </div>
          </div>

          {/* 2. Magic Link */}
          <div className="flex flex-col gap-4 p-5 sm:flex-row sm:items-center sm:justify-between">
            <div className="flex items-start gap-3.5">
              <span className="mt-0.5 inline-flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border border-[var(--border)] bg-[var(--surface-subtle)]">
                <Mail
                  className="h-5 w-5 text-[var(--accent)]"
                  aria-hidden="true"
                />
              </span>
              <div className="space-y-1">
                <div className="flex flex-wrap items-center gap-2">
                  <label
                    htmlFor="toggle-magic-link"
                    className="cursor-pointer text-sm font-bold text-[var(--ink)]"
                  >
                    Magic Link (Tautan Email)
                  </label>
                  <span
                    className={`inline-flex items-center rounded-full border px-2.5 py-0.5 text-[11px] font-semibold ${
                      draft.magicLinkEnabled
                        ? "border-[var(--accent-border)] bg-[var(--accent-soft)] text-[var(--accent)]"
                        : "border-[var(--border)] bg-[var(--surface-subtle)] text-[var(--ink-subtle)]"
                    }`}
                  >
                    {draft.magicLinkEnabled ? "Aktif" : "Nonaktif"}
                  </span>
                </div>
                <p className="text-xs leading-relaxed text-[var(--ink-muted)]">
                  Mengirim tautan masuk sekali pakai (berlaku 10 menit) ke email
                  terdaftar. Setelah diklik, pengguna tetap wajib memasukkan kode
                  Authenticator App (TOTP).
                </p>
              </div>
            </div>
            <div className="shrink-0">
              <ToggleSwitch
                id="toggle-magic-link"
                checked={draft.magicLinkEnabled}
                disabled={saving}
                label="Aktifkan Magic Link"
                onChange={(next) =>
                  setDraft((prev) => ({ ...prev, magicLinkEnabled: next }))
                }
              />
            </div>
          </div>

          {/* 3. Email OTP */}
          <div className="flex flex-col gap-4 p-5 sm:flex-row sm:items-center sm:justify-between">
            <div className="flex items-start gap-3.5">
              <span className="mt-0.5 inline-flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border border-[var(--border)] bg-[var(--surface-subtle)]">
                <Hash
                  className="h-5 w-5 text-[var(--accent)]"
                  aria-hidden="true"
                />
              </span>
              <div className="space-y-1">
                <div className="flex flex-wrap items-center gap-2">
                  <label
                    htmlFor="toggle-email-otp"
                    className="cursor-pointer text-sm font-bold text-[var(--ink)]"
                  >
                    Kode OTP Email (6 Digit)
                  </label>
                  <span
                    className={`inline-flex items-center rounded-full border px-2.5 py-0.5 text-[11px] font-semibold ${
                      draft.emailOtpEnabled
                        ? "border-[var(--accent-border)] bg-[var(--accent-soft)] text-[var(--accent)]"
                        : "border-[var(--border)] bg-[var(--surface-subtle)] text-[var(--ink-subtle)]"
                    }`}
                  >
                    {draft.emailOtpEnabled ? "Aktif" : "Nonaktif"}
                  </span>
                </div>
                <p className="text-xs leading-relaxed text-[var(--ink-muted)]">
                  Alternatif masuk lewat kode 6 digit di email (berguna bila
                  email korporat memblokir Magic Link atau dibuka di perangkat
                  berbeda). Tetap wajib verifikasi TOTP setelahnya.
                </p>
              </div>
            </div>
            <div className="shrink-0">
              <ToggleSwitch
                id="toggle-email-otp"
                checked={draft.emailOtpEnabled}
                disabled={saving}
                label="Aktifkan Kode OTP Email"
                onChange={(next) =>
                  setDraft((prev) => ({ ...prev, emailOtpEnabled: next }))
                }
              />
            </div>
          </div>

          {/* 4. Passkey */}
          <div className="flex flex-col gap-4 p-5 sm:flex-row sm:items-center sm:justify-between">
            <div className="flex items-start gap-3.5">
              <span className="mt-0.5 inline-flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border border-[var(--border)] bg-[var(--surface-subtle)]">
                <Fingerprint
                  className="h-5 w-5 text-[var(--accent)]"
                  aria-hidden="true"
                />
              </span>
              <div className="space-y-1">
                <div className="flex flex-wrap items-center gap-2">
                  <label
                    htmlFor="toggle-passkey"
                    className="cursor-pointer text-sm font-bold text-[var(--ink)]"
                  >
                    Passkey (Biometrik / Kunci Keamanan)
                  </label>
                  <span
                    className={`inline-flex items-center rounded-full border px-2.5 py-0.5 text-[11px] font-semibold ${
                      draft.passkeyEnabled
                        ? "border-[var(--accent-border)] bg-[var(--accent-soft)] text-[var(--accent)]"
                        : "border-[var(--border)] bg-[var(--surface-subtle)] text-[var(--ink-subtle)]"
                    }`}
                  >
                    {draft.passkeyEnabled ? "Aktif" : "Nonaktif"}
                  </span>
                </div>
                <p className="text-xs leading-relaxed text-[var(--ink-muted)]">
                  Masuk cepat berbasis WebAuthn (Touch ID, Face ID, Windows
                  Hello, Security Key) dengan verifikasi perangkat wajib. Saat
                  dimatikan, login dan pendaftaran Passkey baru diblokir tanpa
                  menghapus perangkat yang pernah terdaftar.
                </p>
              </div>
            </div>
            <div className="shrink-0">
              <ToggleSwitch
                id="toggle-passkey"
                checked={draft.passkeyEnabled}
                disabled={saving}
                label="Aktifkan Passkey"
                onChange={(next) =>
                  setDraft((prev) => ({ ...prev, passkeyEnabled: next }))
                }
              />
            </div>
          </div>

          {/* 5. Google Backup Login */}
          <div className="flex flex-col gap-4 p-5 sm:flex-row sm:items-center sm:justify-between">
            <div className="flex items-start gap-3.5">
              <span className="mt-0.5 inline-flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border border-[var(--border)] bg-[var(--surface-subtle)]">
                <Globe
                  className="h-5 w-5 text-[var(--accent)]"
                  aria-hidden="true"
                />
              </span>
              <div className="space-y-1">
                <div className="flex flex-wrap items-center gap-2">
                  <label
                    htmlFor="toggle-google"
                    className={`text-sm font-bold text-[var(--ink)] ${
                      googleConfigured ? "cursor-pointer" : ""
                    }`}
                  >
                    Google Backup Login
                  </label>
                  <span
                    className={`inline-flex items-center rounded-full border px-2.5 py-0.5 text-[11px] font-semibold ${
                      draft.googleEnabled && googleConfigured
                        ? "border-[var(--accent-border)] bg-[var(--accent-soft)] text-[var(--accent)]"
                        : "border-[var(--border)] bg-[var(--surface-subtle)] text-[var(--ink-subtle)]"
                    }`}
                  >
                    {draft.googleEnabled && googleConfigured
                      ? "Aktif"
                      : "Nonaktif"}
                  </span>
                  <span
                    className={`inline-flex items-center rounded-full border px-2 py-0.5 text-[10px] font-semibold ${
                      googleConfigured
                        ? "border-[var(--accent-border)] bg-[var(--accent-soft)] text-[var(--accent)]"
                        : "border-[var(--amber-border)] bg-[var(--amber-soft)] text-[var(--amber-ink)]"
                    }`}
                  >
                    {googleConfigured
                      ? "Kredensial Env Terpasang"
                      : "Env Google Belum Diisi"}
                  </span>
                </div>
                <p className="text-xs leading-relaxed text-[var(--ink-muted)]">
                  Login cadangan khusus email Google terverifikasi yang sama
                  persis dengan akun undangan, dan tetap mewajibkan 2FA TOTP.
                  {!googleConfigured
                    ? " Setel GOOGLE_CLIENT_ID dan GOOGLE_CLIENT_SECRET di environment server terlebih dahulu untuk mengaktifkan opsi ini."
                    : ""}
                </p>
              </div>
            </div>
            <div className="shrink-0">
              <ToggleSwitch
                id="toggle-google"
                checked={draft.googleEnabled && googleConfigured}
                disabled={saving || !googleConfigured}
                label="Aktifkan Google Backup Login"
                onChange={(next) =>
                  setDraft((prev) => ({ ...prev, googleEnabled: next }))
                }
              />
            </div>
          </div>
        </div>

        <div className="mt-6 flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <p className="text-xs text-[var(--ink-muted)]">
            {hasChanges
              ? "Ada perubahan yang belum disimpan."
              : "Semua perubahan sudah tersimpan."}
          </p>
          <div className="flex items-center gap-2.5">
            {hasChanges ? (
              <button
                type="button"
                disabled={saving}
                onClick={() => {
                  setDraft(savedSettings);
                  setNotice(null);
                }}
                className="sso-btn-secondary text-xs"
              >
                Batalkan
              </button>
            ) : null}
            <button
              type="submit"
              disabled={saving || !hasChanges}
              className="sso-btn-primary"
            >
              {saving ? (
                <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
              ) : (
                <Save className="h-4 w-4" aria-hidden="true" />
              )}
              <span>{saving ? "Menyimpan..." : "Simpan Perubahan"}</span>
            </button>
          </div>
        </div>
      </section>
    </form>
  );
}
