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
  Loader2,
  LogOut,
  ShieldCheck,
} from "lucide-react";
import { authClient } from "@/lib/auth/client";
import { sanitizeRedirectPath } from "@/lib/auth/redirects";
import { TotpCodeInput } from "./totp-code-input";

interface SetupMfaWizardProps {
  userEmail: string;
  nextPath: string;
  brandName: string;
}

type SetupStep = "password" | "verify" | "backup";

function extractBase32Secret(totpUri: string): string {
  try {
    const parsed = new URL(totpUri);
    return parsed.searchParams.get("secret") ?? "";
  } catch {
    return "";
  }
}

export function SetupMfaWizard({
  userEmail,
  nextPath,
  brandName,
}: SetupMfaWizardProps) {
  const router = useRouter();
  const [step, setStep] = useState<SetupStep>("password");
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);

  const [qrDataUrl, setQrDataUrl] = useState<string>("");
  const [manualSecret, setManualSecret] = useState<string>("");
  const [backupCodes, setBackupCodes] = useState<string[]>([]);

  const [totpCode, setTotpCode] = useState("");
  const [copiedSecret, setCopiedSecret] = useState(false);
  const [copiedCodes, setCopiedCodes] = useState(false);
  const [savedConfirmed, setSavedConfirmed] = useState(false);

  const [loading, setLoading] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  const stepIndex = step === "password" ? 1 : step === "verify" ? 2 : 3;

  async function handleEnableSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setErrorMessage(null);
    setLoading(true);

    try {
      const result = await authClient.twoFactor.enable({ password });
      if (result.error || !result.data || !("totpURI" in result.data)) {
        setErrorMessage(
          "Kata sandi tidak cocok atau gagal memulai pendaftaran Authenticator. Silakan coba lagi.",
        );
        return;
      }

      const uri = result.data.totpURI;
      const codes = Array.isArray(result.data.backupCodes)
        ? result.data.backupCodes
        : [];
      const dataUrl = await QRCode.toDataURL(uri, {
        width: 220,
        margin: 1,
        color: {
          dark: "#111827",
          light: "#FFFFFF",
        },
      });

      setQrDataUrl(dataUrl);
      setManualSecret(extractBase32Secret(uri));
      setBackupCodes(codes);
      setPassword("");
      setStep("verify");
    } catch {
      setErrorMessage("Tidak dapat membuat kode QR 2FA saat ini.");
    } finally {
      setLoading(false);
    }
  }

  async function handleVerifyTotp(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (totpCode.length !== 6) {
      setErrorMessage("Masukkan 6 digit kode dari aplikasi Authenticator.");
      return;
    }

    setErrorMessage(null);
    setLoading(true);

    try {
      const result = await authClient.twoFactor.verifyTotp({
        code: totpCode,
      });
      if (result.error) {
        setErrorMessage(
          "Kode belum cocok. Pastikan Anda memindai QR terbaru dan jam ponsel sinkron otomatis.",
        );
        return;
      }
      setStep("backup");
    } catch {
      setErrorMessage("Gagal memverifikasi kode TOTP.");
    } finally {
      setLoading(false);
    }
  }

  async function copyText(text: string, which: "secret" | "codes") {
    try {
      await navigator.clipboard.writeText(text);
      if (which === "secret") {
        setCopiedSecret(true);
        window.setTimeout(() => setCopiedSecret(false), 2000);
      } else {
        setCopiedCodes(true);
        window.setTimeout(() => setCopiedCodes(false), 2000);
      }
    } catch {
      setErrorMessage("Gagal menyalin ke clipboard. Salin secara manual.");
    }
  }

  function downloadBackupCodes() {
    const content = [
      `${brandName} - Kode Pemulihan 2FA (Backup Recovery Codes)`,
      `Akun: ${userEmail}`,
      `Dibuat: ${new Date().toISOString()}`,
      "",
      "Simpan berkas ini di pengelola kata sandi atau lokasi aman.",
      "Setiap kode hanya berlaku satu kali jika ponsel Anda hilang.",
      "",
      ...backupCodes.map((code, i) => `${String(i + 1).padStart(2, "0")}. ${code}`),
      "",
    ].join("\n");

    const blob = new Blob([content], { type: "text/plain;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = "sso-oki-backup-codes.txt";
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
  }

  function handleFinish() {
    if (!savedConfirmed) {
      return;
    }
    const destination = sanitizeRedirectPath(nextPath, "/portal");
    if (destination.startsWith("/api/")) {
      // Full-page navigation required so OIDC /oauth2/authorize 302 redirects avoid RSC fetch/CORS failures
      window.location.assign(destination);
      return;
    }
    router.push(destination);
    router.refresh();
  }

  async function handleSignOut() {
    await authClient.signOut();
    router.push("/login");
    router.refresh();
  }

  return (
    <div className="space-y-6">
      <div className="flex items-center gap-2" aria-label="Tahapan aktivasi 2FA">
        {[
          { num: 1, label: "Konfirmasi" },
          { num: 2, label: "Pindai QR" },
          { num: 3, label: "Kode Pemulihan" },
        ].map((item) => {
          const active = stepIndex === item.num;
          const done = stepIndex > item.num;
          return (
            <div key={item.num} className="flex flex-1 items-center gap-2">
              <span
                className={`inline-flex h-6 w-6 shrink-0 items-center justify-center rounded-full text-xs font-semibold ${
                  done || active
                    ? "bg-[var(--accent)] text-[var(--accent-ink)]"
                    : "border border-[var(--border)] bg-[var(--surface-subtle)] text-[var(--ink-subtle)]"
                }`}
              >
                {done ? <Check className="h-3.5 w-3.5" aria-hidden="true" /> : item.num}
              </span>
              <span
                className={`truncate text-xs font-medium ${
                  active ? "text-[var(--ink)]" : "text-[var(--ink-subtle)]"
                }`}
              >
                {item.label}
              </span>
            </div>
          );
        })}
      </div>

      {errorMessage ? (
        <div
          role="alert"
          className="flex items-start gap-2.5 rounded-xl border border-[var(--danger-border)] bg-[var(--danger-soft)] px-3.5 py-3 text-sm text-[var(--danger-ink)]"
        >
          <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
          <span>{errorMessage}</span>
        </div>
      ) : null}

      {step === "password" ? (
        <form onSubmit={handleEnableSubmit} className="space-y-4">
          <div className="rounded-xl border border-[var(--border)] bg-[var(--surface-subtle)] px-3.5 py-3 text-xs leading-relaxed text-[var(--ink-muted)]">
            Masuk sebagai <strong className="text-[var(--ink)]">{userEmail}</strong>.
            Untuk melindungi pembuatan kunci Authenticator, konfirmasi kata sandi
            akun Anda terlebih dahulu.
          </div>

          <div className="space-y-1.5">
            <label
              htmlFor="mfa-current-password"
              className="block text-sm font-medium text-[var(--ink)]"
            >
              Kata Sandi Saat Ini
            </label>
            <div className="relative">
              <input
                id="mfa-current-password"
                type={showPassword ? "text" : "password"}
                autoComplete="current-password"
                required
                autoFocus
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="Masukkan kata sandi akun Anda"
                className="sso-input pr-10"
              />
              <button
                type="button"
                onClick={() => setShowPassword((prev) => !prev)}
                aria-label={
                  showPassword
                    ? "Sembunyikan kata sandi"
                    : "Tampilkan kata sandi"
                }
                className="absolute inset-y-0 right-0 inline-flex w-10 items-center justify-center text-[var(--ink-subtle)] hover:text-[var(--ink)] cursor-pointer"
              >
                {showPassword ? (
                  <EyeOff className="h-4 w-4" aria-hidden="true" />
                ) : (
                  <Eye className="h-4 w-4" aria-hidden="true" />
                )}
              </button>
            </div>
          </div>

          <button
            type="submit"
            disabled={loading || !password}
            className="sso-btn-primary w-full"
          >
            {loading ? (
              <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
            ) : (
              <ShieldCheck className="h-4 w-4" aria-hidden="true" />
            )}
            <span>{loading ? "Menyiapkan QR..." : "Buat Kode QR Authenticator"}</span>
          </button>
        </form>
      ) : null}

      {step === "verify" ? (
        <form onSubmit={handleVerifyTotp} className="space-y-5">
          <div className="flex flex-col items-center gap-4 rounded-xl border border-[var(--border)] bg-[var(--surface-subtle)] p-4 sm:flex-row sm:items-start">
            {qrDataUrl ? (
              <div className="shrink-0 rounded-xl border border-[#e5e7eb] bg-white p-2.5">
                {/* eslint-disable-next-line @next/next/no-img-element -- local data URL generated by qrcode */}
                <img
                  src={qrDataUrl}
                  alt="Kode QR untuk aplikasi Authenticator"
                  width={168}
                  height={168}
                  className="h-[168px] w-[168px]"
                />
              </div>
            ) : null}

            <div className="min-w-0 flex-1 space-y-3 text-xs leading-relaxed text-[var(--ink-muted)]">
              <p>
                Pindai kode QR menggunakan{" "}
                <strong className="text-[var(--ink)]">Google Authenticator</strong>,{" "}
                <strong className="text-[var(--ink)]">Authy</strong>, atau{" "}
                <strong className="text-[var(--ink)]">1Password</strong>.
              </p>

              {manualSecret ? (
                <div className="space-y-1.5">
                  <p className="font-medium text-[var(--ink)]">
                    Atau masukkan kunci manual (Base32):
                  </p>
                  <div className="flex items-center gap-2 rounded-lg border border-[var(--border)] bg-[var(--surface)] px-2.5 py-2">
                    <code className="min-w-0 flex-1 break-all font-mono text-[11px] text-[var(--ink)]">
                      {manualSecret}
                    </code>
                    <button
                      type="button"
                      onClick={() => copyText(manualSecret, "secret")}
                      aria-label="Salin kunci manual Base32"
                      className="inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-md border border-[var(--border)] text-[var(--ink-muted)] hover:bg-[var(--surface-subtle)] hover:text-[var(--ink)] cursor-pointer"
                    >
                      {copiedSecret ? (
                        <Check className="h-3.5 w-3.5 text-[var(--accent)]" aria-hidden="true" />
                      ) : (
                        <Copy className="h-3.5 w-3.5" aria-hidden="true" />
                      )}
                    </button>
                  </div>
                </div>
              ) : null}
            </div>
          </div>

          <div className="space-y-2">
            <label className="block text-sm font-medium text-[var(--ink)]">
              Masukkan 6 Digit Kode Pertama untuk Konfirmasi
            </label>
            <TotpCodeInput
              value={totpCode}
              onChange={setTotpCode}
              disabled={loading}
              idPrefix="setup-totp"
            />
          </div>

          <button
            type="submit"
            disabled={loading || totpCode.length !== 6}
            className="sso-btn-primary w-full"
          >
            {loading ? (
              <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
            ) : (
              <CheckCircle2 className="h-4 w-4" aria-hidden="true" />
            )}
            <span>{loading ? "Memverifikasi..." : "Verifikasi & Aktifkan 2FA"}</span>
          </button>
        </form>
      ) : null}

      {step === "backup" ? (
        <div className="space-y-5">
          <div className="flex items-start gap-2.5 rounded-xl border border-[var(--amber-border)] bg-[var(--amber-soft)] px-3.5 py-3 text-xs leading-relaxed text-[var(--amber-ink)]">
            <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
            <span>
              Simpan 10 kode pemulihan ini <strong>sekarang</strong>. Kode hanya
              ditampilkan satu kali dan dibutuhkan bila ponsel Anda hilang.
            </span>
          </div>

          <div className="grid grid-cols-2 gap-2 rounded-xl border border-[var(--border)] bg-[var(--surface-subtle)] p-3.5">
            {backupCodes.map((code, idx) => (
              <div
                key={code}
                className="flex items-center justify-between rounded-lg border border-[var(--border)] bg-[var(--surface)] px-3 py-2 font-mono text-xs text-[var(--ink)] sm:text-[13px]"
              >
                <span className="text-[10px] text-[var(--ink-subtle)]">
                  {String(idx + 1).padStart(2, "0")}
                </span>
                <span className="font-medium tracking-wider">{code}</span>
              </div>
            ))}
          </div>

          <div className="grid grid-cols-2 gap-2.5">
            <button
              type="button"
              onClick={() => copyText(backupCodes.join("\n"), "codes")}
              className="sso-btn-secondary w-full"
            >
              {copiedCodes ? (
                <Check className="h-4 w-4 text-[var(--accent)]" aria-hidden="true" />
              ) : (
                <Copy className="h-4 w-4" aria-hidden="true" />
              )}
              <span>{copiedCodes ? "Tersalin" : "Salin Semua"}</span>
            </button>
            <button
              type="button"
              onClick={downloadBackupCodes}
              className="sso-btn-secondary w-full"
            >
              <Download className="h-4 w-4" aria-hidden="true" />
              <span>Unduh .txt</span>
            </button>
          </div>

          <label className="flex cursor-pointer items-start gap-2.5 rounded-xl border border-[var(--border)] bg-[var(--surface-subtle)] p-3.5 text-sm text-[var(--ink)]">
            <input
              type="checkbox"
              checked={savedConfirmed}
              onChange={(e) => setSavedConfirmed(e.target.checked)}
              className="mt-1 h-4 w-4 accent-[var(--accent)] cursor-pointer"
            />
            <span className="text-xs leading-relaxed">
              Saya sudah menyimpan 10 kode pemulihan ini di tempat yang aman dan
              memahami setiap kode hanya dapat dipakai satu kali.
            </span>
          </label>

          <button
            type="button"
            disabled={!savedConfirmed}
            onClick={handleFinish}
            className="sso-btn-primary w-full"
          >
            <span>Masuk ke Portal</span>
          </button>
        </div>
      ) : null}

      <div className="flex justify-end border-t border-[var(--border)] pt-4">
        <button
          type="button"
          onClick={handleSignOut}
          className="inline-flex items-center gap-1.5 text-xs font-medium text-[var(--ink-muted)] hover:text-[var(--ink)] cursor-pointer"
        >
          <LogOut className="h-3.5 w-3.5" aria-hidden="true" />
          <span>Keluar dari akun ini</span>
        </button>
      </div>
    </div>
  );
}
