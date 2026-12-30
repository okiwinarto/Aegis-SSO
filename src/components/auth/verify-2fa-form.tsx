"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useState, type FormEvent } from "react";
import {
  AlertCircle,
  ArrowLeft,
  LifeBuoy,
  Loader2,
  ShieldCheck,
} from "lucide-react";
import { authClient } from "@/lib/auth/client";
import { sanitizeRedirectPath } from "@/lib/auth/redirects";
import { PENDING_NEXT_STORAGE_KEY } from "./login-form";
import { TotpCodeInput } from "./totp-code-input";

interface Verify2faFormProps {
  queryNext?: string | null;
}

function resolveAndClearNext(queryNext?: string | null): string {
  let candidate = queryNext ?? null;
  if (!candidate) {
    try {
      candidate = window.sessionStorage.getItem(PENDING_NEXT_STORAGE_KEY);
    } catch {
      candidate = null;
    }
  }
  try {
    window.sessionStorage.removeItem(PENDING_NEXT_STORAGE_KEY);
  } catch {
    // Ignore storage errors
  }
  return sanitizeRedirectPath(candidate, "/portal");
}

export function Verify2faForm({ queryNext = null }: Verify2faFormProps) {
  const router = useRouter();
  const [useBackupCode, setUseBackupCode] = useState(false);
  const [totpCode, setTotpCode] = useState("");
  const [backupCode, setBackupCode] = useState("");
  const [loading, setLoading] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setErrorMessage(null);

    if (!useBackupCode && totpCode.length !== 6) {
      setErrorMessage("Masukkan 6 digit kode dari aplikasi Authenticator.");
      return;
    }
    if (useBackupCode && backupCode.trim().length < 6) {
      setErrorMessage("Masukkan kode pemulihan (backup code) Anda.");
      return;
    }

    setLoading(true);
    try {
      // Never pass trustDevice: TOTP is mandatory on every non-Passkey sign-in
      const result = useBackupCode
        ? await authClient.twoFactor.verifyBackupCode({
            code: backupCode.trim(),
          })
        : await authClient.twoFactor.verifyTotp({
            code: totpCode,
          });

      if (result.error) {
        const code =
          "code" in result.error && typeof result.error.code === "string"
            ? result.error.code
            : "";
        if (code === "INVALID_TWO_FACTOR_COOKIE") {
          setErrorMessage(
            "Sesi verifikasi sudah kedaluwarsa. Silakan kembali ke halaman login dan masuk ulang.",
          );
        } else if (code === "ACCOUNT_TEMPORARILY_LOCKED") {
          setErrorMessage(
            "Terlalu banyak percobaan gagal. Akun dikunci sementara selama 15 menit.",
          );
        } else if (useBackupCode) {
          setErrorMessage(
            "Kode pemulihan tidak cocok atau sudah pernah digunakan.",
          );
        } else {
          setErrorMessage(
            "Kode 6 digit tidak valid. Pastikan jam pada ponsel Anda sudah sinkron otomatis.",
          );
        }
        return;
      }

      const destination = resolveAndClearNext(queryNext);
      if (destination.startsWith("/api/")) {
        // Full-page navigation required so OIDC /oauth2/authorize 302 redirects avoid RSC fetch/CORS failures
        window.location.assign(destination);
        return;
      }
      router.push(destination);
      router.refresh();
    } catch {
      setErrorMessage("Gagal memverifikasi kode. Silakan coba kembali.");
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="space-y-6">
      {errorMessage ? (
        <div
          role="alert"
          className="flex items-start gap-2.5 rounded-xl border border-[var(--danger-border)] bg-[var(--danger-soft)] px-3.5 py-3 text-sm text-[var(--danger-ink)]"
        >
          <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
          <span>{errorMessage}</span>
        </div>
      ) : null}

      <form onSubmit={handleSubmit} className="space-y-5">
        {useBackupCode ? (
          <div className="space-y-1.5">
            <label
              htmlFor="backup-code-input"
              className="block text-sm font-medium text-[var(--ink)]"
            >
              Kode Pemulihan (Backup Recovery Code)
            </label>
            <input
              id="backup-code-input"
              type="text"
              autoComplete="one-time-code"
              autoFocus
              value={backupCode}
              onChange={(e) => setBackupCode(e.target.value)}
              placeholder="Contoh: xxxxx-xxxxx"
              className="sso-input font-mono tracking-wider"
            />
            <p className="text-xs text-[var(--ink-muted)]">
              Setiap kode pemulihan hanya dapat digunakan satu kali.
            </p>
          </div>
        ) : (
          <div className="space-y-2.5">
            <label className="block text-sm font-medium text-[var(--ink)]">
              Kode 6 Digit Authenticator App
            </label>
            <TotpCodeInput
              value={totpCode}
              onChange={setTotpCode}
              disabled={loading}
              idPrefix="verify-totp"
            />
            <p className="text-xs text-[var(--ink-muted)]">
              Buka Google Authenticator, Authy, atau 1Password lalu masukkan
              atau tempel 6 digit terbaru.
            </p>
          </div>
        )}

        <button
          type="submit"
          disabled={
            loading ||
            (!useBackupCode && totpCode.length !== 6) ||
            (useBackupCode && backupCode.trim().length < 6)
          }
          className="sso-btn-primary w-full"
        >
          {loading ? (
            <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
          ) : (
            <ShieldCheck className="h-4 w-4" aria-hidden="true" />
          )}
          <span>{loading ? "Memverifikasi..." : "Verifikasi & Masuk"}</span>
        </button>
      </form>

      <div className="flex flex-wrap items-center justify-between gap-3 border-t border-[var(--border)] pt-4 text-xs">
        <button
          type="button"
          onClick={() => {
            setUseBackupCode((prev) => !prev);
            setErrorMessage(null);
          }}
          className="font-semibold text-[var(--accent)] hover:underline cursor-pointer"
        >
          {useBackupCode
            ? "Gunakan Kode Authenticator"
            : "Gunakan Kode Pemulihan (Backup Code)"}
        </button>

        <Link
          href="/login"
          className="inline-flex items-center gap-1.5 font-medium text-[var(--ink-muted)] hover:text-[var(--ink)]"
        >
          <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" />
          <span>Kembali ke Login</span>
        </Link>
      </div>

      <div className="rounded-xl border border-[var(--border)] bg-[var(--surface-subtle)] p-4 text-xs leading-relaxed text-[var(--ink-muted)]">
        <div className="flex items-start gap-2.5">
          <LifeBuoy
            className="mt-0.5 h-4 w-4 shrink-0 text-[var(--amber)]"
            aria-hidden="true"
          />
          <div className="space-y-1">
            <p className="font-semibold text-[var(--ink)]">
              Ponsel hilang atau aplikasi Authenticator terhapus?
            </p>
            <p>
              Gunakan salah satu dari 10 kode pemulihan yang Anda simpan saat
              aktivasi. Jika kode pemulihan juga tidak tersedia, hubungi admin
              SSO untuk melakukan <strong>Reset 2FA</strong>. Semua sesi aktif
              akan diakhiri dan Anda akan diminta mendaftarkan Authenticator
              baru saat masuk berikutnya.
            </p>
          </div>
        </div>
      </div>
    </div>
  );
}
