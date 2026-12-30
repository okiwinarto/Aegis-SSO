"use client";

import { useRouter } from "next/navigation";
import { useState, type FormEvent } from "react";
import { AlertCircle, CheckCircle2, Eye, EyeOff, Loader2 } from "lucide-react";
import { sanitizeRedirectPath } from "@/lib/auth/redirects";

interface AcceptInviteFormProps {
  token: string;
  email: string;
  initialName: string;
  userType: "internal" | "external";
  expiresAtLabel: string;
}

const MIN_LEN = 12;
const MAX_LEN = 128;

export function AcceptInviteForm({
  token,
  email,
  initialName,
  userType,
  expiresAtLabel,
}: AcceptInviteFormProps) {
  const router = useRouter();
  const [name, setName] = useState(initialName);
  const [password, setPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [loading, setLoading] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  const lengthValid = password.length >= MIN_LEN && password.length <= MAX_LEN;
  const matches = password.length > 0 && password === confirmPassword;

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setErrorMessage(null);

    if (!name.trim()) {
      setErrorMessage("Nama lengkap wajib diisi.");
      return;
    }
    if (password.length < MIN_LEN) {
      setErrorMessage(`Kata sandi minimal ${MIN_LEN} karakter.`);
      return;
    }
    if (password.length > MAX_LEN) {
      setErrorMessage(`Kata sandi maksimal ${MAX_LEN} karakter.`);
      return;
    }
    if (password !== confirmPassword) {
      setErrorMessage("Konfirmasi kata sandi tidak sama.");
      return;
    }

    setLoading(true);
    try {
      const response = await fetch("/api/invites/accept", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          token,
          name: name.trim(),
          password,
        }),
      });

      const data = (await response.json().catch(() => ({}))) as {
        ok?: boolean;
        redirectTo?: string;
        error?: string;
      };

      if (!response.ok || !data.ok) {
        setErrorMessage(
          data.error ?? "Aktivasi akun gagal. Silakan coba beberapa saat lagi.",
        );
        return;
      }

      const target = sanitizeRedirectPath(data.redirectTo, "/setup-mfa");
      router.push(target);
      router.refresh();
    } catch {
      setErrorMessage("Tidak dapat terhubung ke server. Periksa koneksi Anda.");
    } finally {
      setLoading(false);
    }
  }

  return (
    <form onSubmit={handleSubmit} className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-[var(--border)] bg-[var(--surface-subtle)] px-3.5 py-3 text-xs">
        <div className="min-w-0">
          <p className="text-[var(--ink-subtle)]">Email Undangan</p>
          <p className="truncate font-semibold text-[var(--ink)]">{email}</p>
        </div>
        <span
          className={`inline-flex items-center rounded-full border px-2.5 py-0.5 text-[11px] font-semibold ${
            userType === "internal"
              ? "border-[var(--accent-border)] bg-[var(--accent-soft)] text-[var(--accent)]"
              : "border-[var(--amber-border)] bg-[var(--amber-soft)] text-[var(--amber-ink)]"
          }`}
        >
          {userType === "internal" ? "Tim Internal" : "Mitra Eksternal"}
        </span>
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

      <div className="space-y-1.5">
        <label
          htmlFor="invite-name"
          className="block text-sm font-medium text-[var(--ink)]"
        >
          Nama Lengkap
        </label>
        <input
          id="invite-name"
          type="text"
          autoComplete="name"
          required
          maxLength={120}
          value={name}
          onChange={(e) => setName(e.target.value)}
          className="sso-input"
        />
      </div>

      <div className="space-y-1.5">
        <label
          htmlFor="invite-password"
          className="block text-sm font-medium text-[var(--ink)]"
        >
          Buat Kata Sandi Baru
        </label>
        <div className="relative">
          <input
            id="invite-password"
            type={showPassword ? "text" : "password"}
            autoComplete="new-password"
            required
            minLength={MIN_LEN}
            maxLength={MAX_LEN}
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            placeholder="Minimal 12 karakter"
            className="sso-input pr-10"
          />
          <button
            type="button"
            onClick={() => setShowPassword((prev) => !prev)}
            aria-label={
              showPassword ? "Sembunyikan kata sandi" : "Tampilkan kata sandi"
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
        <p className="flex items-center gap-1.5 text-xs text-[var(--ink-muted)]">
          <CheckCircle2
            className={`h-3.5 w-3.5 ${
              lengthValid ? "text-[var(--accent)]" : "text-[var(--ink-subtle)]"
            }`}
            aria-hidden="true"
          />
          <span>
            Panjang 12–128 karakter ({password.length}/{MAX_LEN})
          </span>
        </p>
      </div>

      <div className="space-y-1.5">
        <label
          htmlFor="invite-password-confirm"
          className="block text-sm font-medium text-[var(--ink)]"
        >
          Konfirmasi Kata Sandi
        </label>
        <input
          id="invite-password-confirm"
          type={showPassword ? "text" : "password"}
          autoComplete="new-password"
          required
          minLength={MIN_LEN}
          maxLength={MAX_LEN}
          value={confirmPassword}
          onChange={(e) => setConfirmPassword(e.target.value)}
          placeholder="Ulangi kata sandi"
          className="sso-input"
        />
        {confirmPassword.length > 0 && !matches ? (
          <p className="text-xs text-[var(--danger-ink)]">
            Konfirmasi kata sandi belum sesuai.
          </p>
        ) : null}
      </div>

      <button
        type="submit"
        disabled={loading || !lengthValid || !matches}
        className="sso-btn-primary w-full"
      >
        {loading ? (
          <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
        ) : null}
        <span>{loading ? "Mengaktifkan..." : "Aktifkan Akun & Atur 2FA"}</span>
      </button>

      <p className="text-center text-[11px] text-[var(--ink-subtle)]">
        Tautan undangan berlaku sampai {expiresAtLabel}.
      </p>
    </form>
  );
}
