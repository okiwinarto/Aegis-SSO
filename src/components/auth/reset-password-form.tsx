"use client";

import Link from "next/link";
import { useState, type FormEvent } from "react";
import { AlertCircle, CheckCircle2, Eye, EyeOff, Loader2 } from "lucide-react";
import { authClient } from "@/lib/auth/client";

const MIN_LEN = 12;
const MAX_LEN = 128;

export function ResetPasswordForm({ token }: { token: string }) {
  const [password, setPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [loading, setLoading] = useState(false);
  const [success, setSuccess] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  const lengthValid = password.length >= MIN_LEN && password.length <= MAX_LEN;
  const matches = password.length > 0 && password === confirmPassword;

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setErrorMessage(null);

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
      const result = await authClient.resetPassword({
        newPassword: password,
        token,
      });

      if (result.error) {
        setErrorMessage(
          "Tautan reset tidak valid atau sudah kedaluwarsa. Minta tautan baru.",
        );
        return;
      }

      setSuccess(true);
    } catch {
      setErrorMessage("Gagal memperbarui kata sandi. Silakan coba lagi.");
    } finally {
      setLoading(false);
    }
  }

  if (success) {
    return (
      <div className="space-y-5">
        <div
          role="status"
          className="flex items-start gap-2.5 rounded-xl border border-[var(--accent-border)] bg-[var(--accent-soft)] p-4 text-sm text-[var(--ink)]"
        >
          <CheckCircle2
            className="mt-0.5 h-4 w-4 shrink-0 text-[var(--accent)]"
            aria-hidden="true"
          />
          <div className="space-y-1">
            <p className="font-semibold">Kata sandi berhasil diperbarui</p>
            <p className="text-xs leading-relaxed text-[var(--ink-muted)]">
              Semua sesi lama telah diakhiri demi keamanan. Silakan masuk
              kembali menggunakan kata sandi baru Anda beserta kode Authenticator.
            </p>
          </div>
        </div>

        <Link href="/login" className="sso-btn-primary w-full">
          Masuk ke Akun
        </Link>
      </div>
    );
  }

  return (
    <form onSubmit={handleSubmit} className="space-y-4">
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
          htmlFor="reset-password"
          className="block text-sm font-medium text-[var(--ink)]"
        >
          Kata Sandi Baru
        </label>
        <div className="relative">
          <input
            id="reset-password"
            type={showPassword ? "text" : "password"}
            autoComplete="new-password"
            required
            autoFocus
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
        <p className="text-xs text-[var(--ink-muted)]">
          Panjang 12–128 karakter ({password.length}/{MAX_LEN}).
        </p>
      </div>

      <div className="space-y-1.5">
        <label
          htmlFor="reset-password-confirm"
          className="block text-sm font-medium text-[var(--ink)]"
        >
          Konfirmasi Kata Sandi Baru
        </label>
        <input
          id="reset-password-confirm"
          type={showPassword ? "text" : "password"}
          autoComplete="new-password"
          required
          minLength={MIN_LEN}
          maxLength={MAX_LEN}
          value={confirmPassword}
          onChange={(e) => setConfirmPassword(e.target.value)}
          placeholder="Ulangi kata sandi baru"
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
        <span>{loading ? "Menyimpan..." : "Simpan Kata Sandi Baru"}</span>
      </button>
    </form>
  );
}
