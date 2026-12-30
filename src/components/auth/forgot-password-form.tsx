"use client";

import Link from "next/link";
import { useState, type FormEvent } from "react";
import { ArrowLeft, CheckCircle2, Loader2, Mail } from "lucide-react";
import { authClient } from "@/lib/auth/client";

export function ForgotPasswordForm() {
  const [email, setEmail] = useState("");
  const [loading, setLoading] = useState(false);
  const [submitted, setSubmitted] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setErrorMessage(null);
    setLoading(true);

    try {
      const result = await authClient.requestPasswordReset({
        email: email.trim().toLowerCase(),
        redirectTo: "/reset-password",
      });
      if (result.error && result.error.status === 429) {
        setErrorMessage(
          "Terlalu banyak permintaan. Tunggu satu menit lalu coba lagi.",
        );
        return;
      }
      // Always show identical generic confirmation to prevent email enumeration
      setSubmitted(true);
    } catch {
      setSubmitted(true);
    } finally {
      setLoading(false);
    }
  }

  if (submitted) {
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
            <p className="font-semibold">Permintaan reset telah diproses</p>
            <p className="text-xs leading-relaxed text-[var(--ink-muted)]">
              Jika email tersebut terdaftar dan aktif di sistem, kami telah
              mengirimkan tautan pengaturan ulang kata sandi ke kotak masuk Anda.
              Periksa juga folder spam bila belum terlihat.
            </p>
          </div>
        </div>

        <Link href="/login" className="sso-btn-secondary w-full">
          <ArrowLeft className="h-4 w-4" aria-hidden="true" />
          <span>Kembali ke Login</span>
        </Link>
      </div>
    );
  }

  return (
    <form onSubmit={handleSubmit} className="space-y-4">
      {errorMessage ? (
        <div
          role="alert"
          className="rounded-xl border border-[var(--danger-border)] bg-[var(--danger-soft)] px-3.5 py-3 text-sm text-[var(--danger-ink)]"
        >
          {errorMessage}
        </div>
      ) : null}

      <div className="space-y-1.5">
        <label
          htmlFor="forgot-email"
          className="block text-sm font-medium text-[var(--ink)]"
        >
          Email Akun Terdaftar
        </label>
        <input
          id="forgot-email"
          type="email"
          autoComplete="email"
          required
          autoFocus
          value={email}
          onChange={(e) => setEmail(e.target.value)}
          placeholder="nama@domain.id"
          className="sso-input"
        />
      </div>

      <button type="submit" disabled={loading} className="sso-btn-primary w-full">
        {loading ? (
          <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
        ) : (
          <Mail className="h-4 w-4" aria-hidden="true" />
        )}
        <span>{loading ? "Mengirim..." : "Kirim Tautan Reset"}</span>
      </button>

      <div className="pt-2 text-center">
        <Link
          href="/login"
          className="inline-flex items-center gap-1.5 text-xs font-medium text-[var(--ink-muted)] hover:text-[var(--ink)]"
        >
          <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" />
          <span>Kembali ke Login</span>
        </Link>
      </div>
    </form>
  );
}
