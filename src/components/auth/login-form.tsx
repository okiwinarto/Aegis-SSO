"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useMemo, useRef, useState, type FormEvent, type KeyboardEvent } from "react";
import {
  AlertCircle,
  CheckCircle2,
  Eye,
  EyeOff,
  Fingerprint,
  KeyRound,
  Loader2,
  Mail,
  ShieldCheck,
} from "lucide-react";
import { authClient } from "@/lib/auth/client";
import { PENDING_NEXT_STORAGE_KEY } from "@/lib/auth/redirects";
import { TotpCodeInput } from "./totp-code-input";

export { PENDING_NEXT_STORAGE_KEY };

type LoginTab = "password" | "magic-link" | "email-otp" | "passkey";

export interface LoginAuthMethodFlags {
  magicLinkEnabled: boolean;
  emailOtpEnabled: boolean;
  passkeyEnabled: boolean;
  googleEnabled: boolean;
}

interface LoginFormProps {
  nextPath: string;
  authMethods: LoginAuthMethodFlags;
  initialError?: string | null;
  activated?: boolean;
}

function savePendingNext(path: string) {
  try {
    window.sessionStorage.setItem(PENDING_NEXT_STORAGE_KEY, path);
  } catch {
    // Ignore storage errors
  }
}

export function LoginForm({
  nextPath,
  authMethods,
  initialError = null,
  activated = false,
}: LoginFormProps) {
  const router = useRouter();
  const tabRefs = useRef<Array<HTMLButtonElement | null>>([]);

  const tabs = useMemo<Array<{ id: LoginTab; label: string }>>(() => {
    const list: Array<{ id: LoginTab; label: string }> = [
      { id: "password", label: "Password" },
    ];
    if (authMethods.magicLinkEnabled) {
      list.push({ id: "magic-link", label: "Magic Link" });
    }
    if (authMethods.emailOtpEnabled) {
      list.push({ id: "email-otp", label: "OTP Email" });
    }
    if (authMethods.passkeyEnabled) {
      list.push({ id: "passkey", label: "Passkey" });
    }
    return list;
  }, [
    authMethods.magicLinkEnabled,
    authMethods.emailOtpEnabled,
    authMethods.passkeyEnabled,
  ]);

  const [activeTab, setActiveTab] = useState<LoginTab>("password");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);

  const [magicLinkSent, setMagicLinkSent] = useState(false);
  const [otpSent, setOtpSent] = useState(false);
  const [otpCode, setOtpCode] = useState("");

  const [loading, setLoading] = useState(false);
  const [googleLoading, setGoogleLoading] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(initialError);

  const effectiveTab: LoginTab = tabs.some((t) => t.id === activeTab)
    ? activeTab
    : "password";

  function switchTab(next: LoginTab) {
    setActiveTab(next);
    setErrorMessage(null);
  }

  function handleTabKeyDown(
    idx: number,
    event: KeyboardEvent<HTMLButtonElement>,
  ) {
    let nextIdx: number | null = null;
    if (event.key === "ArrowRight") nextIdx = (idx + 1) % tabs.length;
    if (event.key === "ArrowLeft")
      nextIdx = (idx - 1 + tabs.length) % tabs.length;
    if (event.key === "Home") nextIdx = 0;
    if (event.key === "End") nextIdx = tabs.length - 1;
    if (nextIdx !== null) {
      event.preventDefault();
      const target = tabs[nextIdx];
      if (target) {
        switchTab(target.id);
        tabRefs.current[nextIdx]?.focus();
      }
    }
  }

  async function handlePasswordSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setErrorMessage(null);
    setLoading(true);
    savePendingNext(nextPath);

    try {
      const result = await authClient.signIn.email({
        email: email.trim().toLowerCase(),
        password,
      });

      if (result.error) {
        setErrorMessage(
          "Email atau kata sandi tidak cocok, atau akun belum aktif.",
        );
        return;
      }

      const payload = result.data as
        | {
            twoFactorRedirect?: boolean;
            user?: { twoFactorEnabled?: boolean | null };
          }
        | null
        | undefined;

      if (payload?.twoFactorRedirect) {
        router.push(`/login/verify-2fa?next=${encodeURIComponent(nextPath)}`);
        return;
      }

      if (payload?.user?.twoFactorEnabled !== true) {
        router.push(`/setup-mfa?next=${encodeURIComponent(nextPath)}`);
        return;
      }

      if (nextPath.startsWith("/api/")) {
        window.location.assign(nextPath);
        return;
      }
      router.push(nextPath);
      router.refresh();
    } catch {
      setErrorMessage("Tidak dapat terhubung ke layanan autentikasi.");
    } finally {
      setLoading(false);
    }
  }

  async function handleMagicLinkRequest(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setErrorMessage(null);
    setLoading(true);
    savePendingNext(nextPath);

    try {
      const result = await authClient.signIn.magicLink({
        email: email.trim().toLowerCase(),
        callbackURL: nextPath,
      });
      if (result.error) {
        if (result.error.status === 429) {
          setErrorMessage(
            "Terlalu banyak permintaan. Tunggu satu menit lalu coba lagi.",
          );
          return;
        }
        if (result.error.status === 403) {
          setErrorMessage(
            "Metode Magic Link sedang dinonaktifkan oleh administrator.",
          );
          return;
        }
      }
      setMagicLinkSent(true);
    } catch {
      setErrorMessage("Gagal memproses permintaan. Silakan coba kembali.");
    } finally {
      setLoading(false);
    }
  }

  async function handleEmailOtpRequest(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setErrorMessage(null);
    setLoading(true);
    savePendingNext(nextPath);

    try {
      const result = await authClient.emailOtp.sendVerificationOtp({
        email: email.trim().toLowerCase(),
        type: "sign-in",
      });
      if (result.error) {
        if (result.error.status === 429) {
          setErrorMessage(
            "Terlalu banyak permintaan. Tunggu satu menit lalu coba lagi.",
          );
          return;
        }
        if (result.error.status === 403) {
          setErrorMessage(
            "Metode OTP Email sedang dinonaktifkan oleh administrator.",
          );
          return;
        }
      }
      setOtpSent(true);
      setOtpCode("");
    } catch {
      setErrorMessage("Gagal mengirim kode OTP. Silakan coba kembali.");
    } finally {
      setLoading(false);
    }
  }

  async function handleEmailOtpVerify(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (otpCode.length !== 6) {
      setErrorMessage("Masukkan 6 digit kode OTP dari email Anda.");
      return;
    }

    setErrorMessage(null);
    setLoading(true);
    savePendingNext(nextPath);

    try {
      const result = await authClient.signIn.emailOtp({
        email: email.trim().toLowerCase(),
        otp: otpCode,
      });

      if (result.error) {
        if (result.error.status === 403) {
          setErrorMessage(
            "Metode OTP Email sedang dinonaktifkan oleh administrator atau akun tidak aktif.",
          );
          return;
        }
        setErrorMessage("Kode OTP tidak valid atau sudah kedaluwarsa.");
        return;
      }

      const payload = result.data as
        | {
            twoFactorRedirect?: boolean;
            user?: { twoFactorEnabled?: boolean | null };
          }
        | null
        | undefined;

      if (payload?.twoFactorRedirect) {
        router.push(`/login/verify-2fa?next=${encodeURIComponent(nextPath)}`);
        return;
      }

      if (payload?.user?.twoFactorEnabled !== true) {
        router.push(`/setup-mfa?next=${encodeURIComponent(nextPath)}`);
        return;
      }

      if (nextPath.startsWith("/api/")) {
        window.location.assign(nextPath);
        return;
      }
      router.push(nextPath);
      router.refresh();
    } catch {
      setErrorMessage("Gagal memverifikasi kode OTP. Silakan coba lagi.");
    } finally {
      setLoading(false);
    }
  }

  async function handlePasskeySignIn() {
    setErrorMessage(null);
    setLoading(true);
    savePendingNext(nextPath);

    try {
      const result = await authClient.signIn.passkey();
      if (result.error) {
        if (result.error.status === 403) {
          setErrorMessage(
            "Metode Passkey sedang dinonaktifkan oleh administrator.",
          );
          return;
        }
        setErrorMessage(
          "Autentikasi Passkey dibatalkan atau perangkat belum terdaftar.",
        );
        return;
      }
      if (nextPath.startsWith("/api/")) {
        window.location.assign(nextPath);
        return;
      }
      router.push(nextPath);
      router.refresh();
    } catch {
      setErrorMessage(
        "Passkey tidak tersedia pada perangkat atau browser ini.",
      );
    } finally {
      setLoading(false);
    }
  }

  async function handleGoogleSignIn() {
    setErrorMessage(null);
    setGoogleLoading(true);
    savePendingNext(nextPath);

    try {
      const result = await authClient.signIn.social({
        provider: "google",
        callbackURL: nextPath,
        errorCallbackURL: "/login?error=google",
      });
      if (result.error) {
        setErrorMessage(
          result.error.status === 403
            ? "Login Google sedang dinonaktifkan oleh administrator."
            : "Login Google hanya tersedia untuk email terdaftar yang sama persis.",
        );
        setGoogleLoading(false);
      }
    } catch {
      setErrorMessage("Gagal membuka halaman login Google.");
      setGoogleLoading(false);
    }
  }

  const forgotHref =
    nextPath && nextPath !== "/portal"
      ? `/forgot-password?next=${encodeURIComponent(nextPath)}`
      : "/forgot-password";

  const tabGridClass =
    tabs.length === 2
      ? "grid-cols-2"
      : tabs.length === 3
        ? "grid-cols-3"
        : "grid-cols-2 sm:grid-cols-4";

  return (
    <div className="space-y-5">
      {activated ? (
        <div
          role="status"
          className="flex items-start gap-2.5 rounded-xl border border-[var(--accent-border)] bg-[var(--accent-soft)] px-3.5 py-3 text-sm text-[var(--ink)]"
        >
          <CheckCircle2
            className="mt-0.5 h-4 w-4 shrink-0 text-[var(--accent)]"
            aria-hidden="true"
          />
          <span>
            Akun Anda sudah aktif. Silakan masuk menggunakan email dan kata sandi
            baru untuk menyelesaikan pengaturan 2FA.
          </span>
        </div>
      ) : null}

      {errorMessage ? (
        <div
          role="alert"
          className="flex items-start gap-2.5 rounded-xl border border-[var(--danger-border)] bg-[var(--danger-soft)] px-3.5 py-3 text-sm text-[var(--danger-ink)]"
        >
          <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
          <span>{errorMessage}</span>
        </div>
      ) : null}

      {tabs.length > 1 ? (
        <div
          role="tablist"
          aria-label="Metode masuk"
          className={`grid ${tabGridClass} gap-1 rounded-xl border border-[var(--border)] bg-[var(--surface-subtle)] p-1`}
        >
          {tabs.map((tab, idx) => {
            const selected = effectiveTab === tab.id;
            return (
              <button
                key={tab.id}
                ref={(el) => {
                  tabRefs.current[idx] = el;
                }}
                type="button"
                role="tab"
                id={`tab-${tab.id}`}
                aria-selected={selected}
                aria-controls={`panel-${tab.id}`}
                tabIndex={selected ? 0 : -1}
                onClick={() => switchTab(tab.id)}
                onKeyDown={(e) => handleTabKeyDown(idx, e)}
                className={`rounded-lg px-2 py-2 text-xs font-semibold transition-colors focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[var(--accent)] sm:text-[13px] cursor-pointer ${
                  selected
                    ? "border border-[var(--border)] bg-[var(--surface)] text-[var(--ink)] shadow-xs"
                    : "border border-transparent text-[var(--ink-muted)] hover:text-[var(--ink)]"
                }`}
              >
                {tab.label}
              </button>
            );
          })}
        </div>
      ) : null}

      {effectiveTab === "password" ? (
        <form
          id="panel-password"
          role={tabs.length > 1 ? "tabpanel" : undefined}
          aria-labelledby={tabs.length > 1 ? "tab-password" : undefined}
          onSubmit={handlePasswordSubmit}
          className="space-y-4"
        >
          <div className="space-y-1.5">
            <label
              htmlFor="login-email"
              className="block text-sm font-medium text-[var(--ink)]"
            >
              Email Terdaftar
            </label>
            <input
              id="login-email"
              name="email"
              type="email"
              autoComplete="email"
              required
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              placeholder="nama@domain.id"
              className="sso-input"
            />
          </div>

          <div className="space-y-1.5">
            <div className="flex items-center justify-between">
              <label
                htmlFor="login-password"
                className="block text-sm font-medium text-[var(--ink)]"
              >
                Kata Sandi
              </label>
              <Link
                href={forgotHref}
                className="text-xs font-medium text-[var(--accent)] hover:underline"
              >
                Lupa kata sandi?
              </Link>
            </div>
            <div className="relative">
              <input
                id="login-password"
                name="password"
                type={showPassword ? "text" : "password"}
                autoComplete="current-password"
                required
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="Masukkan kata sandi"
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
            disabled={loading || googleLoading}
            className="sso-btn-primary w-full"
          >
            {loading ? (
              <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
            ) : (
              <KeyRound className="h-4 w-4" aria-hidden="true" />
            )}
            <span>{loading ? "Memeriksa..." : "Lanjut ke Verifikasi 2FA"}</span>
          </button>
        </form>
      ) : null}

      {effectiveTab === "magic-link" && authMethods.magicLinkEnabled ? (
        <div
          id="panel-magic-link"
          role="tabpanel"
          aria-labelledby="tab-magic-link"
          className="space-y-4"
        >
          {magicLinkSent ? (
            <div
              role="status"
              className="space-y-3 rounded-xl border border-[var(--accent-border)] bg-[var(--accent-soft)] p-4 text-sm text-[var(--ink)]"
            >
              <div className="flex items-start gap-2.5">
                <CheckCircle2
                  className="mt-0.5 h-4 w-4 shrink-0 text-[var(--accent)]"
                  aria-hidden="true"
                />
                <div className="space-y-1">
                  <p className="font-semibold">Tautan masuk sudah diproses</p>
                  <p className="text-xs leading-relaxed text-[var(--ink-muted)]">
                    Jika alamat email terdaftar dan aktif, tautan masuk berlaku
                    10 menit akan dikirim. Setelah diklik, Anda tetap diminta
                    memasukkan kode Authenticator App (TOTP).
                  </p>
                </div>
              </div>
              <button
                type="button"
                onClick={() => setMagicLinkSent(false)}
                className="text-xs font-semibold text-[var(--accent)] hover:underline cursor-pointer"
              >
                Kirim ulang ke email lain
              </button>
            </div>
          ) : (
            <form onSubmit={handleMagicLinkRequest} className="space-y-4">
              <div className="space-y-1.5">
                <label
                  htmlFor="magic-link-email"
                  className="block text-sm font-medium text-[var(--ink)]"
                >
                  Email Terdaftar
                </label>
                <input
                  id="magic-link-email"
                  name="email"
                  type="email"
                  autoComplete="email"
                  required
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="nama@domain.id"
                  className="sso-input"
                />
              </div>
              <p className="text-xs leading-relaxed text-[var(--ink-muted)]">
                Kami akan mengirim tautan masuk sekali pakai yang berlaku 10
                menit. Verifikasi Authenticator App (TOTP) tetap wajib
                setelahnya.
              </p>
              <button
                type="submit"
                disabled={loading || googleLoading}
                className="sso-btn-primary w-full"
              >
                {loading ? (
                  <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
                ) : (
                  <Mail className="h-4 w-4" aria-hidden="true" />
                )}
                <span>Kirim Magic Link</span>
              </button>
            </form>
          )}
        </div>
      ) : null}

      {effectiveTab === "email-otp" && authMethods.emailOtpEnabled ? (
        <div
          id="panel-email-otp"
          role="tabpanel"
          aria-labelledby="tab-email-otp"
          className="space-y-4"
        >
          {otpSent ? (
            <form onSubmit={handleEmailOtpVerify} className="space-y-4">
              <div
                role="status"
                className="rounded-xl border border-[var(--accent-border)] bg-[var(--accent-soft)] px-3.5 py-2.5 text-xs leading-relaxed text-[var(--ink-muted)]"
              >
                Jika email terdaftar dan aktif, kode OTP 6 digit telah dikirim.
                Setelah OTP valid, Anda tetap diminta verifikasi TOTP.
              </div>
              <div className="space-y-2">
                <label className="block text-sm font-medium text-[var(--ink)]">
                  Kode OTP Email
                </label>
                <TotpCodeInput
                  value={otpCode}
                  onChange={setOtpCode}
                  disabled={loading}
                  idPrefix="email-otp"
                />
              </div>
              <button
                type="submit"
                disabled={loading || otpCode.length !== 6}
                className="sso-btn-primary w-full"
              >
                {loading ? (
                  <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
                ) : (
                  <ShieldCheck className="h-4 w-4" aria-hidden="true" />
                )}
                <span>Verifikasi Kode OTP</span>
              </button>
              <button
                type="button"
                onClick={() => {
                  setOtpSent(false);
                  setOtpCode("");
                }}
                className="w-full text-center text-xs font-medium text-[var(--ink-muted)] hover:text-[var(--ink)] cursor-pointer"
              >
                Ganti email atau kirim ulang kode
              </button>
            </form>
          ) : (
            <form onSubmit={handleEmailOtpRequest} className="space-y-4">
              <div className="space-y-1.5">
                <label
                  htmlFor="email-otp-address"
                  className="block text-sm font-medium text-[var(--ink)]"
                >
                  Email Terdaftar
                </label>
                <input
                  id="email-otp-address"
                  name="email"
                  type="email"
                  autoComplete="email"
                  required
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="nama@domain.id"
                  className="sso-input"
                />
              </div>
              <p className="text-xs leading-relaxed text-[var(--ink-muted)]">
                Kami akan mengirim kode OTP 6 digit ke kotak masuk Anda.
                Verifikasi Authenticator App (TOTP) tetap wajib setelahnya.
              </p>
              <button
                type="submit"
                disabled={loading || googleLoading}
                className="sso-btn-primary w-full"
              >
                {loading ? (
                  <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
                ) : (
                  <Mail className="h-4 w-4" aria-hidden="true" />
                )}
                <span>Kirim Kode OTP</span>
              </button>
            </form>
          )}
        </div>
      ) : null}

      {effectiveTab === "passkey" && authMethods.passkeyEnabled ? (
        <div
          id="panel-passkey"
          role="tabpanel"
          aria-labelledby="tab-passkey"
          className="space-y-4"
        >
          <div className="rounded-xl border border-[var(--border)] bg-[var(--surface-subtle)] p-4 text-sm">
            <div className="flex items-start gap-3">
              <Fingerprint
                className="mt-0.5 h-5 w-5 shrink-0 text-[var(--accent)]"
                aria-hidden="true"
              />
              <div className="space-y-1">
                <p className="font-semibold text-[var(--ink)]">
                  Masuk cepat tanpa kode TOTP tambahan
                </p>
                <p className="text-xs leading-relaxed text-[var(--ink-muted)]">
                  Gunakan biometrik perangkat (Touch ID, Face ID, Windows Hello)
                  atau kunci keamanan yang sudah Anda daftarkan di menu Keamanan
                  Akun setelah aktivasi TOTP pertama.
                </p>
              </div>
            </div>
          </div>

          <button
            type="button"
            disabled={loading || googleLoading}
            onClick={handlePasskeySignIn}
            className="sso-btn-primary w-full"
          >
            {loading ? (
              <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
            ) : (
              <Fingerprint className="h-4 w-4" aria-hidden="true" />
            )}
            <span>{loading ? "Menunggu perangkat..." : "Masuk dengan Passkey"}</span>
          </button>
        </div>
      ) : null}

      {authMethods.googleEnabled ? (
        <div className="space-y-4 pt-1">
          <div className="relative flex items-center">
            <div className="flex-grow border-t border-[var(--border)]" />
            <span className="mx-3 text-[11px] font-medium tracking-wider text-[var(--ink-subtle)] uppercase">
              cadangan
            </span>
            <div className="flex-grow border-t border-[var(--border)]" />
          </div>

          <button
            type="button"
            disabled={loading || googleLoading}
            onClick={handleGoogleSignIn}
            className="sso-btn-secondary w-full"
          >
            {googleLoading ? (
              <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
            ) : (
              <svg
                width="16"
                height="16"
                viewBox="0 0 24 24"
                aria-hidden="true"
              >
                <path
                  fill="#4285F4"
                  d="M23.52 12.27c0-.85-.08-1.68-.22-2.48H12v4.69h6.46a5.52 5.52 0 0 1-2.4 3.62v3h3.88c2.27-2.09 3.58-5.17 3.58-8.83z"
                />
                <path
                  fill="#34A853"
                  d="M12 24c3.24 0 5.95-1.07 7.94-2.9l-3.88-3c-1.07.72-2.44 1.15-4.06 1.15-3.12 0-5.77-2.11-6.72-4.95H1.27v3.1A12 12 0 0 0 12 24z"
                />
                <path
                  fill="#FBBC05"
                  d="M5.28 14.3a7.2 7.2 0 0 1 0-4.6V6.6H1.27a12 12 0 0 0 0 10.8l4.01-3.1z"
                />
                <path
                  fill="#EA4335"
                  d="M12 4.75c1.76 0 3.34.6 4.58 1.8l3.44-3.44C17.95 1.19 15.24 0 12 0A12 12 0 0 0 1.27 6.6l4.01 3.1C6.23 6.86 8.88 4.75 12 4.75z"
                />
              </svg>
            )}
            <span>Masuk dengan Google (Email Terdaftar)</span>
          </button>
          <p className="text-center text-[11px] leading-relaxed text-[var(--ink-subtle)]">
            Hanya berlaku jika email Google sama persis dengan akun undangan
            Anda. Kode TOTP tetap diminta setelahnya.
          </p>
        </div>
      ) : null}
    </div>
  );
}
