"use client";

import Link from "next/link";
import { useEffect, useRef, useState } from "react";
import {
  AlertTriangle,
  ArrowLeft,
  CheckCircle2,
  ExternalLink,
  Loader2,
  ShieldCheck,
  Wrench,
} from "lucide-react";
import {
  isSafeIconUrl,
  isSafeLaunchUrl,
  sanitizeAccentColor,
} from "@/lib/portal/url";

export interface LaunchHandoffApp {
  slug: string;
  name: string;
  description: string | null;
  category: string;
  stackLabel: string | null;
  iconText: string;
  iconUrl: string | null;
  accentColor: string;
  mode: "sso" | "bookmark";
  launchUrl: string;
}

export interface LaunchHandoffCardProps {
  app: LaunchHandoffApp;
  role: string;
  isManual: boolean;
  isMaintenanceBypass: boolean;
  userEmail: string;
}

type PopupState = "preparing" | "opened" | "blocked";

export function LaunchHandoffCard({
  app,
  role,
  isManual,
  isMaintenanceBypass,
  userEmail,
}: LaunchHandoffCardProps) {
  const safeUrl = isSafeLaunchUrl(app.launchUrl) ? app.launchUrl : null;
  const safeIcon = isSafeIconUrl(app.iconUrl) ? app.iconUrl : null;
  const safeColor = sanitizeAccentColor(app.accentColor);
  const [popupState, setPopupState] = useState<PopupState>("preparing");
  const openedOnceRef = useRef(false);

  useEffect(() => {
    if (!safeUrl || openedOnceRef.current) {
      return;
    }

    const delayMs = isManual ? 1050 : 850;
    const timer = window.setTimeout(() => {
      if (openedOnceRef.current) {
        return;
      }
      openedOnceRef.current = true;
      const popup = window.open(safeUrl, "_blank", "noopener,noreferrer");
      if (!popup || popup.closed || typeof popup.closed === "undefined") {
        setPopupState("blocked");
      } else {
        setPopupState("opened");
      }
    }, delayMs);

    return () => window.clearTimeout(timer);
  }, [isManual, safeUrl]);

  if (!safeUrl) {
    return (
      <main className="editorial-card mx-auto w-full max-w-[540px] overflow-hidden rounded-2xl">
        <div className="accent-stripe" aria-hidden="true" />
        <div className="space-y-5 p-8 sm:p-10">
          <div className="inline-flex h-12 w-12 items-center justify-center rounded-xl border border-[var(--danger-border)] bg-[var(--danger-soft)]">
            <AlertTriangle className="h-6 w-6 text-[var(--danger)]" aria-hidden="true" />
          </div>
          <div className="space-y-2">
            <h1 className="text-xl font-bold tracking-tight text-[var(--ink)]">
              Alamat aplikasi tidak aman
            </h1>
            <p className="text-sm leading-relaxed text-[var(--ink-muted)]">
              Tautan tujuan untuk <strong>{app.name}</strong> tidak menggunakan
              protokol HTTP atau HTTPS yang valid. Hubungi admin untuk
              memperbarui konfigurasi aplikasi.
            </p>
          </div>
          <Link href="/portal" className="sso-btn-primary">
            <ArrowLeft className="h-4 w-4" aria-hidden="true" />
            <span>Kembali ke Portal</span>
          </Link>
        </div>
      </main>
    );
  }

  return (
    <main className="editorial-card mx-auto w-full max-w-[560px] overflow-hidden rounded-2xl">
      <div className="accent-stripe" aria-hidden="true" />
      <div className="space-y-6 p-8 sm:p-10">
        <div className="flex items-start justify-between gap-4">
          <div className="flex items-center gap-4">
            {safeIcon ? (
              <span className="inline-flex h-14 w-14 shrink-0 items-center justify-center overflow-hidden rounded-2xl border border-[var(--border)] bg-[var(--surface-subtle)]">
                {/* eslint-disable-next-line @next/next/no-img-element -- dynamic admin-configured icon URL */}
                <img
                  src={safeIcon}
                  alt={`Ikon ${app.name}`}
                  width={56}
                  height={56}
                  className="h-full w-full object-cover"
                />
              </span>
            ) : (
              <span
                className="inline-flex h-14 w-14 shrink-0 items-center justify-center rounded-2xl border text-lg font-bold tracking-tight"
                style={{
                  backgroundColor: `${safeColor}14`,
                  borderColor: `${safeColor}38`,
                  color: safeColor,
                }}
                aria-hidden="true"
              >
                {app.iconText.slice(0, 3).toUpperCase()}
              </span>
            )}
            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-2">
                <span
                  className={`inline-flex items-center rounded-full border px-2 py-0.5 text-[11px] font-semibold ${
                    isManual
                      ? "border-[var(--amber-border)] bg-[var(--amber-soft)] text-[var(--amber-ink)]"
                      : "border-[var(--accent-border)] bg-[var(--accent-soft)] text-[var(--accent)]"
                  }`}
                >
                  {isManual ? "Login Manual" : "SSO"}
                </span>
                <span className="rounded-md bg-[var(--surface-subtle)] px-2 py-0.5 font-mono text-[11px] font-medium text-[var(--ink-muted)]">
                  Peran: {role}
                </span>
              </div>
              <h1 className="mt-1.5 truncate text-xl font-bold tracking-tight text-[var(--ink)] sm:text-2xl">
                {app.name}
              </h1>
            </div>
          </div>
        </div>

        {isMaintenanceBypass ? (
          <div className="flex items-start gap-2.5 rounded-xl border border-[var(--amber-border)] bg-[var(--amber-soft)] px-3.5 py-3 text-xs leading-relaxed text-[var(--amber-ink)]">
            <Wrench className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
            <span>
              <strong>Mode Maintenance Aktif.</strong> Anda tetap dapat membuka
              aplikasi ini karena terdaftar sebagai admin aplikasi.
            </span>
          </div>
        ) : null}

        {isManual ? (
          <div className="space-y-3 rounded-xl border border-[var(--amber-border)] bg-[var(--amber-soft)]/70 p-4 text-sm text-[var(--amber-ink)]">
            <div className="flex items-start gap-2.5">
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
              <div className="space-y-1">
                <p className="font-semibold">
                  Aplikasi ini belum terhubung ke SSO penuh
                </p>
                <p className="text-xs leading-relaxed opacity-90">
                  Anda diarahkan ke halaman login masing-masing aplikasi.
                  Gunakan kredensial aplikasi tersebut hingga integrasi OIDC
                  diaktifkan.
                </p>
              </div>
            </div>
          </div>
        ) : (
          <div className="space-y-3 rounded-xl border border-[var(--border)] bg-[var(--surface-subtle)] p-4">
            <div className="flex items-center justify-between gap-3">
              <div className="flex items-center gap-2.5">
                {popupState === "preparing" ? (
                  <Loader2
                    className="h-4 w-4 animate-spin text-[var(--accent)]"
                    aria-hidden="true"
                  />
                ) : popupState === "opened" ? (
                  <CheckCircle2
                    className="h-4 w-4 text-[var(--accent)]"
                    aria-hidden="true"
                  />
                ) : (
                  <ShieldCheck
                    className="h-4 w-4 text-[var(--amber)]"
                    aria-hidden="true"
                  />
                )}
                <p className="text-sm font-semibold text-[var(--ink)]">
                  {popupState === "preparing"
                    ? "Menyiapkan Sesi SSO..."
                    : popupState === "opened"
                      ? "Aplikasi terbuka di tab baru"
                      : "Siap membuka aplikasi"}
                </p>
              </div>
              <span className="truncate font-mono text-[11px] text-[var(--ink-subtle)]">
                {userEmail}
              </span>
            </div>

            <div className="h-1.5 w-full overflow-hidden rounded-full bg-[var(--border)]">
              <div
                className={`h-full rounded-full bg-[var(--accent)] transition-all duration-700 ${
                  popupState === "preparing" ? "w-2/3 animate-pulse" : "w-full"
                }`}
              />
            </div>
          </div>
        )}

        {popupState === "blocked" ? (
          <div
            role="status"
            className="flex items-start gap-2.5 rounded-xl border border-[var(--amber-border)] bg-[var(--amber-soft)] px-3.5 py-3 text-xs leading-relaxed text-[var(--amber-ink)]"
          >
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
            <span>
              Browser memblokir pembukaan tab otomatis. Klik tombol{" "}
              <strong>Buka Aplikasi Sekarang</strong> di bawah ini untuk
              melanjutkan secara manual.
            </span>
          </div>
        ) : null}

        <div className="flex flex-col gap-3 border-t border-[var(--border)] pt-6 sm:flex-row sm:items-center sm:justify-between">
          <Link href="/portal" className="sso-btn-secondary">
            <ArrowLeft className="h-4 w-4" aria-hidden="true" />
            <span>Kembali ke Portal</span>
          </Link>

          <a
            href={safeUrl}
            target="_blank"
            rel="noopener noreferrer"
            onClick={() => setPopupState("opened")}
            className="sso-btn-primary"
          >
            <span>
              {popupState === "opened"
                ? "Buka Ulang di Tab Baru"
                : "Buka Aplikasi Sekarang"}
            </span>
            <ExternalLink className="h-4 w-4" aria-hidden="true" />
          </a>
        </div>
      </div>
    </main>
  );
}
