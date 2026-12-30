"use client";

import { AlertTriangle, KeyRound, X } from "lucide-react";
import { CopyableLinkBox } from "@/components/admin/admin-ui";

export function OneTimeSecretModal({
  title,
  appName,
  clientId,
  oneTimeClientSecret,
  onClose,
}: {
  title: string;
  appName: string;
  clientId: string;
  oneTimeClientSecret: string;
  onClose: () => void;
}) {
  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4 backdrop-blur-[2px]"
      role="dialog"
      aria-modal="true"
      aria-labelledby="one-time-secret-title"
    >
      <div className="editorial-card w-full max-w-lg rounded-2xl p-6">
        <div className="flex items-start justify-between gap-3">
          <div className="flex items-center gap-2.5">
            <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-xl border border-[var(--amber-border)] bg-[var(--amber-soft)] text-[var(--amber-ink)]">
              <KeyRound className="h-4.5 w-4.5" aria-hidden="true" />
            </div>
            <div>
              <h3
                id="one-time-secret-title"
                className="text-base font-bold text-[var(--ink)]"
              >
                {title}
              </h3>
              <p className="text-xs text-[var(--ink-muted)]">{appName}</p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Tutup modal kredensial"
            className="rounded-lg p-1.5 text-[var(--ink-muted)] transition-colors hover:bg-[var(--surface-subtle)] hover:text-[var(--ink)] cursor-pointer"
          >
            <X className="h-4 w-4" aria-hidden="true" />
          </button>
        </div>

        <div className="mt-4 flex items-start gap-2.5 rounded-xl border border-[var(--amber-border)] bg-[var(--amber-soft)] px-3.5 py-2.5 text-xs leading-relaxed text-[var(--amber-ink)]">
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
          <span>
            Simpan <strong>Client Secret</strong> sekarang. Nilai ini hanya
            disimpan dalam bentuk hash di server dan tidak akan pernah
            ditampilkan lagi setelah dialog ini ditutup.
          </span>
        </div>

        <div className="mt-4 space-y-3">
          <CopyableLinkBox
            label="Client ID"
            url={clientId}
            hint="Aman untuk disimpan di konfigurasi identitas aplikasi."
          />
          <CopyableLinkBox
            label="Client Secret (Sekali Tampil)"
            url={oneTimeClientSecret}
            hint="Simpan di file .env server aplikasi target. Jangan pernah di-commit ke Git."
          />
        </div>

        <div className="mt-6 flex justify-end">
          <button
            type="button"
            onClick={onClose}
            className="sso-btn-primary text-sm"
          >
            Saya Sudah Menyimpannya
          </button>
        </div>
      </div>
    </div>
  );
}
