"use client";

import { useState } from "react";
import { Check, Copy, ShieldCheck } from "lucide-react";
import { CopyableLinkBox } from "@/components/admin/admin-ui";
import type { IntegrationKit } from "@/lib/integration/kit-generator";

type StackKey = "laravel" | "nextjs" | "golang";

const STACK_KEYS: StackKey[] = ["laravel", "nextjs", "golang"];

function CopyBlock({
  title,
  subtitle,
  content,
}: {
  title: string;
  subtitle?: string;
  content: string;
}) {
  const [copied, setCopied] = useState(false);

  async function handleCopy() {
    try {
      await navigator.clipboard.writeText(content);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 2000);
    } catch {
      setCopied(false);
    }
  }

  return (
    <div className="space-y-2 rounded-xl border border-[var(--border)] bg-[var(--surface-subtle)] p-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h4 className="text-xs font-bold text-[var(--ink)]">{title}</h4>
          {subtitle ? (
            <p className="text-[11px] text-[var(--ink-muted)]">{subtitle}</p>
          ) : null}
        </div>
        <button
          type="button"
          onClick={handleCopy}
          className="inline-flex items-center gap-1.5 rounded-lg border border-[var(--border)] bg-[var(--surface)] px-2.5 py-1 text-xs font-medium text-[var(--ink)] transition-colors hover:bg-[var(--surface-elevated)] cursor-pointer"
        >
          {copied ? (
            <>
              <Check className="h-3.5 w-3.5 text-[var(--accent)]" aria-hidden="true" />
              <span>Disalin</span>
            </>
          ) : (
            <>
              <Copy className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Salin</span>
            </>
          )}
        </button>
      </div>
      <pre className="max-h-96 overflow-auto rounded-lg border border-[var(--border)] bg-[var(--surface)] p-3 font-mono text-[11px] leading-relaxed text-[var(--ink)]">
        <code>{content}</code>
      </pre>
    </div>
  );
}

export function IntegrationKitConsole({
  clientId,
  kit,
}: {
  clientId: string;
  kit: IntegrationKit;
}) {
  const [activeStack, setActiveStack] = useState<StackKey>("laravel");
  const current = kit.stacks[activeStack];

  return (
    <div className="space-y-6">
      <section className="editorial-card space-y-4 rounded-2xl p-6">
        <div className="flex items-start justify-between gap-3">
          <div>
            <h3 className="text-base font-bold text-[var(--ink)]">
              Endpoint OIDC & Identitas Klien
            </h3>
            <p className="mt-0.5 text-xs text-[var(--ink-muted)]">
              Tidak ada client secret asli di halaman ini. Ganti{" "}
              <code className="font-mono">&lt;PASTE_CLIENT_SECRET_HERE&gt;</code>{" "}
              dengan nilai yang disimpan saat pembuatan atau rotasi.
            </p>
          </div>
          <span className="inline-flex shrink-0 items-center gap-1 rounded-full border border-[var(--accent-border)] bg-[var(--accent-soft)] px-2.5 py-1 text-[10px] font-semibold text-[var(--accent)]">
            <ShieldCheck className="h-3 w-3" aria-hidden="true" />
            <span>Zero Secret Leak</span>
          </span>
        </div>

        <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
          <CopyableLinkBox label="Issuer URL" url={kit.issuerUrl} />
          <CopyableLinkBox
            label="Discovery URL"
            url={kit.discoveryUrl}
            hint="Gunakan URL ini agar klien mengambil metadata OIDC otomatis."
          />
          <CopyableLinkBox label="Client ID" url={clientId} />
          <CopyableLinkBox label="JWKS URL" url={kit.jwksUrl} />
          <CopyableLinkBox label="Token URL" url={kit.tokenUrl} />
          <CopyableLinkBox label="UserInfo URL" url={kit.userinfoUrl} />
          <CopyableLinkBox label="Introspection URL (RFC 7662)" url={kit.introspectUrl} />
          <CopyableLinkBox label="End-Session URL" url={kit.endSessionUrl} />
        </div>
      </section>

      <section className="editorial-card space-y-4 rounded-2xl p-6">
        <div>
          <h3 className="text-base font-bold text-[var(--ink)]">
            Kontrak Klaim (ID Token & UserInfo)
          </h3>
          <p className="mt-0.5 text-xs text-[var(--ink-muted)]">
            Gunakan <code className="font-mono">email_verified === true</code>{" "}
            sebelum menautkan akun lama berbasis email ke{" "}
            <code className="font-mono">sso_sub</code>.
          </p>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full min-w-[600px] text-left text-xs">
            <thead>
              <tr className="border-b border-[var(--border)] text-[var(--ink-muted)]">
                <th className="py-2 pr-4 font-semibold">Klaim</th>
                <th className="py-2 pr-4 font-semibold">Tipe</th>
                <th className="py-2 pr-4 font-semibold">Kegunaan</th>
                <th className="py-2 font-semibold">Contoh</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[var(--border)]">
              {kit.claimContract.map((item) => (
                <tr key={item.claim}>
                  <td className="py-2.5 pr-4 font-mono font-semibold text-[var(--ink)]">
                    {item.claim}
                  </td>
                  <td className="py-2.5 pr-4 font-mono text-[var(--ink-muted)]">
                    {item.type}
                  </td>
                  <td className="py-2.5 pr-4 text-[var(--ink-muted)]">
                    {item.description}
                  </td>
                  <td className="py-2.5 font-mono text-[var(--ink)]">
                    {item.example}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      <section className="editorial-card space-y-5 rounded-2xl p-6">
        <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <h3 className="text-base font-bold text-[var(--ink)]">
              Prompt AI & Referensi Kode Per Stack
            </h3>
            <p className="mt-0.5 text-xs text-[var(--ink-muted)]">
              Salin prompt ke AI coding assistant untuk memasang SSO OIDC
              sesuai standar keamanan aplikasi Anda.
            </p>
          </div>
          <div
            role="tablist"
            aria-label="Pilih stack aplikasi"
            className="flex gap-1 rounded-xl border border-[var(--border)] bg-[var(--surface-subtle)] p-1"
          >
            {STACK_KEYS.map((key) => {
              const selected = activeStack === key;
              return (
                <button
                  key={key}
                  type="button"
                  role="tab"
                  aria-selected={selected}
                  onClick={() => setActiveStack(key)}
                  className={`rounded-lg px-3 py-1.5 text-xs font-semibold transition-colors cursor-pointer ${
                    selected
                      ? "bg-[var(--surface)] text-[var(--accent)] shadow-xs"
                      : "text-[var(--ink-muted)] hover:text-[var(--ink)]"
                  }`}
                >
                  {kit.stacks[key].label}
                </button>
              );
            })}
          </div>
        </div>

        <div className="space-y-4">
          <CopyBlock
            title={`Template Environment (.env) — ${current.label}`}
            subtitle="Tempelkan ke konfigurasi server; jangan commit nilai secret asli."
            content={current.envTemplate}
          />
          <CopyBlock
            title={`Prompt AI Siap Pakai — ${current.label}`}
            subtitle="Mencakup discovery, JWKS, PKCE S256, account linking email_verified, app_role, dan groups."
            content={current.aiPrompt}
          />
          <CopyBlock
            title={`Cuplikan Kode Referensi — ${current.label}`}
            subtitle="Implementasi minimal callback OIDC server-side."
            content={current.codeSnippet}
          />
          <CopyBlock
            title={`Opsional: RFC 7662 Introspection & Back-Channel Logout — ${current.label}`}
            subtitle="Gunakan untuk pencabutan sesi instan di aplikasi sensitif."
            content={current.optionalSecuritySnippet}
          />
        </div>
      </section>
    </div>
  );
}
