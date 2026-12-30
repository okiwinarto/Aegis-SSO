import type { ReactNode } from "react";
import { KeyRound, Lock, ShieldCheck } from "lucide-react";
import { BrandEmblem } from "@/components/brand-emblem";
import { ThemeToggle } from "@/components/theme-toggle";

export { BrandEmblem };

export interface SideHighlight {
  icon: "shield" | "key" | "lock";
  title: string;
  description: string;
}

const DEFAULT_HIGHLIGHTS: SideHighlight[] = [
  {
    icon: "shield",
    title: "Satu Identitas Terpusat",
    description:
      "Masuk sekali untuk mengakses semua aplikasi internal dan ruang kerja mitra sesuai hak akses Anda.",
  },
  {
    icon: "key",
    title: "2FA Authenticator Wajib",
    description:
      "Setiap masuk dengan kata sandi, tautan email, atau Google selalu diverifikasi kode TOTP 6 digit.",
  },
  {
    icon: "lock",
    title: "Kontrol Akses Khusus Undangan",
    description:
      "Tidak ada pendaftaran publik. Sesi dan izin aplikasi dapat dicabut kapan saja oleh admin.",
  },
];

function HighlightIcon({ kind }: { kind: SideHighlight["icon"] }) {
  switch (kind) {
    case "key":
      return <KeyRound className="h-4 w-4 text-[var(--accent)]" aria-hidden="true" />;
    case "lock":
      return <Lock className="h-4 w-4 text-[var(--accent)]" aria-hidden="true" />;
    default:
      return <ShieldCheck className="h-4 w-4 text-[var(--accent)]" aria-hidden="true" />;
  }
}

export interface AuthSplitShellProps {
  brandName?: string;
  eyebrow?: string;
  title: string;
  description?: string;
  sideEyebrow?: string;
  sideTitle?: string;
  sideDescription?: string;
  sideHighlights?: SideHighlight[];
  sideFooter?: string;
  footer?: ReactNode;
  children: ReactNode;
}

export function AuthSplitShell({
  brandName = "Aegis",
  eyebrow,
  title,
  description,
  sideEyebrow = "Tameng Identitas · Khusus Undangan",
  sideTitle = "Satu tameng pelindung untuk seluruh aplikasi kerja Anda.",
  sideDescription = "Masuk sekali tanpa menghafal banyak kata sandi. Setiap akses dijaga verifikasi dua langkah dan kendali izin terpusat.",
  sideHighlights = DEFAULT_HIGHLIGHTS,
  sideFooter = "Sesi berlaku 24 jam tidak aktif · Maksimal 7 hari",
  footer,
  children,
}: AuthSplitShellProps) {
  return (
    <div className="bg-editorial-canvas flex min-h-screen flex-col items-center justify-center px-4 py-8 sm:px-6 lg:py-12">
      <div className="mb-4 flex w-full max-w-[1000px] items-center justify-between gap-4">
        <div className="flex items-center gap-2.5 text-sm font-semibold tracking-tight text-[var(--ink)]">
          <span
            className="h-2 w-2 rounded-full bg-[var(--accent)]"
            aria-hidden="true"
          />
          <span>{brandName}</span>
        </div>
        <ThemeToggle />
      </div>

      <main className="editorial-card w-full max-w-[1000px] overflow-hidden rounded-2xl">
        <div className="accent-stripe" aria-hidden="true" />
        <div className="flex flex-col lg:flex-row">
          <aside className="flex flex-col justify-between gap-8 border-b border-[var(--border)] bg-[var(--surface-subtle)] p-7 sm:p-9 lg:w-[44%] lg:border-r lg:border-b-0 lg:p-10">
            <div className="space-y-6">
              <div className="flex items-center gap-3">
                <BrandEmblem />
                <div>
                  <p className="text-base font-bold tracking-tight text-[var(--ink)]">
                    {brandName}
                  </p>
                  <p className="text-xs text-[var(--ink-muted)]">
                    Tameng Identitas &amp; Portal SSO
                  </p>
                </div>
              </div>

              <div className="space-y-3">
                <span className="inline-flex items-center rounded-full border border-[var(--accent-border)] bg-[var(--accent-soft)] px-2.5 py-1 text-[11px] font-semibold tracking-wide text-[var(--accent)]">
                  {sideEyebrow}
                </span>
                <h2 className="text-xl font-bold leading-snug tracking-tight text-[var(--ink)] sm:text-[1.4rem]">
                  {sideTitle}
                </h2>
                <p className="text-sm leading-relaxed text-[var(--ink-muted)]">
                  {sideDescription}
                </p>
              </div>

              <ul className="space-y-4 pt-1">
                {sideHighlights.map((item) => (
                  <li key={item.title} className="flex items-start gap-3">
                    <span className="mt-0.5 inline-flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-[var(--border)] bg-[var(--surface)]">
                      <HighlightIcon kind={item.icon} />
                    </span>
                    <div className="min-w-0">
                      <p className="text-sm font-semibold text-[var(--ink)]">
                        {item.title}
                      </p>
                      <p className="mt-0.5 text-xs leading-relaxed text-[var(--ink-muted)]">
                        {item.description}
                      </p>
                    </div>
                  </li>
                ))}
              </ul>
            </div>

            <div className="border-t border-[var(--border)] pt-4">
              <p className="text-xs text-[var(--ink-subtle)]">{sideFooter}</p>
            </div>
          </aside>

          <section className="flex flex-1 flex-col justify-between p-7 sm:p-9 lg:w-[56%] lg:p-10">
            <div>
              <div className="mb-6 space-y-1.5">
                {eyebrow ? (
                  <p className="text-xs font-semibold tracking-wide text-[var(--accent)] uppercase">
                    {eyebrow}
                  </p>
                ) : null}
                <h1 className="text-2xl font-bold tracking-tight text-[var(--ink)]">
                  {title}
                </h1>
                {description ? (
                  <p className="text-sm leading-relaxed text-[var(--ink-muted)]">
                    {description}
                  </p>
                ) : null}
              </div>

              {children}
            </div>

            {footer ? (
              <div className="mt-8 border-t border-[var(--border)] pt-5 text-xs text-[var(--ink-muted)]">
                {footer}
              </div>
            ) : null}
          </section>
        </div>
      </main>
    </div>
  );
}
