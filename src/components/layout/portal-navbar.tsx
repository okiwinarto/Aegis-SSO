"use client";

import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { useEffect, useRef, useState } from "react";
import {
  ChevronDown,
  LayoutGrid,
  Loader2,
  LogOut,
  Menu,
  Shield,
  ShieldCheck,
  X,
} from "lucide-react";
import { ThemeToggle } from "@/components/theme-toggle";
import { authClient } from "@/lib/auth/client";
import { getInitials } from "@/lib/portal/url";

export interface PortalNavbarUser {
  id: string;
  name: string;
  email: string;
  userType: "internal" | "external";
  systemRole: "super_admin" | "admin" | "user";
}

export interface PortalNavbarProps {
  brandName: string;
  user: PortalNavbarUser;
}

function NavbarEmblem() {
  return (
    <span className="inline-flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-[var(--accent-border)] bg-[var(--accent-soft)]">
      <svg
        width="18"
        height="18"
        viewBox="0 0 24 24"
        fill="none"
        xmlns="http://www.w3.org/2000/svg"
        aria-hidden="true"
      >
        <path
          d="M12 2.75L4.75 5.6V11.3C4.75 16.05 7.82 20.1 12 21.45C16.18 20.1 19.25 16.05 19.25 11.3V5.6L12 2.75Z"
          stroke="var(--accent)"
          strokeWidth="1.75"
          strokeLinejoin="round"
        />
        <circle cx="12" cy="10.6" r="2.2" fill="var(--accent)" />
        <path
          d="M12 12.8V16.1"
          stroke="var(--amber)"
          strokeWidth="1.85"
          strokeLinecap="round"
        />
      </svg>
    </span>
  );
}

export function PortalNavbar({ brandName, user }: PortalNavbarProps) {
  const pathname = usePathname() ?? "";
  const router = useRouter();
  const [menuOpen, setMenuOpen] = useState(false);
  const [mobileOpen, setMobileOpen] = useState(false);
  const [signingOut, setSigningOut] = useState(false);
  const [signingOutAll, setSigningOutAll] = useState(false);
  const [signOutError, setSignOutError] = useState<string | null>(null);
  const menuRef = useRef<HTMLDivElement>(null);

  const isAdmin =
    user.systemRole === "admin" || user.systemRole === "super_admin";

  const navItems = [
    {
      href: "/portal",
      label: "Portal",
      active: pathname === "/portal" || pathname.startsWith("/launch"),
      icon: LayoutGrid,
    },
    {
      href: "/settings/security",
      label: "Keamanan Akun",
      active: pathname.startsWith("/settings"),
      icon: ShieldCheck,
    },
    ...(isAdmin
      ? [
          {
            href: "/admin",
            label: "Panel Admin",
            active: pathname.startsWith("/admin"),
            icon: Shield,
          },
        ]
      : []),
  ];

  useEffect(() => {
    function handleOutsideClick(event: MouseEvent) {
      if (
        menuRef.current &&
        event.target instanceof Node &&
        !menuRef.current.contains(event.target)
      ) {
        setMenuOpen(false);
      }
    }
    function handleEscape(event: KeyboardEvent) {
      if (event.key === "Escape") {
        setMenuOpen(false);
        setMobileOpen(false);
      }
    }
    document.addEventListener("mousedown", handleOutsideClick);
    document.addEventListener("keydown", handleEscape);
    return () => {
      document.removeEventListener("mousedown", handleOutsideClick);
      document.removeEventListener("keydown", handleEscape);
    };
  }, []);

  async function handleSignOut() {
    setSignOutError(null);
    setSigningOut(true);
    try {
      await authClient.signOut();
      router.push("/login");
      router.refresh();
    } catch {
      setSignOutError("Gagal keluar. Silakan coba lagi.");
      setSigningOut(false);
    }
  }

  async function handleGlobalSignOut() {
    setSignOutError(null);
    setSigningOutAll(true);
    try {
      const res = await fetch("/api/account/sign-out-all", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
      });
      if (!res.ok) {
        const json = (await res.json().catch(() => ({}))) as { error?: string };
        setSignOutError(
          json.error ?? "Gagal mengeluarkan semua sesi. Silakan coba lagi.",
        );
        setSigningOutAll(false);
        return;
      }
      router.push("/login");
      router.refresh();
    } catch {
      setSignOutError("Gagal terhubung ke server. Silakan coba lagi.");
      setSigningOutAll(false);
    }
  }

  const personaBadgeClass =
    user.userType === "external"
      ? "border-[var(--amber-border)] bg-[var(--amber-soft)] text-[var(--amber-ink)]"
      : "border-[var(--accent-border)] bg-[var(--accent-soft)] text-[var(--accent)]";
  const personaLabel =
    user.userType === "external" ? "Mitra Eksternal" : "Tim Internal";

  return (
    <header className="sticky top-0 z-40 border-b border-[var(--border)] bg-[var(--surface)]/95 backdrop-blur-md">
      <div className="accent-stripe" aria-hidden="true" />
      <div className="mx-auto flex h-16 max-w-6xl items-center justify-between gap-4 px-4 sm:px-6 lg:px-8">
        <div className="flex min-w-0 items-center gap-6">
          <Link
            href="/portal"
            className="flex shrink-0 items-center gap-2.5 text-sm font-bold tracking-tight text-[var(--ink)] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[var(--accent)]"
          >
            <NavbarEmblem />
            <span className="truncate">{brandName}</span>
          </Link>

          <nav
            aria-label="Navigasi utama"
            className="hidden items-center gap-1 md:flex"
          >
            {navItems.map((item) => {
              const Icon = item.icon;
              return (
                <Link
                  key={item.href}
                  href={item.href}
                  className={`inline-flex items-center gap-2 rounded-lg px-3 py-1.5 text-sm font-medium transition-colors focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[var(--accent)] ${
                    item.active
                      ? "bg-[var(--accent-soft)] text-[var(--accent)]"
                      : "text-[var(--ink-muted)] hover:bg-[var(--surface-subtle)] hover:text-[var(--ink)]"
                  }`}
                >
                  <Icon className="h-4 w-4" aria-hidden="true" />
                  <span>{item.label}</span>
                </Link>
              );
            })}
          </nav>
        </div>

        <div className="flex items-center gap-2.5">
          <span
            className={`hidden items-center rounded-full border px-2.5 py-0.5 text-[11px] font-semibold lg:inline-flex ${personaBadgeClass}`}
          >
            {personaLabel}
          </span>

          <ThemeToggle />

          <div className="relative" ref={menuRef}>
            <button
              type="button"
              onClick={() => setMenuOpen((prev) => !prev)}
              aria-expanded={menuOpen}
              aria-haspopup="menu"
              aria-label="Menu akun"
              className="inline-flex items-center gap-2 rounded-full border border-[var(--border)] bg-[var(--surface)] py-1 pr-2.5 pl-1 text-xs font-medium text-[var(--ink)] transition-colors hover:border-[var(--border-strong)] hover:bg-[var(--surface-subtle)] cursor-pointer"
            >
              <span className="inline-flex h-7 w-7 items-center justify-center rounded-full bg-[var(--accent-soft)] text-[11px] font-bold text-[var(--accent)]">
                {getInitials(user.name)}
              </span>
              <span className="hidden max-w-[120px] truncate sm:inline">
                {user.name}
              </span>
              <ChevronDown
                className="h-3.5 w-3.5 text-[var(--ink-subtle)]"
                aria-hidden="true"
              />
            </button>

            {menuOpen ? (
              <div
                role="menu"
                className="editorial-card absolute right-0 mt-2 w-64 overflow-hidden rounded-xl py-1.5"
              >
                <div className="border-b border-[var(--border)] px-3.5 py-2.5">
                  <p className="truncate text-sm font-semibold text-[var(--ink)]">
                    {user.name}
                  </p>
                  <p className="truncate text-xs text-[var(--ink-muted)]">
                    {user.email}
                  </p>
                  <span
                    className={`mt-2 inline-flex items-center rounded-full border px-2 py-0.5 text-[10px] font-semibold ${personaBadgeClass}`}
                  >
                    {personaLabel}
                  </span>
                </div>

                <div className="py-1">
                  <Link
                    href="/settings/security"
                    role="menuitem"
                    onClick={() => setMenuOpen(false)}
                    className="flex items-center gap-2.5 px-3.5 py-2 text-sm text-[var(--ink)] transition-colors hover:bg-[var(--surface-subtle)]"
                  >
                    <ShieldCheck
                      className="h-4 w-4 text-[var(--accent)]"
                      aria-hidden="true"
                    />
                    <span>Keamanan Akun</span>
                  </Link>
                  {isAdmin ? (
                    <Link
                      href="/admin"
                      role="menuitem"
                      onClick={() => setMenuOpen(false)}
                      className="flex items-center gap-2.5 px-3.5 py-2 text-sm text-[var(--ink)] transition-colors hover:bg-[var(--surface-subtle)]"
                    >
                      <Shield
                        className="h-4 w-4 text-[var(--ink-muted)]"
                        aria-hidden="true"
                      />
                      <span>Panel Admin</span>
                    </Link>
                  ) : null}
                </div>

                <div className="border-t border-[var(--border)] pt-1">
                  {signOutError ? (
                    <p
                      role="alert"
                      className="mx-2 my-1.5 rounded-lg border border-[var(--danger-border)] bg-[var(--danger-soft)] px-2.5 py-1.5 text-[11px] leading-snug text-[var(--danger-ink)]"
                    >
                      {signOutError}
                    </p>
                  ) : null}
                  <button
                    type="button"
                    role="menuitem"
                    disabled={signingOut || signingOutAll}
                    onClick={handleSignOut}
                    className="flex w-full items-center gap-2.5 px-3.5 py-2 text-left text-sm text-[var(--ink)] transition-colors hover:bg-[var(--surface-subtle)] disabled:opacity-50 cursor-pointer"
                  >
                    {signingOut ? (
                      <Loader2
                        className="h-4 w-4 animate-spin text-[var(--ink-muted)]"
                        aria-hidden="true"
                      />
                    ) : (
                      <LogOut
                        className="h-4 w-4 text-[var(--ink-muted)]"
                        aria-hidden="true"
                      />
                    )}
                    <span>Keluar</span>
                  </button>
                  <button
                    type="button"
                    role="menuitem"
                    disabled={signingOut || signingOutAll}
                    onClick={handleGlobalSignOut}
                    className="flex w-full items-center gap-2.5 px-3.5 py-2 text-left text-sm font-medium text-[var(--danger-ink)] transition-colors hover:bg-[var(--danger-soft)] disabled:opacity-50 cursor-pointer"
                  >
                    {signingOutAll ? (
                      <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
                    ) : (
                      <LogOut className="h-4 w-4" aria-hidden="true" />
                    )}
                    <span>Keluar dari Semua Sesi</span>
                  </button>
                </div>
              </div>
            ) : null}
          </div>

          <button
            type="button"
            onClick={() => setMobileOpen((prev) => !prev)}
            aria-label={mobileOpen ? "Tutup navigasi" : "Buka navigasi"}
            aria-expanded={mobileOpen}
            className="inline-flex h-9 w-9 items-center justify-center rounded-lg border border-[var(--border)] bg-[var(--surface)] text-[var(--ink-muted)] hover:text-[var(--ink)] md:hidden cursor-pointer"
          >
            {mobileOpen ? (
              <X className="h-4 w-4" aria-hidden="true" />
            ) : (
              <Menu className="h-4 w-4" aria-hidden="true" />
            )}
          </button>
        </div>
      </div>

      {mobileOpen ? (
        <nav
          aria-label="Navigasi seluler"
          className="border-t border-[var(--border)] bg-[var(--surface)] px-4 py-3 md:hidden"
        >
          <div className="flex flex-col gap-1">
            {navItems.map((item) => {
              const Icon = item.icon;
              return (
                <Link
                  key={item.href}
                  href={item.href}
                  onClick={() => setMobileOpen(false)}
                  className={`flex items-center gap-2.5 rounded-lg px-3 py-2 text-sm font-medium ${
                    item.active
                      ? "bg-[var(--accent-soft)] text-[var(--accent)]"
                      : "text-[var(--ink-muted)] hover:bg-[var(--surface-subtle)] hover:text-[var(--ink)]"
                  }`}
                >
                  <Icon className="h-4 w-4" aria-hidden="true" />
                  <span>{item.label}</span>
                </Link>
              );
            })}
          </div>
        </nav>
      ) : null}
    </header>
  );
}
