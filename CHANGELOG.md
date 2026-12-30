# Changelog

All notable changes to **Aegis** (formerly **SSO Oki**) are documented in this file using [Semantic Versioning](https://semver.org/).

## [1.2.1] - 2026-12-30

### Added
- **Team Integration Guide (`docs/INTEGRATION_GUIDE.md`, `docs/AEGIS_INTEGRATION_GUIDE.pdf`)**: Comprehensive Indonesian step-by-step handbook (Markdown + print-ready 16-page A4 PDF with custom vector OIDC sequence diagram) covering OIDC architecture, official endpoints & claim contracts, Admin registration, legacy `email -> sso_sub` account linking, AI Integration Kit workflow, complete Laravel / Next.js / Golang / generic OIDC examples, Back-Channel Logout & RFC 7662 Introspection specs, phased rollout plan, QA checklist, and troubleshooting.

### Changed
- Linked [docs/INTEGRATION_GUIDE.md](docs/INTEGRATION_GUIDE.md) directly from `README.md`.

## [1.2.0] - 2026-12-30

### Added
- **Super Admin Login Method Settings (`src/db/schema/domain.ts`, `drizzle/0001_simple_zemo.sql`, `src/lib/auth/settings.ts`, `src/app/api/admin/auth-settings/route.ts`, `src/app/admin/settings/page.tsx`, `src/components/admin/auth-settings-console.tsx`)**: Added PostgreSQL-backed `auth_settings` table and Super-Admin-only **Pengaturan Login** tab allowing real-time enable/disable of **Magic Link** (default ON), **Kode OTP Email** (default OFF), **Passkey** (default OFF), and **Google Backup Login** (default OFF, gated on server env credentials), while keeping **Email & Password** permanently enabled to prevent Super Admin lockout.
- **Audit Log Event (`admin.auth_settings.updated`)**: Records before/after login method toggle changes with actor attribution and Indonesian label in `/admin/audit-logs`.

### Changed
- **Real-Time Auth Gate & Dynamic UI (`src/lib/auth/index.ts`, `src/app/login/page.tsx`, `src/components/auth/login-form.tsx`, `src/app/settings/security/page.tsx`, `src/components/settings/security-console.tsx`)**: Enforced disabled auth methods in Better Auth `hooks.before` (`403 AUTH_METHOD_DISABLED` on API routes, `/login?error=method_disabled` on browser callbacks) and dynamically hid disabled methods (Passkey, Email OTP, Google) from `/login` and Passkey enrollment on `/settings/security` while still letting users delete previously enrolled passkeys.

## [1.1.1] - 2026-12-30

### Changed
- **Simplified `/login` Magic Link tab (`src/components/auth/login-form.tsx`)**: Replaced the redundant `Magic Link` / `Kode OTP Email` sub-toggle with a single direct **Magic Link** tab (keeping mandatory TOTP 2FA verification after clicking the link).

## [1.1.0] - 2026-12-30

### Added
- **Aegis ("Tameng Pelindung") Emblem & Favicon (`src/components/brand-emblem.tsx`, `src/app/icon.svg`)**: Shared architectural double-bevel shield emblem with geometric `A` crest and amber keystone across `AuthSplitShell`, `PortalNavbar`, and browser favicon.

### Changed
- **Brand Rename to Aegis (`v1.1.0`)**: Renamed product identity and defaults from **SSO Oki** to **Aegis** (*Tameng Identitas & Portal SSO*) across `src/lib/env.ts`, `src/lib/auth/public-config.ts`, `src/components/auth/auth-split-shell.tsx`, `src/components/auth/setup-mfa-wizard.tsx`, `src/components/settings/security-console.tsx`, `src/lib/theme.ts` (`aegis-theme`), `src/lib/integration/kit-generator.ts`, `package.json` (`aegis-sso`), `.env.example`, `docker-compose.yml`, and `README.md`.
- **Runtime Document Title (`src/app/layout.tsx`)**: Switched static `metadata` to `generateMetadata()` so `SSO_BRAND_NAME` is resolved dynamically at request time in Docker/Hostinger environments.

## [1.0.1] - 2026-12-30

### Fixed
- **Lazy `auth`/`db`/`pool` Proxy `has` trap (`src/lib/auth/index.ts`, `src/db/index.ts`)**: Added the `Proxy` `has` trap so Better Auth's `toNextJsHandler(auth)` (`"handler" in auth`) routes `/api/auth/*` HTTP requests (including `/api/auth/jwks` and OIDC endpoints) to `auth.handler(request)` instead of throwing `TypeError: a is not a function` at runtime.
- **SSR theme init storage key (`src/lib/theme.ts`, `src/components/theme-provider.tsx`, `src/app/layout.tsx`)**: Moved `THEME_STORAGE_KEY` out of `"use client"` `theme-provider.tsx` into shared `src/lib/theme.ts` so `RootLayout`'s inline no-flash theme script reads `localStorage.getItem("sso-oki-theme")` instead of `undefined`.

## [1.0.0] - 2026-12-30

### Added
- **OIDC / OAuth 2.1 Identity Provider (`src/lib/auth/index.ts`, `src/lib/auth/oauth-return.ts`, `src/app/.well-known/*`, `src/app/api/auth/[...all]/route.ts`)**: Full Better Auth 1.7 + `@better-auth/oauth-provider` + `jwt` + `@better-auth/passkey` setup with Authorization Code + PKCE `S256`, JWKS discovery, standard identity claims (`email`, `email_verified`, `name` via `customIdTokenClaims`) plus custom claims (`sso_user_type`, `app_role`, `groups`), SP-initiated signed login return preservation, core auth/MFA/token audit events, optional RFC 7662 introspection, and back-channel logout fan-out.
- **Mandatory TOTP 2FA Gate & Auth Flows (`src/lib/auth/mfa-gate.ts`, `src/app/login/*`, `src/app/setup-mfa`, `src/app/accept-invite`, `src/app/forgot-password`, `src/app/reset-password`)**: Enforced TOTP enrollment before portal/OAuth2 access, 10 single-use backup codes, passkey UV verification, email OTP/magic-link, password reset, and optional invite-only Google backup login (all preserving safe `?next=` return targets through 2FA).
- **Transactional Mailer, Atomic Invites & Super Admin Seed (`src/lib/mail/mailer.ts`, `src/lib/invites/service.ts`, `src/app/api/invites/accept/route.ts`, `scripts/seed-admin.ts`)**: SMTP (with bounded 10s/15s timeouts) and Resend email delivery, single-use invite activation with 12–128 char passwords, DB-backed rate limiting, and idempotent `db:seed-admin` CLI.
- **App Launcher Portal & Account Security (`src/app/portal`, `src/app/launch/[slug]`, `src/app/settings/security`, `src/app/api/account/*`)**: Assigned-app directory with audience isolation, SSO handoff screen, active session revocation, sign-out-all, backup code regeneration, and 2FA rotation while preserving MFA state on password change.
- **Admin Console (`src/app/admin/*`, `src/app/api/admin/*`)**: Full management UI and APIs for users, invites, groups, apps/OIDC clients (one-time secret modal + rotation), per-app role matrix, and searchable redacted audit logs (with Indonesian labels for all core auth, MFA, OIDC, and admin events).
- **AI Integration Kit (`src/lib/integration/kit-generator.ts`, `src/app/admin/apps/[id]/integration`)**: Ready-to-use `.env` templates, PKCE S256 snippets, optional introspection/logout code, and AI prompts for Laravel, Next.js/Node.js, and Golang.
- **Dual Deployment Packaging (`Dockerfile`, `docker-compose.yml`, `docker/entrypoint.sh`, `scripts/migrate.mjs`, `.dockerignore`)**: Multi-stage non-root `node:22-alpine` Docker image with automatic zero-devDependency PostgreSQL migrations, `/api/health` Docker `HEALTHCHECK`, `postgres:17-alpine` + optional `--profile dev` `axllent/mailpit` Compose stack, and `npm run db:migrate:prod` script for runtime-only Hostinger Node.js deployments.
- **End-to-End & Unit Test Suite (`tests/*`)**: Automated coverage (11 test suites, 208 tests) across env validation, Drizzle schema, invite lifecycle, MFA gate, OIDC claims/revocation, access policy, portal launch, admin APIs, AI integration kits, audit log redaction, and full OIDC E2E flows.

### Changed
- Bumped package version from `0.1.0` to `1.0.0` in `package.json`.
- Gated `output: "standalone"` in `next.config.ts` behind `NEXT_OUTPUT_STANDALONE=true` so Docker builds emit standalone bundles while Hostinger Managed Node.js `npm run build && npm start` runs with zero warnings.
- Expanded `.env.example` with complete safe placeholders for runtime, mail, OAuth, WebAuthn, seed admin, and Docker Compose variables.
- Updated `README.md` with complete architecture, local dev, VPS Docker, Hostinger Node.js, reverse-proxy `X-Forwarded-For` overwrite warning, client integration, and security/rotation documentation.

### Security
- Hardened Docker build context with `.dockerignore` excluding `.env*`, `.git`, `.superpowers`, keys/certificates, and test artifacts.
- Enforced zero hardcoded production passwords in `docker-compose.yml` (`${VAR:?}` required secrets), non-root `nextjs` container user, and loopback-only bindings for `app` and `mailpit`.
- Hardened app URI validation against SSRF/non-HTTPS endpoints (including `redirect: "error"` on Back-Channel Logout requests), unconditionally blocked raw HTTP `/api/auth/oauth2/*` client/consent/resource management endpoints with defense-in-depth `clientPrivileges`/`resourcePrivileges` requiring MFA-verified internal `super_admin`, deferred `session_app_grants` & `oidc.authorize.granted` recording until verified `code=` redirects, keyed authenticated 2FA/backup-code rate limits strictly by `userId`, added `super_admin` PostgreSQL advisory lock protections, enforced strict RBAC across SSO/admin endpoints, ensured atomic grant/token revocation, hardened Laravel role array quoting, and redacted sensitive audit log metadata.
- Confirmed zero exposed secrets in `NEXT_PUBLIC_*` or compiled `.next/static` assets (only Better Auth's client env accessor key name `"BETTER_AUTH_SECRET"` and a prompt warning about `NEXT_PUBLIC_*`, zero secret values) and 0 high/critical vulnerabilities in `npm audit --omit=dev` (4 moderate advisories reported in `drizzle-kit`'s `@esbuild-kit/esm-loader` -> `esbuild <=0.24.2`, dev-only tooling whose auto-fix is a breaking downgrade to `drizzle-kit@0.18.1`).

## [0.1.0] - 2026-12-30

### Added
- Initial Next.js 16 + TypeScript + Tailwind CSS v4 + Vitest workspace scaffold (`package.json`, `tsconfig.json`, `next.config.ts`, `vitest.config.mts`, `drizzle.config.ts`, `eslint.config.mjs`).
- Safe placeholder-only `.env.example` covering database, auth secret, global TTLs, SMTP/Resend, optional Google OAuth, Passkeys, and seed admin vars.
- Zod-validated environment configuration helper (`src/lib/env.ts`) with `parseEnv`, `getEnv`, and `resetEnvCache`.
- PostgreSQL + Drizzle ORM schema (`src/db/schema/auth.ts`, `src/db/schema/domain.ts`, `src/db/schema/index.ts`) aligned 1:1 with installed Better Auth, `@better-auth/oauth-provider`, `@better-auth/passkey`, `twoFactor`, `jwt`, and `rateLimit` tables plus SSO Oki domain tables (`user_invites`, `groups`, `group_members`, `portal_apps`, `app_user_assignments`, `app_group_assignments`, `session_app_grants`, `audit_logs`).
- Initial Drizzle SQL migration generated under `drizzle/`.
- Singleton PostgreSQL pool and Drizzle client (`src/db/index.ts`).
- `GET /api/health` endpoint executing `SELECT 1` with zero sensitive error leakage.
- Unit tests for environment validation (`tests/env.test.ts`) and schema contracts (`tests/schema.test.ts`).

### Security
- Configured `output: "standalone"` and baseline clickjacking/MIME/referrer/permissions headers (`X-Frame-Options: DENY`, `Content-Security-Policy: frame-ancestors 'none'`, `X-Content-Type-Options: nosniff`) plus `Cache-Control: no-store` on `/api/auth/oauth2/*`.
- Enforced server-only env parsing (zero secrets exposed via `NEXT_PUBLIC_*`) and strict `.gitignore` hygiene.
