# Changelog

All notable changes to **SSO Oki** are documented in this file using [Semantic Versioning](https://semver.org/).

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
