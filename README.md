# SSO Oki

Self-hosted OpenID Connect (OIDC) / OAuth 2.1 Identity Provider, App Launcher Portal, Admin Console, and AI Integration Kit built with Next.js 16 (App Router, TypeScript), Better Auth 1.7, Drizzle ORM, and PostgreSQL.

Designed to run cleanly on both **VPS Docker** (`output: "standalone"`) and **Hostinger Managed Node.js Web Hosting** (`npm run build` + `npm start`) with zero Redis, zero WebSockets, and zero background daemon workers.

## Current Status

- Version: `0.1.0` (Foundation scaffold: environment config, PostgreSQL/Drizzle schema, initial migration, and health endpoint).

## Local Setup

1. Copy `.env.example` to `.env` and fill in your PostgreSQL connection string and a 32+ character `BETTER_AUTH_SECRET`.
2. Install dependencies:
   ```bash
   npm install
   ```
3. Generate or apply database migrations:
   ```bash
   npm run db:generate
   npm run db:migrate
   ```
4. Verify tests and types:
   ```bash
   npm test
   npm run typecheck
   npm run lint
   ```
5. Start the development server:
   ```bash
   npm run dev
   ```

## Health Check

- `GET /api/health` runs `SELECT 1` against PostgreSQL and returns `200 { "status": "ok", "db": "connected" }` or `503 { "status": "error" }` without leaking internal connection details.

## Security Notes

- Keep `.env`, private keys, and credentials out of Git (enforced by `.gitignore`).
- Never store secrets in `NEXT_PUBLIC_*` environment variables.
- All v1 system configuration (SMTP/Resend, Google OAuth, token/session TTLs, branding) is managed via `.env`.
