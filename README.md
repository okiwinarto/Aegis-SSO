# Aegis

**Aegis** (*tameng pelindung*) — self-hosted OpenID Connect (OIDC) / OAuth 2.1 Identity Provider, App Launcher Portal, Admin Console, and AI Integration Kit built with Next.js 16 (App Router, TypeScript), Better Auth 1.7, Drizzle ORM, and PostgreSQL.

Designed to run identically on **VPS Docker** (`NEXT_OUTPUT_STANDALONE=true`, non-root `node:22-alpine`) and **Hostinger Managed Node.js Web Hosting** (`npm run build` + `npm start`) with **zero Redis**, **zero WebSockets**, and **zero background daemon workers**.

## Version

- Current release: `v1.2.1` (see [CHANGELOG.md](CHANGELOG.md))

## Overview & Architecture

### Key Features

- **OIDC / OAuth 2.1 Identity Provider**: Powered by Better Auth (`@better-auth/oauth-provider` + `jwt`) with Authorization Code + PKCE S256, asymmetric JWKS signing, optional RFC 7662 token introspection, end-session logout, and discovery documents at:
  - `/.well-known/openid-configuration`
  - `/.well-known/oauth-authorization-server`
- **App Launcher Portal**: Single portal directory (`/portal`) and SSO handoff route (`/launch/[slug]`) showing only apps assigned to the signed-in user (direct or via groups), respecting audience isolation and maintenance state.
- **Mandatory TOTP 2FA & Account Security**: All activated accounts must enroll TOTP (`/setup-mfa`) before entering `/portal` or completing OAuth2 authorization. Supports 10 single-use backup codes, optional WebAuthn Passkeys (`@better-auth/passkey` with user verification), password/email magic-link/OTP flows, optional invite-only Google backup login, and `/settings/security` for active session management and 2FA rotation.
- **Internal vs External Isolation & RBAC**: Every user is typed as `internal` or `external`. Apps declare audience (`internal_only` or `external_allowed`), available `app_role` values, and a default role. Access and effective roles resolve from direct user assignments and group memberships.
- **Admin Console (`/admin`)**:
  - Users & atomic single-use email invites (`/admin/users`, `/admin/users/[id]`) with super_admin advisory-lock protection, suspension, and admin-assisted 2FA reset.
  - Groups (`/admin/groups`) with member management and instant revocation impact.
  - Apps & OIDC clients (`/admin/apps`, `/admin/apps/[id]`, `/admin/apps/[id]/access`) with one-time `client_secret` modal, secret rotation, SSRF/HTTPS URI validation, and per-app role matrix.
  - Audit logs (`/admin/audit-logs`) with redacted metadata, search, and outcome/event filtering.
  - Login Method Settings (`/admin/settings`, Super Admin only) to enable/disable Magic Link (default ON), Email OTP, Passkey, and Google Backup Login (all default OFF) in real time with mandatory Password anti-lockout protection.
- **AI Integration Kit (`/admin/apps/[id]/integration`)**: Generates app-specific `.env` templates, PKCE S256 confidential client snippets, optional introspection/back-channel logout snippets, and ready-to-paste AI prompts for **Laravel**, **Next.js / Node.js**, and **Golang**.
- **Granular Session Revocation**: Revokes `oauth_access_token`, `oauth_refresh_token`, and `session_app_grants` atomically on role change, group removal, app unassignment, or suspension, plus optional OIDC back-channel logout fan-out.
- **Health Check**: `GET /api/health` runs `SELECT 1` against PostgreSQL and returns `200 { "status": "ok", "db": "connected" }` or `503 { "status": "error" }` with zero internal error leakage.

### High-Level Architecture

```
Browser / Client App
        |
   HTTPS (TLS)  --->  Reverse Proxy (Nginx / Caddy / Hostinger Edge)
                           |  overwrites X-Forwarded-For, sets X-Forwarded-Proto
                           v
                Aegis (Next.js 16 App Router, Node 22)
                 - Better Auth OIDC / OAuth 2.1 + MFA Gate
                 - Portal, Admin Console, AI Integration Kit
                 - DB-backed rate limits (`rate_limits`)
                 - Audit logs (`audit_logs`)
                           |
                           v
                     PostgreSQL 17+
```

There is no Redis cache, queue broker, WebSocket server, or background worker process. Rate limiting, sessions, OAuth tokens, grants, and audit logs live strictly in PostgreSQL.

## Local Development Setup

### Prerequisites

- Node.js 22+
- PostgreSQL 17+ (local or via Docker)
- Optional: Docker Desktop / Docker Engine for Mailpit (`localhost:1025` SMTP, `localhost:8025` web inbox)

### Steps

1. Copy `.env.example` to `.env` and set at least `DATABASE_URL` and a 32+ character `BETTER_AUTH_SECRET`:
   ```bash
   cp .env.example .env
   node -e "console.log(require('crypto').randomBytes(32).toString('base64url'))"
   ```
2. Install dependencies:
   ```bash
   npm install
   ```
3. Optional — start Mailpit for local invite, OTP, magic-link, and password reset emails:
   ```bash
   docker compose --profile dev up -d mailpit
   ```
   Open `http://localhost:8025` to view captured emails.
4. Apply database migrations:
   ```bash
   npm run db:migrate
   ```
5. Bootstrap the first `super_admin` account (idempotent; skips if any `super_admin` already exists):
   ```bash
   SEED_ADMIN_EMAIL=admin@example.com \
   SEED_ADMIN_NAME="Super Admin" \
   SEED_ADMIN_PASSWORD="REPLACE_WITH_STRONG_12+_CHAR_PASSWORD" \
   npm run db:seed-admin
   ```
6. Start the development server:
   ```bash
   npm run dev
   ```
7. Verify checks:
   ```bash
   npm audit --omit=dev
   npm test
   npm run typecheck
   npm run lint
   npm run build
   ```

## VPS Docker Deployment

The repository includes a multi-stage `Dockerfile` (non-root `nextjs` user on `node:22-alpine`, `NEXT_OUTPUT_STANDALONE=true`, zero-devDependency `scripts/migrate.mjs` migration runner, and `/api/health` Docker `HEALTHCHECK`) plus `docker-compose.yml` (`app`, `postgres:17-alpine`, and optional `--profile dev` `axllent/mailpit`).

### 1. Prepare `.env`

Copy `.env.example` to `.env` on the VPS and configure **all required variables** (Compose fails fast if required variables are unset — zero hardcoded production passwords):

```env
NODE_ENV=production
APP_URL=https://sso.example.com

POSTGRES_DB=aegis
POSTGRES_USER=aegis
POSTGRES_PASSWORD=GENERATE_STRONG_DB_PASSWORD
DATABASE_URL=postgresql://aegis:GENERATE_STRONG_DB_PASSWORD@postgres:5432/aegis

BETTER_AUTH_SECRET=GENERATE_AT_LEAST_32_CHARS_BASE64URL
SSO_BRAND_NAME="Aegis"
MAIL_TRANSPORT=smtp
MAIL_FROM="Aegis <noreply@example.com>"
SMTP_HOST=smtp.example.com
SMTP_PORT=465
SMTP_SECURE=true
SMTP_USER=noreply@example.com
SMTP_PASS=CHANGE_ME
```

Keep `APP_PORT=3000` (Compose binds to `127.0.0.1:3000` so the app is only reachable through your TLS reverse proxy, and PostgreSQL stays private on the Docker network).

### 2. Build & Start

```bash
docker compose up -d --build
docker compose ps
```

On boot, `docker/entrypoint.sh` executes `node ./scripts/migrate.mjs` (using `drizzle-orm/node-postgres/migrator` and `pg`) and then `exec node server.js` so `SIGTERM`/`SIGINT` reach Node.js directly.

For multi-replica deployments, set `RUN_MIGRATIONS=false` on app replicas and run migrations once per release:

```bash
docker compose run --rm --entrypoint node app ./scripts/migrate.mjs
```

### 3. Bootstrap the First Super Admin (Docker)

The production `runner` image intentionally omits `tsx` and `typescript` devDependencies, and `.dockerignore` excludes `.env*`. Because `scripts/seed-admin.ts` validates environment configuration via `getEnv()` (`APP_URL`, `DATABASE_URL`, and `BETTER_AUTH_SECRET` are required), pass `--env-file .env` when running a one-off `builder` container while supplying `SEED_ADMIN_*` only at runtime:

```bash
docker build --target builder -t aegis:builder .
docker run --rm \
  --network "$(docker compose ps -q postgres | xargs docker inspect -f '{{range $k,$v := .NetworkSettings.Networks}}{{$k}}{{end}}')" \
  --env-file .env \
  -e SEED_ADMIN_EMAIL="admin@example.com" \
  -e SEED_ADMIN_NAME="Super Admin" \
  -e SEED_ADMIN_PASSWORD="REPLACE_WITH_STRONG_12+_CHAR_PASSWORD" \
  aegis:builder npm run db:seed-admin
```

If your `.env` points `DATABASE_URL` at `localhost` instead of the Compose `postgres` service hostname, override it for the container with `-e DATABASE_URL="postgresql://aegis:YOUR_DB_PASSWORD@postgres:5432/aegis"`. Never persist `SEED_ADMIN_PASSWORD` in `.env` in production.

### 4. Reverse Proxy TLS & Mandatory `X-Forwarded-For` Warning

Terminate HTTPS in Nginx, Caddy, or Traefik and proxy to `http://127.0.0.1:3000`.

> **CRITICAL — Overwrite `X-Forwarded-For` at the proxy edge.**
> `src/lib/audit.ts` (`getRequestMeta`) reads the **first valid IP address** from `X-Forwarded-For` (falling back to `X-Real-IP`) for **DB-backed rate limiting** and **audit logs**. If your reverse proxy *appends* to a client-supplied header (`$proxy_add_x_forwarded_for`), an attacker can send `X-Forwarded-For: 1.2.3.4` to bypass rate limits and spoof audit logs.

Example Nginx server block (direct edge termination):

```nginx
server {
    listen 443 ssl http2;
    server_name sso.example.com;

    # ssl_certificate / ssl_certificate_key ...

    location / {
        proxy_pass http://127.0.0.1:3000;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Real-IP $remote_addr;
        # MUST overwrite client-supplied X-Forwarded-For:
        proxy_set_header X-Forwarded-For $remote_addr;
    }
}
```

If you sit behind Cloudflare or an upstream load balancer, configure Nginx `set_real_ip_from` + `real_ip_header CF-Connecting-IP` (or equivalent trusted-proxy extraction) so `$remote_addr` reflects the real client IP, and still overwrite `X-Forwarded-For $remote_addr` before forwarding to Aegis.

## Hostinger Managed Node.js Web Hosting Deployment

Aegis runs natively on Hostinger Managed Node.js Web Hosting with zero Redis, zero WebSockets, and zero background workers.

### 1. App Configuration in hPanel

- **Node.js version**: `22.x` (or latest 22 LTS)
- **Install command**: `npm ci` (or `npm install`)
- **Build command**: `npm run build`
- **Start command**: `npm start`

`next.config.ts` only enables `output: "standalone"` when `NEXT_OUTPUT_STANDALONE=true` is set (used by `Dockerfile`). When unset on Hostinger, `npm run build` + `npm start` run standard Next.js production mode with zero standalone warnings. (If your Hostinger setup specifically executes `node .next/standalone/server.js`, set `NEXT_OUTPUT_STANDALONE=true` during build and ensure `.next/static` is served alongside it.)

### 2. PostgreSQL Database

- Provision either **Hostinger PostgreSQL** or an external managed PostgreSQL database (such as **Neon** or **Supabase**).
- Set `DATABASE_URL` in Hostinger Node.js environment variables (append `?sslmode=require` if required by your managed PostgreSQL provider).

### 3. Transactional Email (Hostinger SMTP or Resend)

For **Hostinger SMTP**:

```env
MAIL_TRANSPORT=smtp
MAIL_FROM="Aegis <noreply@yourdomain.com>"
SMTP_HOST=smtp.hostinger.com
SMTP_PORT=465
SMTP_SECURE=true
SMTP_USER=noreply@yourdomain.com
SMTP_PASS=YOUR_HOSTINGER_MAILBOX_PASSWORD
```

Alternatively, use **Resend**:

```env
MAIL_TRANSPORT=resend
MAIL_FROM="Aegis <noreply@yourdomain.com>"
RESEND_API_KEY=re_YOUR_SCOPED_API_KEY
```

### 4. Environment Variables

Set all required values from `.env.example` in hPanel (`NODE_ENV=production`, `APP_URL=https://sso.yourdomain.com`, `DATABASE_URL`, `BETTER_AUTH_SECRET`, `SSO_BRAND_NAME`, `MAIL_*`, and optional `GOOGLE_CLIENT_ID`/`GOOGLE_CLIENT_SECRET`, `RP_ID`, `RP_NAME`). Never store secrets in `NEXT_PUBLIC_*`.

### 5. Run Migrations & Seed First Super Admin

Via SSH (or from a trusted workstation with `DATABASE_URL` configured):

```bash
# Use db:migrate if devDependencies are installed, or db:migrate:prod for runtime-only installs:
npm run db:migrate
# or:
npm run db:migrate:prod

SEED_ADMIN_EMAIL="admin@yourdomain.com" \
SEED_ADMIN_NAME="Super Admin" \
SEED_ADMIN_PASSWORD="REPLACE_WITH_STRONG_12+_CHAR_PASSWORD" \
npm run db:seed-admin
```

Verify the live deployment at `https://sso.yourdomain.com/api/health`. Confirm with your Hostinger proxy configuration that untrusted client-supplied `X-Forwarded-For` values are stripped/overwritten at the edge before reaching the Node.js process.

## Connecting Client Apps

> **Panduan lengkap untuk tim pengembang (Bahasa Indonesia):** lihat [docs/INTEGRATION_GUIDE.md](docs/INTEGRATION_GUIDE.md) atau versi siap cetak/bagikan **[docs/AEGIS_INTEGRATION_GUIDE.pdf](docs/AEGIS_INTEGRATION_GUIDE.pdf)** untuk panduan menyeluruh mulai dari pendaftaran aplikasi, bridging akun lama (`email` → `sso_sub`), contoh kode siap pakai (Laravel, Next.js/Node.js, Golang, dan stack lain), Back-Channel Logout, rollout bertahap, QA checklist, hingga troubleshooting.

1. Create an application under **Admin → Apps** (`/admin/apps`), configure audience (`internal_only` vs `external_allowed`), available roles, redirect URIs, post-logout URIs, and optional back-channel logout URI.
2. Save the generated `client_secret` from the one-time modal into the client app's server-side environment (never commit it or expose it to browsers).
3. Open **Admin → Apps → [App] → Integration Kit** (`/admin/apps/[id]/integration`) to copy ready-made configuration and AI prompts for:
   - **Laravel**
   - **Node.js / Next.js**
   - **Golang**
4. All generated kits enforce Authorization Code + PKCE `S256` with confidential server-side token exchange, strict JWKS signature verification (`iss`, `aud`, `exp`, `nonce`), CSRF `state`, and optional RFC 7662 token introspection / back-channel logout.

### Issued Claim Contract

| Claim | Type | Description |
| --- | --- | --- |
| `sub` | `string` | Immutable unique Aegis user identifier |
| `email` | `string` | Verified lowercase email address |
| `email_verified` | `boolean` | Email verification flag |
| `name` | `string` | User display name |
| `sso_user_type` | `"internal" \| "external"` | Account isolation type |
| `app_role` | `string` | Effective role resolved for the target app |
| `groups` | `string[]` | Scoped group slugs assigned to the user |

### Legacy Account Bridging (`email` → `sso_sub`)

Add a nullable unique `sso_sub` column to each client app's local `users` table:

1. On OIDC login, look up strictly by `sso_sub === token.sub`.
2. Only if no row matches `sso_sub` **and** `token.email_verified === true`, optionally match a legacy user once by lowercase `email` where `sso_sub IS NULL`, save `sso_sub = token.sub`, and sign in.
3. On all subsequent logins, match strictly by `sso_sub` — never trust mutable email alone for account takeover prevention.

## Security & Credential Hygiene

- **API / SMTP / OAuth Key Restrictions**: Restrict Resend API keys to sending-only scopes and verified domains, use dedicated low-privilege mailbox credentials for SMTP, limit Google OAuth redirect URIs strictly to `<APP_URL>/api/auth/callback/google`, and configure hard monthly spending caps/alerts.
- **Secret Rotation**:
  - **OIDC Client Secret**: Rotate per app in **Admin → Apps → [App]**; update the client app env immediately.
  - **`BETTER_AUTH_SECRET`**: Generate a new 32+ byte base64url value, update env, and redeploy (rotating invalidates active signed sessions/cookies).
  - **SMTP / Resend / DB Credentials**: Rotate in the provider panel and update `.env` / hPanel atomically.
- **2FA Recovery & Resets**: Users receive 10 single-use backup codes during `/setup-mfa` and can regenerate them or rotate their authenticator app in `/settings/security`. If a user loses both authenticator and backup codes, a `super_admin` can trigger a 2FA reset from `/admin/users/[id]`, forcing fresh TOTP enrollment on next login.
- **Baseline Security Controls**:
  - `.gitignore` and `.dockerignore` exclude `.env*`, `*.pem`, `*.key`, `*.p12`, `*.pfx`, `id_rsa*`, and service-account JSON files.
  - Zero secrets in `NEXT_PUBLIC_*` or `.next/static`.
  - HTTP response headers set `X-Frame-Options: DENY`, `Content-Security-Policy: frame-ancestors 'none'`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: strict-origin-when-cross-origin`, `Permissions-Policy`, and `Cache-Control: no-store` on `/api/auth/oauth2/*`.
  - Internal stack traces and database connection strings are never returned in HTTP error responses.
