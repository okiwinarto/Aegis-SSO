# SSO Oki — Design Specification

**Date:** 2026-12-30  
**Status:** Ready for User Approval (Builder Check Completed)  
**Target Version:** `v1.0.0` (Initial Production Release)

---

## 1. Intent & Why

Oki and his team have built roughly 10+ applications (largely accelerated with AI) across heterogeneous tech stacks—**Laravel (PHP), Node.js / Next.js, Golang**, and others—serving diverse workflows and user roles. This rapid productivity created two growing operational problems:

1. **Account & Password Sprawl:** Each application currently maintains its own login system, forcing team members and external partners to juggle ~10 separate credentials and making access revocation/offboarding error-prone.
2. **Application Discoverability ("App Amnesia"):** With many independent apps deployed, users frequently forget which apps exist and where to find them.

**SSO Oki** solves both problems with a single self-hosted **Identity Provider (OIDC / OAuth 2.1) + App Launcher Portal**: one secure identity protected by mandatory Authenticator App 2FA, one clean dashboard showing only the apps a user is authorized to access, and a standardized AI-ready integration kit so existing and future AI-built apps across any stack can be connected in minutes.

---

## 2. Goals, Non-Goals, and Anti-Goals

### Goals
- **Unified Cross-Stack SSO:** Act as a standard OpenID Connect (OIDC) / OAuth 2.1 Authorization Server for server-side confidential apps across Laravel, Node.js/Next.js, Golang, and future stacks via lightweight app integration.
- **Day-1 Useful App Launcher Portal:** Provide a clean, scannable portal listing all apps assigned to a user—supporting both **OIDC SSO apps** and **Manual Login (Bookmark) apps** so unmigrated legacy apps appear in the portal immediately while migration happens gradually.
- **Strict Internal vs. External Isolation:** Support both internal team members and selected external clients/partners under an **invite-only** model with hard server-side app/group classification and authorization enforcement.
- **Centralized App Access & Flexible Per-App Roles:** Manage who (or which group) can access each app and what base role they hold in that app (`admin`, `staff`, `client`, `viewer`, or app-defined roles), delivered via OIDC claims while allowing legacy apps to consume or ignore role claims initially.
- **High-Assurance Authentication:** Primary login via **Email + Password** and **Passwordless (Magic Link / Email OTP + Passkey)**, plus **Google Login as backup** (strict same-email match), with **Mandatory Authenticator App (TOTP 2FA)** enforced on Password, Magic Link/OTP, and Google login.
- **Polished, Smooth UX:** Clean **Airy Civic Editorial** light default paired with a **Refined Slate Vault** dark mode toggle, including a smooth **"Menyiapkan Sesi SSO..."** launch handoff screen inspired by Jabar Smart ASN.
- **AI Integration Kit:** Built-in admin generator providing OIDC config + copy-paste AI prompts and starter snippets per stack (Laravel, Node.js/Next.js, Golang) including legacy email-matching account linking.
- **Granular Offboarding & Auditability:** Immediate session/token revocation (full suspend or single-app removal), short-lived opaque access tokens, RFC 7662 token introspection + optional Back-Channel Logout webhook for sensitive apps, plus a centralized Audit Log.
- **Dual Hosting Compatibility:** Run cleanly as a single Node.js application + PostgreSQL database on **either a VPS with Docker** or **Hostinger Managed Node.js Web/Cloud Hosting** (zero Redis, zero WebSockets, zero background daemon workers required).

### Non-Goals (v1)
- Public self-registration or open sign-up flows.
- Public SPA / native mobile OIDC clients without a backend server (v1 supports server-side confidential clients only).
- Stateless JWT `access_token`s for centralized microservice API gateways (v1 issues signed JWT `id_token`s + revocable opaque `access_token`s).
- Runtime DB-backed System Settings UI (SMTP, Google OAuth, TTLs, and branding config live in `.env` for v1).
- Replacing fine-grained in-app permission matrices inside each client app (SSO Oki provides identity + app access gate + base per-app role; each app interprets internal feature permissions).
- Multi-tenant white-labeling (custom logos/domains per external client).
- Zero-code reverse-proxy ForwardAuth gateway for untouchable legacy apps.
- Mandatory real-time Back-Channel Logout implementation across all legacy apps (kept opt-in for sensitive apps).

### Anti-Goals (Failure Modes to Actively Prevent)
- **External Leak:** An external client seeing any internal app card in the portal, being assigned to an internal app/group, seeing unrelated client group names in tokens, OR obtaining an OIDC authorization code/token by visiting an internal app's login URL directly.
- **Unauthorized Auto-Provisioning:** Any uninvited email signing in via Google Backup or Magic Link creating an account automatically, or linking a different personal Gmail address.
- **MFA Bypass:** Any Password, Magic Link/OTP, or Google login reaching the portal or minting an OIDC token without completing TOTP 2FA verification (or first-time TOTP enrollment).
- **Big-Bang Migration Trap:** Requiring all 10 existing apps to be refactored before the portal delivers value.
- **Infrastructure Lock-In:** Requiring heavy multi-container Docker services (Keycloak, Authentik, Redis, separate worker processes) that fail on Hostinger Managed Node.js Web Hosting.
- **Secret Exposure or Privilege Escalation:** Storing plaintext client secrets, leaking secrets to `NEXT_PUBLIC_*` variables or client bundles, skipping `redirect_uri` exact matching, or letting non-`super_admin` roles hijack `redirect_uris` / reset a `super_admin`'s 2FA.

---

## 3. Constraints

- **Hosting Flexibility (User Decision):** Must deploy cleanly on **VPS with Docker** (via multi-stage standalone `Dockerfile` + `docker-compose.yml` with PostgreSQL) AND on **Hostinger Managed Node.js Web/Cloud Hosting** (standard `npm run build` + `npm start` connected to managed PostgreSQL such as Neon, Supabase, or Hostinger PostgreSQL). Therefore:
  - No inbound WebSockets.
  - No always-running background worker/cron daemons (HTTP request timeout < 120s).
  - No Redis dependency (rate limiting and session storage use PostgreSQL / lightweight stateless mechanisms).
- **Database (User Decision):** **PostgreSQL** via Drizzle ORM (`drizzle-orm` + `pg`).
- **Heterogeneous Client Ecosystem (User Decision):** Confidential server-side apps running on Laravel (PHP), Node.js/Next.js, Golang, and potentially other server stacks across separate domains or subdomains.
- **Transactional Email (Architect Call):** Use standard **SMTP (`nodemailer`)** as the primary mail transport (works with Hostinger Email, Brevo SMTP, Resend SMTP, and Mailpit in local dev), with an optional Resend HTTP API driver via `.env`.
- **System Configuration (Architect Call):** All system-level configuration (SMTP/Resend, Google OAuth credentials, `SSO_BRAND_NAME`, global `ACCESS_TOKEN_TTL_SECONDS`, session lifetimes) is managed via **`.env`** in v1 (no encrypted DB settings UI).
- **Security & Craft Standards:**
  - Use verified latest stable dependencies (`next` 16.5.x, `better-auth` 1.7.x, `@better-auth/oauth-provider`, `drizzle-orm`, `zod`, Tailwind CSS).
  - Run `npm audit --omit=dev`, lint, typecheck, and production build verification before release.
  - Maintain strict `.gitignore`, safe placeholder-only `.env.example`, SemVer (`CHANGELOG.md`, `package.json`, `README.md`), and Git version control with matching release tags.

---

## 4. Approaches Considered

### Dropped Alternatives
- **Heavy Open-Source IdPs (Keycloak, Authentik, Zitadel):** Require multi-container Docker stacks, Redis/JVM, and high baseline RAM—incompatible with Hostinger Shared/Managed Web Hosting, and still require building a separate custom App Launcher Portal and AI Integration Kit.
- **Hand-Rolled OIDC/OAuth2 Crypto:** Unacceptable security risk for PKCE, JWK rotation, token signing, nonce/state CSRF, and RFC compliance when battle-tested libraries exist.

### Viable Approaches Compared

| Approach | Summary | Trade-Offs |
|---|---|---|
| **Approach A (Selected):** Next.js (TypeScript) + Better Auth (`@better-auth/oauth-provider`) + Drizzle + PostgreSQL | Single full-stack Next.js app housing the OIDC/OAuth 2.1 Provider, Portal Launcher, Admin Console, AI Integration Kit, and Account Security UI. | All requested auth methods (Password, TOTP 2FA, Passkey, Magic Link, Email OTP, Google backup invite-only) and OAuth 2.1/OIDC (`customIdTokenClaims`, `/oauth2/introspect`, `skip_consent`, `postLogin`) come from one cohesive official ecosystem. Runs on VPS Docker & Hostinger Node.js. Trade-off: cannot run on PHP-only shared hosting without Node.js support. |
| **Approach B:** Laravel (PHP) + Laravel Passport + Community OIDC Extension | Single Laravel monolith with Passport + third-party OIDC bridge + separate packages for WebAuthn, Fortify 2FA, Socialite, and Magic Link. | Runs on PHP-only shared hosting with minimal RAM. Trade-off: OIDC support relies on smaller third-party community packages, and assembling 5 auth methods across separate libraries creates higher integration and upgrade friction. |
| **Approach C:** Node.js + `panva/node-oidc-provider` + Custom Auth/Portal UI | OpenID-certified `node-oidc-provider` v9 engine with bespoke auth flows and frontend portal built on top. | Highest enterprise OIDC spec coverage. Trade-off: zero built-in end-user auth (Passkey, TOTP, Magic Link, OTP, Google, invites must be hand-built) and designed strictly for long-lived VPS Node.js processes. |

**Decision:** Oki selected **Approach A (Next.js + Better Auth + PostgreSQL)** for maximum cohesion across modern authentication methods, OIDC custom per-app claims, and dual VPS/Hostinger Node.js deployment.

---

## 5. System Architecture & Behavior

### 5.1 Core Modules (Single Next.js App Router Application)

```
┌───────────────────────────────────────────────────────────────────────┐
│                         SSO Oki (Next.js 16)                          │
├──────────────────────┬─────────────────────────┬──────────────────────┤
│   Auth & MFA Layer   │  OIDC / OAuth 2.1 Core  │  Portal & Admin UI   │
│  (Better Auth 1.7)   │ (@better-auth/oauth-    │  (App Router + RSC)  │
│                      │  provider + jwt)        │                      │
│ • Invite Activation  │ • /.well-known/openid-  │ • /login & /verify-  │
│ • Password + Magic   │   configuration & JWKS  │   2fa & /setup-mfa   │
│   Link/OTP + Passkey │ • /authorize + postLogin│ • /portal (Launcher) │
│ • Google (Backup,    │   MFA & App Access Gate │ • /launch/[slug]     │
│   same-email only)   │ • /token + customClaims │ • /settings/security │
│ • Mandatory TOTP     │ • /userinfo + /intro-   │ • /admin/* (Users,   │
│   Enforcement Gate   │   spect + /end-session  │   Groups, Apps, AI   │
│                      │ • Back-Channel Dispatch │   Kit, Audit Logs)   │
└──────────┬───────────┴────────────┬────────────┴──────────┬───────────┘
           └────────────────────────┼───────────────────────┘
                                    ▼
                        PostgreSQL (Drizzle ORM)
```

### 5.2 Authentication, Invite-Only Onboarding & Mandatory 2FA Rules

#### Initial Super Admin Bootstrap (Architect Call)
- Provide an idempotent CLI seed script (`npm run db:seed-admin` reading `SEED_ADMIN_EMAIL`, `SEED_ADMIN_NAME`, `SEED_ADMIN_PASSWORD` from `.env` only when zero `super_admin` users exist) so production deployments never ship default hardcoded credentials and the first admin still completes mandatory TOTP enrollment on first login.

#### Invite-Only User Lifecycle (User Decision)
- Public sign-up is strictly disabled across **every** path (`disableSignUp: true` on Google OAuth + Better Auth `user.validateUserInfo` & `databaseHooks.user.create.before` rejecting any email without a valid admin-created record/invite).
- **Invite Flow:**
  1. Admin enters `email`, `name`, `userType` (`internal` | `external`), optional `systemRole` (`user` default; only `super_admin` can grant `admin`/`super_admin`, and **`external` users are hard-blocked from ever receiving `admin`/`super_admin`** — Architect Call), initial `groups` (validated against `userType`), and initial `app + role` assignments (validated against `portal_apps.audience`).
  2. Server generates a high-entropy single-use invite token (stored as SHA-256 hash in `user_invites`, expiring in 72 hours — Architect Call) and emails an activation link (`/accept-invite?token=...`). Admin can also copy the invite link directly or resend/revoke it.
  3. On `/accept-invite`, the user confirms their name and sets an initial password (minimum 12 characters — Architect Call), activating their `user` row (`emailVerified = true`, `status = 'active'`).
  4. Immediately after activation, the user is redirected into the **Mandatory TOTP Setup Gate (`/setup-mfa`)**.

#### Mandatory Authenticator App (TOTP 2FA) Matrix (User Decision + Architect Calls)
| Sign-In Method | Role | Requires TOTP 2FA? | Notes |
|---|---|---|---|
| **Email + Password** | Primary | **Yes (Mandatory)** | Handled via Better Auth `twoFactor` challenge flow (no session created until TOTP verified). |
| **Magic Link / Email OTP** | Primary | **Yes (Mandatory)** | Server-side `after` hook intercepts `/magic-link/verify` and `/email-otp/verify`: immediately deletes the provisional session, issues a signed 10-minute 2FA challenge cookie, and redirects to `/login/verify-2fa`. |
| **Google Login** | Backup | **Yes (Mandatory)** *(Architect Call)* | **Strict same-email match ONLY (User Decision):** `disableSignUp: true` + `accountLinking.allowDifferentEmails: false` + `user.validateUserInfo` allowing only existing `active` users whose Google verified email exactly matches their invited SSO Oki email. Users with non-Google domain emails use Password, Magic Link/OTP, or Passkey. After Google callback succeeds, the provisional session is intercepted and requires TOTP verification via the same 2FA challenge cookie. |
| **Passkey (WebAuthn / FIDO2)** | Primary (after enrollment) | **No extra TOTP** *(Architect Call)* | Users may register Passkeys in Account Security *after* completing initial TOTP setup. Passkey satisfies phishing-resistant 2-factor authentication (hardware possession + biometric/PIN). |

#### Mandatory First-Time Enrollment & Session Invariants
- **Hard Enrollment Gate:** Any authenticated user with `twoFactorEnabled !== true` (new invitees, or users whose 2FA was reset by an Admin) is blocked by server-side route guards and `oauthProvider.postLogin` from reaching `/portal`, `/admin`, or completing any OIDC authorization—they are unconditionally redirected to `/setup-mfa`.
- **Enrollment UX (`/setup-mfa`):** Displays QR code + copyable Base32 manual secret for Google Authenticator / Authy / 1Password -> user enters live 6-digit code to verify -> displays **10 single-use Backup Recovery Codes** (hashed at rest) with download/copy + explicit "I have saved my recovery codes" acknowledgment before unlocking `/portal`.
- **No 30-Day 2FA Bypass (Architect Call):** Because TOTP is strictly mandatory for Password, Magic Link/OTP, and Google login, the "Trust this device for 30 days" bypass is **disabled**. Every fresh non-Passkey sign-in requires TOTP. Once verified, the SSO browser session lasts **24 hours idle / 7 days absolute max** (Architect Call), keeping day-to-day switching across apps 1-click without re-prompting.
- **Session Metadata:** Every valid full session records `mfaVerifiedAt` and `authMethod` (`password+totp` | `magic_link+totp` | `email_otp+totp` | `google+totp` | `passkey`). Both Portal Server Components and OIDC hooks assert `session.mfaVerifiedAt !== null` and `user.status === 'active'`.
- **Lost Phone Recovery:** User can enter a one-time Backup Recovery Code on `/login/verify-2fa`, or an authorized Admin can trigger **Reset 2FA** (clears TOTP secret, revokes all active user sessions + OAuth tokens, records Audit Log entry, forces `/setup-mfa` on next login).

### 5.3 Hard Internal vs. External Isolation Policy (Architect Call)

To guarantee the **"External Leak"** anti-goal even against admin mistakes, isolation is enforced structurally in the schema and server-side on every mutation and authorization request:
- Every `portal_apps` row carries `audience: 'internal_only' | 'external_allowed'` (default `'internal_only'`).
- Every `groups` row carries `group_type: 'internal' | 'external'` (default `'internal'`).
- **Hard Server Invariants:**
  1. An `external` user can **never** be assigned `systemRole` of `admin` or `super_admin`.
  2. An `external` user can **never** be added to an `internal` group or assigned to an `internal_only` app.
  3. An `external` group can **never** be assigned to an `internal_only` app.
  4. Switching an existing app from `external_allowed` back to `internal_only` automatically removes all external user/group assignments for that app and revokes their app tokens.

### 5.4 OIDC / OAuth 2.1 Provider, Access Gate & Per-App Roles

#### OIDC Endpoints, Client Archetypes & Token Strategy
- Exposed via Better Auth `@better-auth/oauth-provider` + `jwt` plugin:
  - `/.well-known/openid-configuration` (OIDC Discovery)
  - `/api/auth/jwks` (Asymmetric RS256/EdDSA public keys for stateless `id_token` verification by client apps)
  - `/api/auth/oauth2/authorize` (Authorization Code + PKCE required)
  - `/api/auth/oauth2/token` (Code exchange & optional refresh)
  - `/api/auth/oauth2/userinfo`
  - `/api/auth/oauth2/introspect` (RFC 7662 authenticated client token status check)
  - `/api/auth/oauth2/revoke`
  - `/api/auth/oauth2/end-session` (RP-Initiated Logout)
- **Confidential Server-Side Clients Only (User Decision):** All v1 SSO apps are server-side confidential clients (`application_type: "web"`, `token_endpoint_auth_method: "client_secret_basic"` / `"client_secret_post"`, `require_pkce: true`, `skip_consent: true`, `enable_end_session: true`). No public browser SPA clients and no OIDC browser CORS surface in v1.
- **Client Secret Hygiene:** Generated via `adminCreateOAuthClient`, displayed **once** on creation/rotation, and stored hashed. Linked to `portal_apps` via `metadata: { portalAppId }`.
- **Token Format & Lifetimes (Architect Call — aligned natively with `@better-auth/oauth-provider`):**
  - **ID Token:** Asymmetric signed JWT verified by client apps via JWKS.
  - **Access Token:** **Opaque revocable token** stored in PostgreSQL (no RFC 8707 `resource` stateless JWT access tokens in v1) with a global short-lived TTL (`ACCESS_TOKEN_TTL_SECONDS`, default `900` = 15 minutes via `.env`), ensuring immediate DB revocation and accurate `/oauth2/introspect` responses.
  - **Refresh Tokens:** Disabled by default (`portal_apps.allow_offline_access = false`)—standard web apps rely on their own app session + seamless 1-click SSO re-auth when needed. Apps that genuinely need background token refresh can opt into `allow_offline_access = true`, and SSO Oki explicitly purges all matching refresh tokens from PostgreSQL upon user suspension or app-access revocation.

#### Centralized Access Gate, Role Resolution & App Status Behavior
- **Strict Separation Between SSO Admin (`systemRole`) and App Membership (`app_role`):** Being an SSO `admin` or `super_admin` only governs access to the SSO Oki Admin Console—it does **not** automatically grant membership in client applications. Every user (including SSO admins) only sees and can log into apps where they have an effective assignment.
- **Multi-App Per-User Role Independence (User Requirement):** A single account naturally holds completely different roles—or no access at all—across different apps. For example, one account (`rina@team.id`) can simultaneously be:
  - `admin` on **App A (Invoice)** -> sees App A with `admin` badge, receives `"app_role": "admin"` in App A's OIDC token.
  - `member` on **App B (Tracker Proyek)** -> sees App B with `member` badge, receives `"app_role": "member"` in App B's OIDC token.
  - **Not a member** on **App C (Monitor Server)** -> App C is hidden from Rina's `/portal` AND blocked server-side at `/oauth2/authorize` & `/oauth2/token` (logged as `oidc.authorize.denied`).
  - Each app defines its own custom ordered role vocabulary in `portal_apps.available_roles` (e.g., `["admin", "finance", "member"]` vs `["owner", "editor", "viewer"]`).
- **Role Resolution Algorithm (Architect Call):**
  1. Verify hard audience rule: if `user.userType === 'external'` and `app.audience === 'internal_only'` -> deny (`null`).
  2. Look up direct assignment in `app_user_assignments (app_id, user_id)`:
     - If `access_effect === 'deny'` -> **explicitly denied (`null`)**, overriding any group grant (handles exceptions where a user belongs to a broad team group but must be excluded from one sensitive app).
     - If `access_effect === 'allow'` -> that exact `role` wins (can either upgrade or downgrade the user's group role on this specific app).
  3. Otherwise, look up all `app_group_assignments` matching the user's groups for `app_id`. If one or more match, pick the highest-priority role according to the order defined in `portal_apps.available_roles` (index `0` = highest privilege).
  4. If neither exists -> **Not a Member / Access Denied** (`null`).
- **App Lifecycle Status Behavior (`portal_apps.status` — Architect Call):**
  - `active`: Normal visibility and OIDC authorization for assigned users.
  - `maintenance`: Displays a `"Sedang Maintenance"` badge on `/portal`; blocks regular users at OIDC `/authorize` and `/token` (redirecting to a clean maintenance notice screen), while still allowing **assigned** users whose effective `app_role === 'admin'` on that app (or an assigned `super_admin`) to log in for troubleshooting. Unassigned users remain strictly denied.
  - `archived`: Hidden from `/portal`, OAuth client disabled so new authorizations/tokens fail, and active OAuth tokens for that app are automatically revoked.
- **Dual Enforcement Points:**
  1. **Before issuing Authorization Code (`oauthProvider.postLogin` / authorize check):** If the user is suspended, lacks verified MFA, lacks access for the requested `client_id`, or hits a `maintenance`/`archived` app without bypass privilege -> redirect to `/access-denied` or `/app-maintenance` (or `/setup-mfa` / `/login/verify-2fa`). Zero authorization codes are issued. On success, record `(session_id, user_id, app_id, oauth_client_id)` in `session_app_grants`.
  2. **During Token & UserInfo Generation (`customIdTokenClaims`, `customAccessTokenClaims`, `customUserInfoClaims`):** Re-verify active user status, app status, and app assignment on every code exchange, refresh grant, and `/userinfo` call. If access was revoked since login, **throw an error to block token issuance**.

#### Standardized OIDC Claim Contract & Privacy-Scoped `groups`
Returned consistently in both `id_token` and `/userinfo` (when `openid profile email` scopes are requested):
```json
{
  "sub": "usr_01J...",
  "email": "budi@client.co.id",
  "email_verified": true,
  "name": "Budi Santoso",
  "sso_user_type": "external",
  "app_role": "reviewer",
  "groups": ["client-nusantara"]
}
```
- **Privacy Scoping of `groups` (Architect Call):**
  - On **`external_allowed` apps:** Include **only** the slugs of the user's groups explicitly assigned to that app (so Client A's app never sees Client B's group slugs or internal team slugs).
  - On **`internal_only` apps:** Include the union of the user's `internal` group slugs and any groups assigned to that app (never leaking unrelated external client group slugs).
- **Legacy App Compatibility & Email Bridging:** Existing apps can ignore `app_role` and `groups` initially while getting full identity verification + server-side App Access Gate protection. In the AI Integration Kit, the standard migration pattern on OIDC callback is:
  1. Validate `id_token` signature (JWKS), `iss`, `aud`, `exp`, and `email_verified === true`.
  2. Look up local user by `sso_sub === claims.sub`.
  3. Fallback match by normalized `email === claims.email.toLowerCase()` and bind `sso_sub = claims.sub` (preserving historical local data).
  4. Otherwise, Just-In-Time (JIT) create a local user row seeded with `app_role`.

#### Granular Offboarding, Revocation & Post-TTL Back-Channel Logout (User Decision + Architect Call)
- **Full User Suspension / User Global Sign-Out:**
  1. Immediately deletes all active SSO sessions + all OAuth access & refresh tokens for the user in PostgreSQL.
  2. `POST /api/auth/oauth2/introspect` immediately returns `{ "active": false }`.
  3. Queries `session_app_grants` for all terminated sessions and dispatches signed OIDC Back-Channel Logout JWT POSTs (best-effort async with 5s timeout, logged to Audit Log) to every granted app that configured `backchannel_logout_uri`—working reliably **even after** the 15-minute access token has expired.
- **Single-App Access Removal or Role Downgrade:**
  1. Preserves the user's central SSO session and access to their other apps.
  2. Immediately deletes all OAuth access & refresh tokens for `(user_id, target_oauth_client_id)` and deletes the matching `session_app_grants` rows.
  3. If the target app configured `backchannel_logout_uri`, dispatches a signed Back-Channel Logout notification solely to that app so sensitive apps apply removals/downgrades immediately.

### 5.5 Portal Launcher, Account Security, Admin Console & AI Integration Kit

#### Portal Launcher (`/portal`) & SSO Handoff (`/launch/[slug]`)
- **App Modes:**
  - `sso`: Clicking the card opens `/launch/[slug]` with the **"Menyiapkan Sesi SSO..."** card (app icon + subtle animated ring, app name & description, active role badge, `"← Kembali ke Portal"`, `"Buka Aplikasi Sekarang ↗"`) and opens the app's SP-initiated OIDC `launch_url` (e.g., `https://invoice.oki.id/auth/sso`) in a new tab (with fallback button if pop-ups are blocked). Because the user holds an active MFA-verified SSO session and `skip_consent` is enabled, the PKCE OIDC round-trip completes seamlessly.
  - `bookmark` (Gradual Migration): Displayed with a warm amber `"Login Manual"` badge; opens `/launch/[slug]` explaining manual login mode and launches the target URL in a new tab.
- **Portal Controls:** Instant search, category filter pills, persona-aware visibility (external clients never see internal apps or internal stack labels), Light/Dark toggle, and Account Security shortcut.

#### Account Security (`/settings/security`)
- Profile summary (`name`, `email`, `Tim Internal` / `Mitra Eksternal` badge, assigned groups).
- Password management (change password).
- Authenticator App 2FA status (always Active; option to re-enroll/rotate device after verifying current TOTP + view count of remaining Backup Recovery Codes / regenerate codes).
- Passkeys management (add/rename/delete WebAuthn Passkeys).
- Backup Google Account status (shows whether same-email Google account is linked; option to unlink if connected).
- Active SSO sessions list with "Keluar dari Perangkat Lain" and "Keluar dari Semua Sesi".

#### Admin Console (`/admin`) & RBAC Boundaries (Architect Call)
- **`super_admin` Exclusive Privileges:** Manage `admin`/`super_admin` accounts (invite, edit, suspend, reset 2FA), create/archive SSO apps, edit security-critical OIDC client fields (`audience`, `redirect_uris`, `post_logout_redirect_uris`, `backchannel_logout_uri`, `allow_offline_access`), and rotate `client_secret`.
- **`admin` Privileges:** Manage standard (`systemRole = 'user'`) internal & external users, invites, groups, bookmark apps, non-security app display metadata (name, description, category, icon, sort order, `maintenance` toggle), and non-admin app access/role assignments. Hard-blocked from elevating `systemRole`, modifying `super_admin`/fellow `admin` accounts, or assigning themselves to apps they don't already have permission to manage.
- **Admin Modules:**
  1. **Users & Invites (`/admin/users`):** Filterable directory, invite modal, copy/resend/revoke invite link, edit user type/groups, **Suspend / Reactivate**, **Revoke All Sessions**, and **Reset 2FA**.
  2. **Groups (`/admin/groups`):** CRUD groups (`internal` / `external`), manage members, view assigned apps.
  3. **Applications (`/admin/apps`):** CRUD apps (`sso` / `bookmark`, `internal_only` / `external_allowed`, `active` / `maintenance` / `archived`), icon monogram/color, category, stack label, `launch_url`, OIDC URIs, `allow_offline_access`, ordered `available_roles`, and one-time Client Secret copy/rotation.
  4. **Access & Role Matrix (`/admin/apps/[id]/access` & user access overview):** Manage per-app access and custom roles for individuals or groups (enforcing audience rules), including explicit per-user **Allow (custom role override)** or **Deny (exclude from group)** exceptions, plus an effective-access table per user showing their exact role—or *"Tidak Ada Akses"*—across all apps.
  5. **AI Integration Kit (`/admin/apps/[id]/integration`):** Displays Issuer URL, Discovery URL (`/.well-known/openid-configuration`), Client ID, Claim Schema (`sub`, `email`, `app_role`, `sso_user_type`, `groups`), and one-click copyable **AI Prompt Templates + Minimal Reference Snippets** for:
     - **Laravel (PHP)** (`socialiteproviders/oidc` or lightweight OIDC controller + email linking)
     - **Node.js / Next.js** (`openid-client` v6 / Better Auth / Auth.js)
     - **Golang** (`coreos/go-oidc` + `golang.org/x/oauth2`)
     - Plus optional RFC 7662 Introspection & Back-Channel Logout snippets for sensitive apps.
  6. **Audit Logs (`/admin/audit-logs`):** Searchable, paginated audit trail recording `auth.login.success`, `auth.login.failed`, `auth.mfa.enrolled`, `auth.mfa.verified`, `auth.mfa.failed`, `auth.mfa.reset`, `oidc.authorize.granted`, `oidc.authorize.denied`, `oidc.token.issued`, `oidc.backchannel_logout.sent`, `admin.invite.created`, `admin.user.suspended`, `admin.access.updated`, `admin.app.created`, `admin.app.secret_rotated` — with actor, target, app, IP, user-agent, outcome, and JSONB metadata.

### 5.6 Visual Design System (User Decision)

- **Default Light Mode — Airy Civic Editorial:**
  - Canvas `#F6F8F7` with subtle micro-dot grid, crisp white `#FFFFFF` cards, `#E5E7EB` hairline borders, `#111827` primary ink, `#525E6E` secondary ink.
  - Primary accent: **Deep Forest Emerald (`#0F5132` / hover `#146C43`)**. Secondary/manual-badge accent: **Warm Amber (`#D97706`)**.
  - Signature thin top accent stripe (`#0F5132 -> #198754 -> #D97706`) on primary auth cards, greeting hero card, and SSO handoff card.
- **Dark Mode Toggle — Refined Slate Vault:**
  - Canvas `#0F1115` with subtle hairline grid, elevated `#161920` cards, `#262B36` borders, `#F3F4F6` ivory text, `#9CA3AF` muted ink.
  - Primary accent: **Calm Emerald (`#10B981`)**, secondary **Warm Amber (`#F59E0B`)** — strictly no neon glow or cliché gradients.
- **Layouts:**
  - **Login & 2FA:** Centered split-card (left identity/security summary panel + right clean auth panel with tab switcher for `Password` | `Magic Link` | `Passkey` and `Google` backup divider).
  - **Portal:** Top navigation bar + greeting hero banner with security status pills + wide app directory with search, category pills, and 3-column card grid.
  - **SSO Handoff:** Centered focused card matching the Jabar Smart ASN transition pattern.
- **Copy & Tone:** Natural, grounded Indonesian UI copy tailored to Oki's workspace (zero robotic buzzwords).

### 5.7 High-Level Data Model (PostgreSQL + Drizzle ORM)

- **Better Auth Managed Tables (Extended):**
  - `user`: standard Better Auth fields + `userType` (`'internal' | 'external'`), `systemRole` (`'super_admin' | 'admin' | 'user'`), `status` (`'invited' | 'active' | 'suspended'`), `twoFactorEnabled` (boolean).
  - `session`: standard Better Auth fields + `mfaVerifiedAt` (timestamp nullable), `authMethod` (text nullable).
  - `account`, `verification`, `twoFactor`, `passkey`, `jwks`, `oauthClient`, `oauthAccessToken`, `oauthRefreshToken`, `oauthConsent`.
- **SSO Oki Domain Tables:**
  - `user_invites`: `id`, `email`, `name`, `user_type`, `system_role`, `token_hash` (unique), `preset_group_ids` (jsonb), `preset_app_roles` (jsonb), `invited_by` (FK `user`), `expires_at`, `accepted_at`, `revoked_at`, `created_at`.
  - `groups`: `id`, `slug` (unique), `name`, `description`, `group_type` (`'internal' | 'external'`), `created_at`, `updated_at`.
  - `group_members`: composite PK `(group_id, user_id)`, `added_by`, `created_at`.
  - `portal_apps`: `id`, `slug` (unique), `name`, `description`, `category`, `stack_label`, `icon_text`, `icon_url`, `accent_color`, `mode` (`'sso' | 'bookmark'`), `audience` (`'internal_only' | 'external_allowed'`), `launch_url`, `oauth_client_id` (unique nullable), `allow_offline_access` (boolean default `false`), `available_roles` (jsonb `string[]`), `default_role`, `status` (`'active' | 'maintenance' | 'archived'`), `sort_order`, `created_at`, `updated_at`.
  - `app_user_assignments`: unique `(app_id, user_id)`, `access_effect` (`'allow' | 'deny'`, default `'allow'`), `role` (nullable when `access_effect = 'deny'`), `assigned_by`, `created_at`, `updated_at`.
  - `app_group_assignments`: unique `(app_id, group_id)`, `role`, `assigned_by`, `created_at`, `updated_at`.
  - `session_app_grants`: `id`, `session_id` (FK `session` on delete cascade), `user_id` (FK `user` on delete cascade), `app_id` (FK `portal_apps` on delete cascade), `oauth_client_id`, `granted_at` — unique `(session_id, app_id)`. Tracks authorized apps per SSO session for reliable post-TTL Back-Channel Logout dispatch.
  - `audit_logs`: `id`, `event_type`, `actor_user_id`, `target_user_id`, `app_id`, `ip_address`, `user_agent`, `outcome` (`'success' | 'denied' | 'failed'`), `metadata` (jsonb), `created_at` (indexed on `created_at`, `event_type`, `actor_user_id`, `app_id`).
  - `rate_limits`: PostgreSQL-backed rate-limiter table so brute-force protection works across restarts without Redis.

### 5.8 Security Hardening & Deployment

- **Rate Limiting & Brute-Force Protection:** PostgreSQL-backed rate limiter on `/login`, `/magic-link`, `/email-otp`, `/two-factor/verify-totp`, `/accept-invite`, and `/oauth2/token`.
- **Headers & Cookies:** `HttpOnly`, `Secure` (in production), `SameSite=Lax` cookies; `X-Frame-Options: DENY` & `frame-ancestors 'none'` CSP on auth/OIDC pages to prevent clickjacking; strict `Origin` checks on admin routes; zero stack traces or internal env details in HTTP error responses.
- **Dual Deployment Deliverables:**
  1. **VPS Docker:** Multi-stage `Dockerfile` (Next.js `output: "standalone"`), `docker-compose.yml` (`app` + `postgres:17-alpine`, plus optional `mailpit` profile for dev/staging), healthcheck endpoint (`/api/health`).
  2. **Hostinger Managed Node.js Web Hosting:** Clean `npm run build` + `npm start` scripts, `drizzle-kit migrate` release script, environment documentation for connecting to Neon/Supabase/Hostinger PostgreSQL and Hostinger SMTP.
- **Documentation & Git Hygiene:** Initialize Git repo with strict `.gitignore`, `.env.example` (placeholders only), `README.md` (local dev, Docker VPS deploy, Hostinger Node.js deploy, first admin seed), and `CHANGELOG.md` aligned with `package.json` SemVer + Git tags.

---

## 6. What's Left to the Builder

The following implementation details are intentionally left to the implementation plan and builder, provided they preserve the contracts and constraints above:
- Exact UI component library primitives (e.g., Tailwind + minimal Radix/accessible primitives vs clean custom components), icon library (e.g., Lucide), and typography pairing (clean sans + crisp monospace for 6-digit OTP & Client IDs).
- Exact Better Auth v1.7 Drizzle adapter table mapping and exact plugin hook wiring verified against installed package types during implementation.
- Folder layout under `src/` (App Router route groups, Drizzle schema modules, service layer structure).
- Email HTML template styling for Invite, Magic Link, Email OTP, and Password Reset emails.
- Exact pagination size, table filter UX, and test suite structure (Vitest unit/integration tests covering MFA gate, invite-only allowlist, external-audience hard isolation, access-gate denial, role precedence, privacy-scoped `groups` claims, and granular revocation).
