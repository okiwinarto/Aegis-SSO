import type { AppAudience } from "@/db/schema";

export const CLIENT_SECRET_PLACEHOLDER = "<PASTE_CLIENT_SECRET_HERE>";

export interface IntegrationKitInput {
  appName: string;
  appSlug: string;
  issuerUrl: string;
  clientId: string;
  redirectUris: string[];
  postLogoutRedirectUris?: string[];
  backchannelLogoutUri?: string | null;
  allowOfflineAccess?: boolean;
  availableRoles: string[];
  defaultRole: string;
  audience: AppAudience;
}

export interface IntegrationClaimContractItem {
  claim: string;
  type: string;
  description: string;
  example: string;
}

export interface IntegrationStackKit {
  label: string;
  envTemplate: string;
  aiPrompt: string;
  codeSnippet: string;
  optionalSecuritySnippet: string;
}

export interface IntegrationKit {
  issuerUrl: string;
  discoveryUrl: string;
  jwksUrl: string;
  tokenUrl: string;
  userinfoUrl: string;
  introspectUrl: string;
  endSessionUrl: string;
  claimContract: IntegrationClaimContractItem[];
  stacks: {
    laravel: IntegrationStackKit;
    nextjs: IntegrationStackKit;
    golang: IntegrationStackKit;
  };
}

function phpSingleQuote(value: string): string {
  return `'${value.replaceAll("\\", "\\\\").replaceAll("'", "\\'")}'`;
}

function buildCommonPromptHeader(params: {
  stackLabel: string;
  input: IntegrationKitInput;
  issuerUrl: string;
  discoveryUrl: string;
  jwksUrl: string;
  authorizationUrl: string;
  tokenUrl: string;
  userinfoUrl: string;
  introspectUrl: string;
  endSessionUrl: string;
  primaryRedirect: string;
  postLogoutRedirect: string;
  backchannelUri: string;
  scopes: string;
}): string {
  const { input } = params;
  const audienceRule =
    input.audience === "internal_only"
      ? "Only internal users (`sso_user_type === \"internal\"`) are issued tokens for this app."
      : "Both internal and external users may sign in (`sso_user_type` is `\"internal\"` or `\"external\"`). Always scope groups strictly to the `groups` claim issued in the token.";

  return [
    `Implement OpenID Connect (Authorization Code + PKCE S256, confidential server-side client) SSO login in this ${params.stackLabel} application.`,
    "",
    "Identity Provider Configuration (never hardcode secrets):",
    `- Application Name: ${input.appName} (${input.appSlug})`,
    `- Issuer URL: ${params.issuerUrl}`,
    `- Discovery URL: ${params.discoveryUrl}`,
    `- Authorization URL: ${params.authorizationUrl}`,
    `- Token URL: ${params.tokenUrl}`,
    `- UserInfo URL: ${params.userinfoUrl}`,
    `- JWKS URL: ${params.jwksUrl}`,
    `- Introspection URL (RFC 7662, optional): ${params.introspectUrl}`,
    `- End-Session URL: ${params.endSessionUrl}`,
    `- Client ID: ${input.clientId}`,
    `- Client Secret: use env var (${CLIENT_SECRET_PLACEHOLDER})`,
    `- Redirect URI(s): ${input.redirectUris.length > 0 ? input.redirectUris.join(", ") : params.primaryRedirect}`,
    `- Post-Logout Redirect URI: ${params.postLogoutRedirect}`,
    `- Back-Channel Logout URI (optional): ${params.backchannelUri}`,
    `- Scopes: ${params.scopes}`,
    `- Audience Policy: ${audienceRule}`,
    `- Available \`app_role\` values: ${input.availableRoles.join(", ")} (default: ${input.defaultRole})`,
    "",
    "Required Security & Account Linking Rules:",
    "1. Fetch discovery metadata from Discovery URL and verify ID Token signatures strictly against JWKS URL (`iss`, `aud === CLIENT_ID`, `exp`, `nonce`, and PKCE `S256` + CSRF `state`). Never decode JWTs without cryptographic verification.",
    "2. Store `sso_sub` (unique, nullable for legacy users) on your local `users` table.",
    "3. Login lookup order:",
    "   a. Find user by `sso_sub === claims.sub`.",
    "   b. If not found AND `claims.email_verified === true`, find legacy user by normalized lowercase `email === claims.email`, link `sso_sub = claims.sub`, and save. Refuse auto-linking if `email_verified !== true`.",
    "   c. Optionally auto-provision a new user if your app allows JIT provisioning, otherwise deny with a clear message.",
    "4. Read authorization role strictly from `claims.app_role` (allowlisted against: " +
      input.availableRoles.join(", ") +
      ") and tenant/team visibility from `claims.groups` (string array). Do NOT trust client-supplied roles.",
    "5. Regenerate the local app session ID on login, keep access tokens server-side only (never in localStorage), and redirect to End-Session URL with `post_logout_redirect_uri` on logout.",
    "6. Optional hardening: add an RFC 7662 Token Introspection check on sensitive actions AND a Back-Channel Logout endpoint (`POST`) validating `logout_token` (`typ: logout+jwt`, `events[\"http://schemas.openid.net/event/backchannel-logout\"]`, no `nonce`, `iss`, `aud`, `jti` replay protection) to revoke local sessions by `sub`/`sid`.",
  ].join("\n");
}

function buildLaravelKit(
  input: IntegrationKitInput,
  urls: {
    issuerUrl: string;
    discoveryUrl: string;
    jwksUrl: string;
    authorizationUrl: string;
    tokenUrl: string;
    userinfoUrl: string;
    introspectUrl: string;
    endSessionUrl: string;
    primaryRedirect: string;
    postLogoutRedirect: string;
    backchannelUri: string;
    scopes: string;
  },
): IntegrationStackKit {
  const envTemplate = [
    `SSO_ISSUER_URL=${urls.issuerUrl}`,
    `SSO_DISCOVERY_URL=${urls.discoveryUrl}`,
    `SSO_CLIENT_ID=${input.clientId}`,
    `SSO_CLIENT_SECRET=${CLIENT_SECRET_PLACEHOLDER}`,
    `SSO_REDIRECT_URI=${urls.primaryRedirect}`,
    `SSO_POST_LOGOUT_REDIRECT_URI=${urls.postLogoutRedirect}`,
    `SSO_SCOPES="${urls.scopes}"`,
  ].join("\n");

  const aiPrompt = buildCommonPromptHeader({
    stackLabel: "Laravel (PHP 8.2+)",
    input,
    ...urls,
  }) +
    "\n\nLaravel Implementation Notes:\n- Prefer `firebase/php-jwt` + cached JWKS from `SSO_DISCOVERY_URL` (or Laravel Socialite custom OIDC driver with PKCE enabled).\n- Add a migration adding nullable unique `sso_sub` and `sso_role` columns on `users`.\n- Call `request()->session()->regenerate()` after `Auth::login($user)`.";

  const codeSnippet = `<?php
// app/Http/Controllers/SsoController.php
use Firebase\\JWT\\JWK;
use Firebase\\JWT\\JWT;
use Illuminate\\Http\\Request;
use Illuminate\\Support\\Facades\\Auth;
use Illuminate\\Support\\Facades\\Cache;
use Illuminate\\Support\\Facades\\Http;
use Illuminate\\Support\\Str;

class SsoController
{
    public function redirect(Request $request)
    {
        $discovery = Cache::remember('sso.discovery', 3600, fn () =>
            Http::get(config('services.sso.discovery_url'))->throw()->json()
        );

        $state = Str::random(40);
        $nonce = Str::random(40);
        $verifier = Str::random(64);
        $challenge = rtrim(strtr(base64_encode(hash('sha256', $verifier, true)), '+/', '-_'), '=');

        $request->session()->put('sso_state', $state);
        $request->session()->put('sso_nonce', $nonce);
        $request->session()->put('sso_verifier', $verifier);

        $query = http_build_query([
            'response_type' => 'code',
            'client_id' => config('services.sso.client_id'),
            'redirect_uri' => config('services.sso.redirect_uri'),
            'scope' => config('services.sso.scopes', ${phpSingleQuote(urls.scopes)}),
            'state' => $state,
            'nonce' => $nonce,
            'code_challenge' => $challenge,
            'code_challenge_method' => 'S256',
        ]);

        return redirect($discovery['authorization_endpoint'] . '?' . $query);
    }

    public function callback(Request $request)
    {
        abort_unless(
            hash_equals((string) $request->session()->pull('sso_state'), (string) $request->query('state')),
            403,
            'Invalid OIDC state'
        );

        $discovery = Http::get(config('services.sso.discovery_url'))->throw()->json();
        $tokenRes = Http::asForm()
            ->withBasicAuth(config('services.sso.client_id'), config('services.sso.client_secret'))
            ->post($discovery['token_endpoint'], [
                'grant_type' => 'authorization_code',
                'code' => (string) $request->query('code'),
                'redirect_uri' => config('services.sso.redirect_uri'),
                'code_verifier' => (string) $request->session()->pull('sso_verifier'),
            ])->throw()->json();

        $jwks = Cache::remember('sso.jwks', 300, fn () =>
            Http::get($discovery['jwks_uri'])->throw()->json()
        );
        $claims = (array) JWT::decode($tokenRes['id_token'], JWK::parseKeySet($jwks));

        abort_unless(($claims['iss'] ?? null) === config('services.sso.issuer_url'), 403);
        abort_unless(($claims['aud'] ?? null) === config('services.sso.client_id'), 403);
        abort_unless(hash_equals((string) $request->session()->pull('sso_nonce'), (string) ($claims['nonce'] ?? '')), 403);

        $user = \\App\\Models\\User::where('sso_sub', $claims['sub'])->first();
        if (! $user && ($claims['email_verified'] ?? false) === true) {
            $user = \\App\\Models\\User::whereRaw('LOWER(email) = ?', [strtolower($claims['email'])])->first();
            if ($user) {
                $user->update(['sso_sub' => $claims['sub']]);
            }
        }
        abort_if(! $user, 403, 'Akun lokal belum terhubung.');

        $allowedRoles = [${input.availableRoles.map(phpSingleQuote).join(", ")}];
        $appRole = in_array($claims['app_role'] ?? '', $allowedRoles, true)
            ? $claims['app_role']
            : ${phpSingleQuote(input.defaultRole)};

        $request->session()->regenerate();
        $request->session()->put('sso_role', $appRole);
        $request->session()->put('sso_groups', $claims['groups'] ?? []);
        $request->session()->put('sso_sid', $claims['sid'] ?? null);
        Auth::login($user);

        return redirect('/dashboard');
    }
}`;

  const optionalSecuritySnippet = `<?php
// Optional 1: RFC 7662 Token Introspection check
function isSsoTokenActive(string $accessToken): bool
{
    $res = Http::asForm()
        ->withBasicAuth(config('services.sso.client_id'), config('services.sso.client_secret'))
        ->post(${phpSingleQuote(urls.introspectUrl)}, ['token' => $accessToken])
        ->throw()
        ->json();

    return ($res['active'] ?? false) === true;
}

// Optional 2: Back-Channel Logout endpoint (POST ${urls.backchannelUri})
// Exclude this route from CSRF middleware.
public function backchannelLogout(Request $request)
{
    $logoutToken = (string) $request->input('logout_token');
    abort_unless(substr_count($logoutToken, '.') === 2, 400);
    $header = json_decode(JWT::urlsafeB64Decode(explode('.', $logoutToken)[0]), true);
    abort_unless(is_array($header) && ($header['typ'] ?? null) === 'logout+jwt', 400);

    $jwks = Http::get(${phpSingleQuote(urls.jwksUrl)})->throw()->json();
    $claims = (array) JWT::decode($logoutToken, JWK::parseKeySet($jwks));
    $events = (array) ($claims['events'] ?? []);

    abort_unless(($claims['iss'] ?? null) === config('services.sso.issuer_url'), 400);
    abort_unless(($claims['aud'] ?? null) === config('services.sso.client_id'), 400);
    abort_if(array_key_exists('nonce', $claims), 400);
    abort_unless(isset($events['http://schemas.openid.net/event/backchannel-logout']), 400);

    // Reject replayed jti and invalidate sessions matching $claims['sub'] / $claims['sid'].
    if (! Cache::add('sso.bcl.' . $claims['jti'], 1, 300)) {
        return response()->json(['error' => 'replay_detected'], 400);
    }

    // Example: revokeDBSessions($claims['sub'], $claims['sid'] ?? null);
    return response()->noContent();
}`;

  return {
    label: "Laravel (PHP)",
    envTemplate,
    aiPrompt,
    codeSnippet,
    optionalSecuritySnippet,
  };
}

function buildNextjsKit(
  input: IntegrationKitInput,
  urls: {
    issuerUrl: string;
    discoveryUrl: string;
    jwksUrl: string;
    authorizationUrl: string;
    tokenUrl: string;
    userinfoUrl: string;
    introspectUrl: string;
    endSessionUrl: string;
    primaryRedirect: string;
    postLogoutRedirect: string;
    backchannelUri: string;
    scopes: string;
  },
): IntegrationStackKit {
  const envTemplate = [
    `SSO_ISSUER_URL=${urls.issuerUrl}`,
    `SSO_DISCOVERY_URL=${urls.discoveryUrl}`,
    `SSO_CLIENT_ID=${input.clientId}`,
    `SSO_CLIENT_SECRET=${CLIENT_SECRET_PLACEHOLDER}`,
    `SSO_REDIRECT_URI=${urls.primaryRedirect}`,
    `SSO_POST_LOGOUT_REDIRECT_URI=${urls.postLogoutRedirect}`,
    `SSO_SCOPES=${urls.scopes}`,
  ].join("\n");

  const aiPrompt =
    buildCommonPromptHeader({
      stackLabel: "Node.js / Next.js (App Router + TypeScript)",
      input,
      ...urls,
    }) +
    "\n\nNext.js / Node.js Implementation Notes:\n- Use `openid-client` (v6) or `jose` with server-side Route Handlers (`app/api/auth/sso/login/route.ts` and `callback/route.ts`).\n- Store `state`, `nonce`, and PKCE `code_verifier` in short-lived `HttpOnly`, `SameSite=Lax`, `Secure` cookies.\n- Never put `SSO_CLIENT_SECRET` in any `NEXT_PUBLIC_*` variable or client component.";

  const codeSnippet = `// app/api/auth/sso/callback/route.ts
import { createRemoteJWKSet, jwtVerify } from "jose";
import { NextRequest, NextResponse } from "next/server";

const ALLOWED_ROLES = new Set(${JSON.stringify(input.availableRoles)});
const jwks = createRemoteJWKSet(new URL(${JSON.stringify(urls.jwksUrl)}));

export async function GET(request: NextRequest) {
  const code = request.nextUrl.searchParams.get("code");
  const state = request.nextUrl.searchParams.get("state");
  const expectedState = request.cookies.get("sso_state")?.value;
  const expectedNonce = request.cookies.get("sso_nonce")?.value;
  const codeVerifier = request.cookies.get("sso_verifier")?.value;

  if (!code || !state || !expectedState || state !== expectedState || !codeVerifier) {
    return NextResponse.json({ error: "Invalid OIDC state" }, { status: 403 });
  }

  const basicAuth = Buffer.from(
    \`\${process.env.SSO_CLIENT_ID}:\${process.env.SSO_CLIENT_SECRET}\`,
  ).toString("base64");

  const tokenRes = await fetch(${JSON.stringify(urls.tokenUrl)}, {
    method: "POST",
    headers: {
      "Content-Type": "application/x-www-form-urlencoded",
      Authorization: \`Basic \${basicAuth}\`,
    },
    body: new URLSearchParams({
      grant_type: "authorization_code",
      code,
      redirect_uri: process.env.SSO_REDIRECT_URI!,
      code_verifier: codeVerifier,
    }),
  });

  if (!tokenRes.ok) {
    return NextResponse.json({ error: "Token exchange failed" }, { status: 401 });
  }

  const tokens = (await tokenRes.json()) as { id_token: string; access_token: string };
  const { payload } = await jwtVerify(tokens.id_token, jwks, {
    issuer: process.env.SSO_ISSUER_URL!,
    audience: process.env.SSO_CLIENT_ID!,
  });

  if (!expectedNonce || payload.nonce !== expectedNonce) {
    return NextResponse.json({ error: "Invalid nonce" }, { status: 403 });
  }

  const sub = String(payload.sub);
  const email = typeof payload.email === "string" ? payload.email.toLowerCase() : "";
  const emailVerified = payload.email_verified === true;
  const rawRole = typeof payload.app_role === "string" ? payload.app_role : "";
  const appRole = ALLOWED_ROLES.has(rawRole) ? rawRole : ${JSON.stringify(input.defaultRole)};
  const groups = Array.isArray(payload.groups) ? payload.groups.map(String) : [];

  // 1. Look up local user by sso_sub === sub
  // 2. If not found && emailVerified === true, link legacy user by email -> set sso_sub = sub
  // 3. Create HttpOnly server session storing { userId, appRole, groups, sid: payload.sid }
  void email;
  void emailVerified;
  void appRole;
  void groups;
  void sub;

  const res = NextResponse.redirect(new URL("/dashboard", request.url));
  res.cookies.delete("sso_state");
  res.cookies.delete("sso_nonce");
  res.cookies.delete("sso_verifier");
  return res;
}`;

  const optionalSecuritySnippet = `// Optional 1: RFC 7662 Token Introspection
export async function introspectSsoToken(accessToken: string): Promise<boolean> {
  const basicAuth = Buffer.from(
    \`\${process.env.SSO_CLIENT_ID}:\${process.env.SSO_CLIENT_SECRET}\`,
  ).toString("base64");

  const res = await fetch(${JSON.stringify(urls.introspectUrl)}, {
    method: "POST",
    headers: {
      "Content-Type": "application/x-www-form-urlencoded",
      Authorization: \`Basic \${basicAuth}\`,
    },
    body: new URLSearchParams({ token: accessToken }),
  });

  if (!res.ok) return false;
  const body = (await res.json()) as { active?: boolean };
  return body.active === true;
}

// Optional 2: Back-Channel Logout (POST ${urls.backchannelUri})
export async function POST(request: NextRequest) {
  const form = await request.formData();
  const logoutToken = String(form.get("logout_token") ?? "");
  if (!logoutToken) {
    return NextResponse.json({ error: "missing logout_token" }, { status: 400 });
  }

  const { payload, protectedHeader } = await jwtVerify(logoutToken, jwks, {
    issuer: process.env.SSO_ISSUER_URL!,
    audience: process.env.SSO_CLIENT_ID!,
  });

  const events = payload.events as Record<string, unknown> | undefined;
  const hasEvent = Boolean(events?.["http://schemas.openid.net/event/backchannel-logout"]);
  if (protectedHeader.typ !== "logout+jwt" || !hasEvent || "nonce" in payload) {
    return NextResponse.json({ error: "invalid logout_token" }, { status: 400 });
  }

  // Enforce jti replay protection and revoke local sessions matching payload.sub / payload.sid.
  return new NextResponse(null, { status: 204 });
}`;

  return {
    label: "Node.js / Next.js",
    envTemplate,
    aiPrompt,
    codeSnippet,
    optionalSecuritySnippet,
  };
}

function buildGolangKit(
  input: IntegrationKitInput,
  urls: {
    issuerUrl: string;
    discoveryUrl: string;
    jwksUrl: string;
    authorizationUrl: string;
    tokenUrl: string;
    userinfoUrl: string;
    introspectUrl: string;
    endSessionUrl: string;
    primaryRedirect: string;
    postLogoutRedirect: string;
    backchannelUri: string;
    scopes: string;
  },
): IntegrationStackKit {
  const envTemplate = [
    `SSO_ISSUER_URL=${urls.issuerUrl}`,
    `SSO_DISCOVERY_URL=${urls.discoveryUrl}`,
    `SSO_CLIENT_ID=${input.clientId}`,
    `SSO_CLIENT_SECRET=${CLIENT_SECRET_PLACEHOLDER}`,
    `SSO_REDIRECT_URI=${urls.primaryRedirect}`,
    `SSO_POST_LOGOUT_REDIRECT_URI=${urls.postLogoutRedirect}`,
    `SSO_SCOPES=${urls.scopes}`,
  ].join("\n");

  const aiPrompt =
    buildCommonPromptHeader({
      stackLabel: "Golang (1.22+)",
      input,
      ...urls,
    }) +
    "\n\nGolang Implementation Notes:\n- Use `github.com/coreos/go-oidc/v3/oidc` with `golang.org/x/oauth2` (`oauth2.S256ChallengeOption(verifier)` + `oauth2.VerifierOption(verifier)`).\n- Initialize provider via `oidc.NewProvider(ctx, os.Getenv(\"SSO_ISSUER_URL\"))` so Discovery + JWKS caching work automatically.\n- Validate `state`, `nonce`, and `email_verified == true` before linking any legacy email account to `sso_sub`.";

  const codeSnippet = `package sso

import (
\t"context"
\t"net/http"
\t"os"
\t"strings"

\t"github.com/coreos/go-oidc/v3/oidc"
\t"golang.org/x/oauth2"
)

type Claims struct {
\tSub           string   \`json:"sub"\`
\tEmail         string   \`json:"email"\`
\tEmailVerified bool     \`json:"email_verified"\`
\tName          string   \`json:"name"\`
\tSsoUserType   string   \`json:"sso_user_type"\`
\tAppRole       string   \`json:"app_role"\`
\tGroups        []string \`json:"groups"\`
\tNonce         string   \`json:"nonce"\`
\tSid           string   \`json:"sid"\`
}

func NewOAuthConfig(ctx context.Context) (*oidc.Provider, *oauth2.Config, error) {
\tprovider, err := oidc.NewProvider(ctx, os.Getenv("SSO_ISSUER_URL"))
\tif err != nil {
\t\treturn nil, nil, err
\t}
\tcfg := &oauth2.Config{
\t\tClientID:     os.Getenv("SSO_CLIENT_ID"),
\t\tClientSecret: os.Getenv("SSO_CLIENT_SECRET"),
\t\tRedirectURL:  os.Getenv("SSO_REDIRECT_URI"),
\t\tEndpoint:     provider.Endpoint(),
\t\tScopes:       strings.Fields(${JSON.stringify(urls.scopes)}),
\t}
\treturn provider, cfg, nil
}

func HandleCallback(w http.ResponseWriter, r *http.Request, provider *oidc.Provider, cfg *oauth2.Config, expectedState, expectedNonce, verifier string) {
\tif r.URL.Query().Get("state") != expectedState {
\t\thttp.Error(w, "invalid state", http.StatusForbidden)
\t\treturn
\t}

\ttoken, err := cfg.Exchange(r.Context(), r.URL.Query().Get("code"), oauth2.VerifierOption(verifier))
\tif err != nil {
\t\thttp.Error(w, "token exchange failed", http.StatusUnauthorized)
\t\treturn
\t}

\trawIDToken, ok := token.Extra("id_token").(string)
\tif !ok {
\t\thttp.Error(w, "missing id_token", http.StatusUnauthorized)
\t\treturn
\t}

\tidToken, err := provider.Verifier(&oidc.Config{ClientID: cfg.ClientID}).Verify(r.Context(), rawIDToken)
\tif err != nil {
\t\thttp.Error(w, "invalid id_token", http.StatusUnauthorized)
\t\treturn
\t}

\tvar claims Claims
\tif err := idToken.Claims(&claims); err != nil || expectedNonce == "" || claims.Nonce != expectedNonce {
\t\thttp.Error(w, "invalid claims", http.StatusForbidden)
\t\treturn
\t}

\t// 1. Find user by sso_sub == claims.Sub
\t// 2. If missing && claims.EmailVerified, link legacy user by strings.ToLower(claims.Email) -> set sso_sub = claims.Sub
\t// 3. Enforce allowlisted claims.AppRole (fallback ${JSON.stringify(input.defaultRole)}) and scope by claims.Groups
\thttp.Redirect(w, r, "/dashboard", http.StatusFound)
}`;

  const optionalSecuritySnippet = `// Optional 1: RFC 7662 Token Introspection
func IntrospectToken(ctx context.Context, accessToken string) (bool, error) {
\tform := url.Values{"token": {accessToken}}
\treq, err := http.NewRequestWithContext(ctx, http.MethodPost, ${JSON.stringify(urls.introspectUrl)}, strings.NewReader(form.Encode()))
\tif err != nil {
\t\treturn false, err
\t}
\treq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
\treq.SetBasicAuth(os.Getenv("SSO_CLIENT_ID"), os.Getenv("SSO_CLIENT_SECRET"))

\tres, err := http.DefaultClient.Do(req)
\tif err != nil {
\t\treturn false, err
\t}
\tdefer res.Body.Close()

\tvar body struct {
\t\tActive bool \`json:"active"\`
\t}
\tif err := json.NewDecoder(res.Body).Decode(&body); err != nil {
\t\treturn false, err
\t}
\treturn body.Active, nil
}

// Optional 2: Back-Channel Logout handler (POST ${urls.backchannelUri})
func HandleBackchannelLogout(w http.ResponseWriter, r *http.Request, provider *oidc.Provider, clientID string) {
\tlogoutToken := r.PostFormValue("logout_token")
\tparts := strings.Split(logoutToken, ".")
\tif logoutToken == "" || len(parts) != 3 {
\t\thttp.Error(w, "missing or malformed logout_token", http.StatusBadRequest)
\t\treturn
\t}
\thdrBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
\tif err != nil {
\t\thttp.Error(w, "invalid logout_token header", http.StatusBadRequest)
\t\treturn
\t}
\tvar hdr struct {
\t\tTyp string \`json:"typ"\`
\t}
\tif err := json.Unmarshal(hdrBytes, &hdr); err != nil || hdr.Typ != "logout+jwt" {
\t\thttp.Error(w, "invalid logout_token typ", http.StatusBadRequest)
\t\treturn
\t}
\tverified, err := provider.Verifier(&oidc.Config{ClientID: clientID}).Verify(r.Context(), logoutToken)
\tif err != nil {
\t\thttp.Error(w, "invalid logout_token", http.StatusBadRequest)
\t\treturn
\t}
\tvar raw map[string]any
\t_ = verified.Claims(&raw)
\tevents, _ := raw["events"].(map[string]any)
\t_, hasNonce := raw["nonce"]
\tif _, ok := events["http://schemas.openid.net/event/backchannel-logout"]; !ok || hasNonce {
\t\thttp.Error(w, "invalid logout event", http.StatusBadRequest)
\t\treturn
\t}
\t// Reject replayed jti and revoke sessions matching raw["sub"] / raw["sid"].
\tw.WriteHeader(http.StatusNoContent)
}`;

  return {
    label: "Golang",
    envTemplate,
    aiPrompt,
    codeSnippet,
    optionalSecuritySnippet,
  };
}

export function generateIntegrationKit(
  input: IntegrationKitInput,
): IntegrationKit {
  const issuerUrl = input.issuerUrl.trim().replace(/\/+$/, "");
  const discoveryUrl = `${issuerUrl}/.well-known/openid-configuration`;
  const authorizationUrl = `${issuerUrl}/api/auth/oauth2/authorize`;
  const jwksUrl = `${issuerUrl}/api/auth/jwks`;
  const tokenUrl = `${issuerUrl}/api/auth/oauth2/token`;
  const userinfoUrl = `${issuerUrl}/api/auth/oauth2/userinfo`;
  const introspectUrl = `${issuerUrl}/api/auth/oauth2/introspect`;
  const endSessionUrl = `${issuerUrl}/api/auth/oauth2/end-session`;

  const primaryRedirect =
    input.redirectUris[0] ?? "https://app.example.test/auth/callback";
  const postLogoutRedirect =
    input.postLogoutRedirectUris?.[0] ?? "https://app.example.test/logged-out";
  const backchannelUri =
    input.backchannelLogoutUri?.trim() ||
    "https://app.example.test/oidc/backchannel-logout";
  const scopes = input.allowOfflineAccess
    ? "openid profile email offline_access"
    : "openid profile email";

  const claimContract: IntegrationClaimContractItem[] = [
    {
      claim: "sub",
      type: "string",
      description:
        "Identifier unik permanen pengguna di SSO Oki. Simpan sebagai kolom sso_sub pada tabel pengguna lokal.",
      example: "usr_01j8x2k9m4n5p6q7",
    },
    {
      claim: "email",
      type: "string",
      description: "Alamat email ter-normalisasi milik pengguna.",
      example: "budi.santoso@organisasi.id",
    },
    {
      claim: "email_verified",
      type: "boolean",
      description:
        "Wajib bernilai true sebelum menautkan akun lama (legacy email -> sso_sub).",
      example: "true",
    },
    {
      claim: "name",
      type: "string",
      description: "Nama lengkap pengguna untuk ditampilkan di antarmuka aplikasi.",
      example: "Budi Santoso",
    },
    {
      claim: "sso_user_type",
      type: `"internal" | "external"`,
      description:
        input.audience === "internal_only"
          ? "Tipe akun SSO. Aplikasi ini hanya menerima internal."
          : "Tipe akun SSO. Gunakan untuk membedakan staf internal dan pengguna eksternal.",
      example: input.audience === "internal_only" ? `"internal"` : `"external"`,
    },
    {
      claim: "app_role",
      type: "string",
      description: `Peran efektif pengguna pada aplikasi ini (${input.availableRoles.join(", ")}; bawaan: ${input.defaultRole}).`,
      example: JSON.stringify(input.defaultRole),
    },
    {
      claim: "groups",
      type: "string[]",
      description:
        "Daftar slug grup yang ter-scope khusus untuk aplikasi ini (mencegah kebocoran grup lintas klien).",
      example: `["tim-operasional"]`,
    },
  ];

  const urls = {
    issuerUrl,
    discoveryUrl,
    jwksUrl,
    authorizationUrl,
    tokenUrl,
    userinfoUrl,
    introspectUrl,
    endSessionUrl,
    primaryRedirect,
    postLogoutRedirect,
    backchannelUri,
    scopes,
  };

  return {
    issuerUrl,
    discoveryUrl,
    jwksUrl,
    tokenUrl,
    userinfoUrl,
    introspectUrl,
    endSessionUrl,
    claimContract,
    stacks: {
      laravel: buildLaravelKit(input, urls),
      nextjs: buildNextjsKit(input, urls),
      golang: buildGolangKit(input, urls),
    },
  };
}
