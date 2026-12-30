import { oauthProvider } from "@better-auth/oauth-provider";
import { passkey } from "@better-auth/passkey";
import { betterAuth } from "better-auth";
import { drizzleAdapter } from "better-auth/adapters/drizzle";
import {
  APIError,
  createAuthMiddleware,
  getSessionFromCtx,
} from "better-auth/api";
import { deleteSessionCookie, parseSetCookieHeader } from "better-auth/cookies";
import { generateRandomString } from "better-auth/crypto";
import { nextCookies } from "better-auth/next-js";
import { emailOTP, jwt, magicLink, twoFactor } from "better-auth/plugins";
import { eq } from "drizzle-orm";
import { db, schema } from "@/db";
import {
  portalApps,
  session as sessionTable,
  user as userTable,
  type UserType,
} from "@/db/schema";
import {
  getUserAppAccess as defaultGetUserAppAccess,
  recordSessionAppGrant,
} from "@/lib/access/service";
import { getRequestMeta, writeAuditLog } from "@/lib/audit";
import { getEnv } from "@/lib/env";
import {
  MAX_PASSWORD_LENGTH,
  MIN_PASSWORD_LENGTH,
  normalizeEmail,
} from "@/lib/invites/service";
import {
  sendEmailOtpEmail,
  sendMagicLinkEmail,
  sendPasswordResetEmail,
} from "@/lib/mail/mailer";
import {
  extractAuthorizeParams,
  isSessionPastMaxAge,
  shouldInterceptForMandatoryTotp,
  stripSessionCookiesFromHeaders,
  validateInviteOnlyUserAccess,
} from "./mfa-gate";
import {
  buildCustomIdTokenClaims,
  decodeJwtSubClaim,
  extractAuthorizeRedirectUrl,
  extractOAuthTokenClientId,
  extractPendingVerifyNextPath,
  hasSuperAdminMfaPrivilege,
  isBlockedOAuthManagementPath,
  isSuccessfulAuthorizeCodeRedirect,
} from "./oauth-return";
import {
  getAuthMethodForPath,
  getAuthMethodSettings,
  isAuthMethodEnabled,
  resolveEffectiveAuthMethods,
} from "./settings";

const TWO_FACTOR_COOKIE_NAME = "two_factor";
const TWO_FACTOR_COOKIE_MAX_AGE = 600;
const TRUST_DEVICE_COOKIE_NAME = "trust_device";

const EMAIL_NORMALIZE_PATHS = new Set<string>([
  "/sign-in/email",
  "/sign-in/magic-link",
  "/email-otp/send-verification-otp",
  "/sign-in/email-otp",
  "/email-otp/verify-email",
  "/request-password-reset",
  "/forget-password/email-otp",
]);

const STRIP_TRUST_DEVICE_PATHS = new Set<string>([
  "/two-factor/verify-totp",
  "/two-factor/verify-backup-code",
  "/two-factor/verify-otp",
]);

const PASSKEY_REGISTER_PATHS = new Set<string>([
  "/passkey/generate-register-options",
  "/passkey/verify-registration",
]);

const DISABLED_TWO_FACTOR_SELF_PATHS = new Set<string>([
  "/two-factor/disable",
]);

const MFA_STAMP_AUTH_METHOD: Record<string, string> = {
  "/two-factor/verify-totp": "totp",
  "/two-factor/verify-backup-code": "backup_code",
  "/passkey/verify-authentication": "passkey",
};

const LOGIN_FAILURE_METHOD: Record<string, string> = {
  "/sign-in/email": "password",
  "/sign-in/email-otp": "email_otp",
  "/magic-link/verify": "magic_link",
  "/passkey/verify-authentication": "passkey",
};

interface PendingAuthorizeGrant {
  sessionId: string;
  userId: string;
  appId: string;
  oauthClientId: string;
  role: string;
  source: string;
  reqMeta: ReturnType<typeof getRequestMeta>;
}

const pendingChangePasswordMfa = new WeakMap<
  object,
  { mfaVerifiedAt: Date; authMethod: string | null }
>();

const pendingAuthorizeGrants = new WeakMap<object, PendingAuthorizeGrant>();

const pendingTotpEnrollments = new WeakMap<object, { userId: string }>();

function getHookRequestKey(ctx: {
  request?: Request;
  context: object;
}): object {
  return ctx.request ?? ctx.context;
}

function inspectReturnedError(returned: unknown): {
  isError: boolean;
  code: string | null;
} {
  if (returned instanceof APIError) {
    const body = returned.body as
      | { code?: unknown; error?: unknown }
      | undefined;
    const rawCode =
      typeof body?.code === "string"
        ? body.code
        : typeof body?.error === "string"
          ? body.error
          : null;
    return {
      isError: returned.statusCode >= 400,
      code: rawCode ? rawCode.slice(0, 64) : null,
    };
  }
  if (
    returned &&
    typeof returned === "object" &&
    "statusCode" in returned &&
    typeof (returned as { statusCode?: unknown }).statusCode === "number" &&
    (returned as { statusCode: number }).statusCode >= 400
  ) {
    const body = (returned as { body?: { code?: unknown; error?: unknown } }).body;
    const rawCode =
      typeof body?.code === "string"
        ? body.code
        : typeof body?.error === "string"
          ? body.error
          : null;
    return {
      isError: true,
      code: rawCode ? rawCode.slice(0, 64) : null,
    };
  }
  return { isError: false, code: null };
}

export interface SsoOidcClaims {
  sso_user_type: UserType;
  app_role: string;
  groups: string[];
}

export class OidcAccessDeniedError extends Error {
  readonly reason: string;

  constructor(reason: string, message?: string) {
    super(message ?? `OIDC access denied: ${reason}`);
    this.name = "OidcAccessDeniedError";
    this.reason = reason;
  }
}

export async function buildOidcUserClaims(
  userId: string,
  oauthClientId: string,
  deps?: { getUserAppAccess?: typeof defaultGetUserAppAccess },
): Promise<SsoOidcClaims> {
  if (!oauthClientId) {
    throw new OidcAccessDeniedError("missing_client_id");
  }

  const resolveAccess = deps?.getUserAppAccess ?? defaultGetUserAppAccess;
  const resolved = await resolveAccess(userId, { oauthClientId });

  if (!resolved.user || !resolved.app || !resolved.access.allowed) {
    const reason = resolved.access.allowed
      ? "not_assigned"
      : resolved.access.reason;
    throw new OidcAccessDeniedError(reason);
  }

  return {
    sso_user_type: resolved.user.userType,
    app_role: resolved.access.role,
    groups: resolved.scopedGroups,
  };
}

async function resolveClaimsOrThrowApiError(input: {
  userId: string;
  oauthClientId: string;
  scopes?: readonly string[];
  sessionId?: string;
}): Promise<Record<string, unknown>> {
  const { userId, oauthClientId, scopes, sessionId } = input;
  if (!oauthClientId) {
    throw new APIError("FORBIDDEN", {
      error: "access_denied",
      error_description: "User is not authorized for this application.",
    });
  }

  const resolved = await defaultGetUserAppAccess(userId, { oauthClientId });
  if (!resolved.user || !resolved.app || !resolved.access.allowed) {
    throw new APIError("FORBIDDEN", {
      error: "access_denied",
      error_description: "User is not authorized for this application.",
    });
  }

  if (scopes?.includes("offline_access") && !resolved.app.allowOfflineAccess) {
    throw new APIError("BAD_REQUEST", {
      error: "invalid_scope",
      error_description: "offline_access is not permitted for this application.",
    });
  }

  if (sessionId) {
    await recordSessionAppGrant({
      sessionId,
      userId,
      appId: resolved.app.id,
      oauthClientId,
    });
  }

  return {
    sso_user_type: resolved.user.userType,
    app_role: resolved.access.role,
    groups: resolved.scopedGroups,
  };
}

function getHeadersFromCtx(ctx: {
  headers?: Headers;
  request?: Request;
}): Headers {
  if (ctx.headers instanceof Headers) {
    return ctx.headers;
  }
  return ctx.request?.headers ?? new Headers();
}

function readSetCookieValue(
  responseHeaders: Headers | undefined,
  cookieName: string,
): string | null {
  if (!responseHeaders) {
    return null;
  }
  const parsed = parseSetCookieHeader(responseHeaders.get("set-cookie") ?? "");
  const raw = parsed.get(cookieName)?.value;
  if (!raw) {
    return null;
  }
  const token = raw.split(".")[0] ?? "";
  return token.length > 0 ? token : null;
}

function createAuthInstance() {
  const env = getEnv();
  const updateAge = Math.min(
    3600,
    Math.max(60, Math.floor(env.SESSION_IDLE_SECONDS / 4)),
  );

  return betterAuth({
    appName: env.SSO_BRAND_NAME,
    baseURL: env.APP_URL,
    basePath: "/api/auth",
    secret: env.BETTER_AUTH_SECRET,
    trustedOrigins: [env.APP_URL],
    database: drizzleAdapter(db, {
      provider: "pg",
      schema,
    }),
    advanced: {
      useSecureCookies: env.APP_URL.startsWith("https://"),
    },
    session: {
      expiresIn: env.SESSION_IDLE_SECONDS,
      updateAge,
      additionalFields: {
        mfaVerifiedAt: {
          type: "date",
          required: false,
          input: false,
        },
        authMethod: {
          type: "string",
          required: false,
          input: false,
        },
      },
    },
    user: {
      additionalFields: {
        userType: {
          type: "string",
          required: false,
          defaultValue: "internal",
          input: false,
        },
        systemRole: {
          type: "string",
          required: false,
          defaultValue: "user",
          input: false,
        },
        status: {
          type: "string",
          required: false,
          defaultValue: "invited",
          input: false,
        },
      },
      validateUserInfo: async ({ user: incomingUser, source }) => {
        if (source.action === "create-user") {
          return {
            error: "invite_required",
            errorDescription: "Public sign-up is disabled.",
          };
        }

        const email =
          typeof incomingUser.email === "string" ? incomingUser.email : "";
        if (source.method === "oauth" && incomingUser.emailVerified !== true) {
          return {
            error: "unverified_email",
            errorDescription: "Verified email address is required.",
          };
        }

        const check = await validateInviteOnlyUserAccess(email);
        if (!check.allowed) {
          return {
            error: check.reason,
            errorDescription: "Account is not eligible to sign in.",
          };
        }
      },
    },
    emailAndPassword: {
      enabled: true,
      disableSignUp: true,
      minPasswordLength: MIN_PASSWORD_LENGTH,
      maxPasswordLength: MAX_PASSWORD_LENGTH,
      revokeSessionsOnPasswordReset: true,
      sendResetPassword: async ({ user: resetUser, url }) => {
        const check = await validateInviteOnlyUserAccess(resetUser.email);
        if (!check.allowed) {
          return;
        }
        await sendPasswordResetEmail({
          to: check.user.email,
          url,
          name: check.user.name,
        });
      },
    },
    account: {
      accountLinking: {
        enabled: true,
        trustedProviders: ["google"],
        allowDifferentEmails: false,
        updateUserInfoOnLink: false,
      },
      encryptOAuthTokens: true,
    },
    ...(env.GOOGLE_CLIENT_ID && env.GOOGLE_CLIENT_SECRET
      ? {
          socialProviders: {
            google: {
              clientId: env.GOOGLE_CLIENT_ID,
              clientSecret: env.GOOGLE_CLIENT_SECRET,
              disableSignUp: true,
            },
          },
        }
      : {}),
    rateLimit: {
      enabled: true,
      storage: "database",
      modelName: "rateLimit",
      window: 60,
      max: 120,
      customRules: {
        "/sign-in/email": { window: 60, max: 10 },
        "/sign-in/magic-link": { window: 60, max: 5 },
        "/magic-link/verify": { window: 60, max: 10 },
        "/email-otp/send-verification-otp": { window: 60, max: 3 },
        "/sign-in/email-otp": { window: 60, max: 5 },
        "/email-otp/verify-email": { window: 60, max: 5 },
        "/two-factor/verify-totp": { window: 60, max: 5 },
        "/two-factor/verify-backup-code": { window: 60, max: 5 },
        "/oauth2/token": { window: 60, max: 30 },
      },
    },
    databaseHooks: {
      user: {
        create: {
          before: async () => {
            throw new APIError("FORBIDDEN", {
              message: "Public sign-up is disabled.",
            });
          },
        },
      },
      session: {
        create: {
          before: async (newSession) => {
            const [accountUser] = await db
              .select({ status: userTable.status })
              .from(userTable)
              .where(eq(userTable.id, newSession.userId))
              .limit(1);

            if (!accountUser || accountUser.status !== "active") {
              throw new APIError("FORBIDDEN", {
                message: "Account is not active.",
              });
            }
          },
        },
      },
    },
    hooks: {
      before: createAuthMiddleware(async (ctx) => {
        const path = ctx.path ?? "";

        // Hard-block all public sign-up paths
        if (path === "/sign-up" || path.startsWith("/sign-up/")) {
          throw new APIError("FORBIDDEN", {
            message: "Public sign-up is disabled.",
          });
        }

        // Hard-block raw Better Auth OAuth2 client/resource management & consent endpoints
        if (isBlockedOAuthManagementPath(path)) {
          throw new APIError("FORBIDDEN", {
            code: "FORBIDDEN",
            message: "Endpoint tidak tersedia.",
          });
        }

        // TOTP 2FA is mandatory; only admins may reset a user's 2FA enrollment
        if (DISABLED_TWO_FACTOR_SELF_PATHS.has(path)) {
          throw new APIError("FORBIDDEN", {
            message: "Two-factor authentication is mandatory and cannot be disabled.",
          });
        }

        // Enforce Super Admin auth method toggles (Magic Link, Email OTP, Passkey, Google)
        const gatedMethod = getAuthMethodForPath(path, {
          paramId:
            typeof ctx.params?.id === "string" ? ctx.params.id : undefined,
          requestUrl: ctx.request?.url,
        });
        if (gatedMethod) {
          const record = await getAuthMethodSettings();
          const effective = resolveEffectiveAuthMethods(record.settings, env);
          if (!isAuthMethodEnabled(gatedMethod, effective)) {
            if (
              ctx.request?.method === "GET" &&
              (path === "/magic-link/verify" ||
                path === "/callback/google" ||
                path === "/callback/:id")
            ) {
              throw ctx.redirect("/login?error=method_disabled");
            }
            throw new APIError("FORBIDDEN", {
              code: "AUTH_METHOD_DISABLED",
              message:
                "Metode masuk ini sedang dinonaktifkan oleh administrator.",
            });
          }
        }

        // Track initial TOTP enrollment BEFORE STRIP_TRUST_DEVICE_PATHS returns early
        if (path === "/two-factor/verify-totp") {
          const current = await getSessionFromCtx(ctx);
          const currentUser = current?.user as
            | { id?: string; twoFactorEnabled?: boolean | null }
            | undefined;
          if (currentUser?.id && currentUser.twoFactorEnabled !== true) {
            pendingTotpEnrollments.set(getHookRequestKey(ctx), {
              userId: currentUser.id,
            });
          }
        }

        // Disable 30-day "trust device" bypass on all 2FA verification endpoints
        if (
          STRIP_TRUST_DEVICE_PATHS.has(path) &&
          ctx.body &&
          typeof ctx.body === "object"
        ) {
          const sanitizedBody = {
            ...(ctx.body as Record<string, unknown>),
            trustDevice: false,
          };
          return { context: { body: sanitizedBody } };
        }

        // Normalize email inputs and reject suspended/uninvited OTP sign-in attempts
        if (
          EMAIL_NORMALIZE_PATHS.has(path) &&
          ctx.body &&
          typeof ctx.body === "object" &&
          typeof (ctx.body as { email?: unknown }).email === "string"
        ) {
          const normalized = normalizeEmail(
            (ctx.body as { email: string }).email,
          );
          if (path === "/sign-in/email-otp" || path === "/email-otp/verify-email") {
            const check = await validateInviteOnlyUserAccess(normalized);
            if (!check.allowed) {
              throw new APIError("FORBIDDEN", {
                message: "Account is not eligible to sign in.",
              });
            }
          }
          return {
            context: {
              body: {
                ...(ctx.body as Record<string, unknown>),
                email: normalized,
              },
            },
          };
        }

        // Preserve MFA verification metadata across /change-password session rotation
        if (path === "/change-password") {
          const current = await getSessionFromCtx(ctx);
          const currentSession = current?.session as
            | {
                mfaVerifiedAt?: Date | string | null;
                authMethod?: string | null;
              }
            | undefined;
          if (currentSession?.mfaVerifiedAt) {
            const parsedMfaDate =
              currentSession.mfaVerifiedAt instanceof Date
                ? currentSession.mfaVerifiedAt
                : new Date(currentSession.mfaVerifiedAt);
            if (!Number.isNaN(parsedMfaDate.getTime())) {
              pendingChangePasswordMfa.set(getHookRequestKey(ctx), {
                mfaVerifiedAt: parsedMfaDate,
                authMethod:
                  typeof currentSession.authMethod === "string"
                    ? currentSession.authMethod
                    : null,
              });
            }
          }
        }

        // Require completed TOTP MFA before enrolling any Passkey
        if (PASSKEY_REGISTER_PATHS.has(path)) {
          const current = await getSessionFromCtx(ctx);
          const currentUser = current?.user as
            | { status?: string; twoFactorEnabled?: boolean | null }
            | undefined;
          const currentSession = current?.session as
            | { mfaVerifiedAt?: Date | string | null }
            | undefined;

          if (
            !current ||
            currentUser?.status !== "active" ||
            currentUser?.twoFactorEnabled !== true ||
            !currentSession?.mfaVerifiedAt
          ) {
            throw new APIError("FORBIDDEN", {
              message: "Mandatory TOTP setup and verification required first.",
            });
          }
        }

        // OIDC Authorize Gate: enforce active status, mandatory TOTP setup/verify, app access & offline_access policy
        if (path === "/oauth2/authorize") {
          const current = await getSessionFromCtx(ctx);
          if (!current) {
            return;
          }

          const currentUser = current.user as {
            id: string;
            status?: string;
            twoFactorEnabled?: boolean | null;
          };
          const currentSession = current.session as {
            id: string;
            createdAt?: Date | string | null;
            mfaVerifiedAt?: Date | string | null;
          };
          const { clientId, scopes, nextPath } = extractAuthorizeParams(ctx);
          const reqMeta = getRequestMeta(getHeadersFromCtx(ctx));

          if (
            isSessionPastMaxAge(
              currentSession.createdAt,
              Date.now(),
              env.SESSION_MAX_AGE_SECONDS,
            )
          ) {
            await db
              .delete(sessionTable)
              .where(eq(sessionTable.id, currentSession.id));
            deleteSessionCookie(ctx, true);
            throw ctx.redirect(`/login?next=${encodeURIComponent(nextPath)}`);
          }

          if (currentUser.status !== "active") {
            throw ctx.redirect("/access-denied?reason=suspended");
          }

          if (currentUser.twoFactorEnabled !== true) {
            throw ctx.redirect(
              `/setup-mfa?next=${encodeURIComponent(nextPath)}`,
            );
          }

          if (!currentSession.mfaVerifiedAt) {
            throw ctx.redirect(
              `/login/verify-2fa?next=${encodeURIComponent(nextPath)}`,
            );
          }

          if (!clientId) {
            throw new APIError("BAD_REQUEST", {
              error: "invalid_request",
              error_description: "client_id is required.",
            });
          }

          const resolved = await defaultGetUserAppAccess(currentUser.id, {
            oauthClientId: clientId,
          });

          if (!resolved.app) {
            await writeAuditLog({
              eventType: "oidc.authorize.denied",
              actorUserId: currentUser.id,
              targetUserId: currentUser.id,
              ...reqMeta,
              outcome: "denied",
              metadata: { oauthClientId: clientId, reason: "unknown_client" },
            });
            throw ctx.redirect("/access-denied?reason=not_assigned");
          }

          if (!resolved.access.allowed) {
            await writeAuditLog({
              eventType: "oidc.authorize.denied",
              actorUserId: currentUser.id,
              targetUserId: currentUser.id,
              appId: resolved.app.id,
              ...reqMeta,
              outcome: "denied",
              metadata: {
                oauthClientId: clientId,
                reason: resolved.access.reason,
              },
            });

            if (resolved.access.reason === "app_maintenance") {
              throw ctx.redirect(
                `/app-maintenance?app=${encodeURIComponent(resolved.app.slug)}`,
              );
            }
            throw ctx.redirect(
              `/access-denied?app=${encodeURIComponent(resolved.app.slug)}&reason=${encodeURIComponent(resolved.access.reason)}`,
            );
          }

          if (
            scopes.includes("offline_access") &&
            !resolved.app.allowOfflineAccess
          ) {
            await writeAuditLog({
              eventType: "oidc.authorize.denied",
              actorUserId: currentUser.id,
              targetUserId: currentUser.id,
              appId: resolved.app.id,
              ...reqMeta,
              outcome: "denied",
              metadata: {
                oauthClientId: clientId,
                reason: "offline_access_forbidden",
              },
            });
            throw new APIError("BAD_REQUEST", {
              error: "invalid_scope",
              error_description:
                "offline_access is not permitted for this application.",
            });
          }

          pendingAuthorizeGrants.set(getHookRequestKey(ctx), {
            sessionId: currentSession.id,
            userId: currentUser.id,
            appId: resolved.app.id,
            oauthClientId: clientId,
            role: resolved.access.role,
            source: resolved.access.source,
            reqMeta,
          });
        }
      }),
      after: createAuthMiddleware(async (ctx) => {
        const path = ctx.path ?? "";
        const reqKey = getHookRequestKey(ctx);
        const reqMeta = getRequestMeta(getHeadersFromCtx(ctx));

        // Only record session_app_grants & oidc.authorize.granted on a real code= redirect (never on error=/400)
        if (path === "/oauth2/authorize") {
          const pendingGrant = pendingAuthorizeGrants.get(reqKey);
          pendingAuthorizeGrants.delete(reqKey);

          if (pendingGrant) {
            const redirectUrl = extractAuthorizeRedirectUrl(ctx);
            if (isSuccessfulAuthorizeCodeRedirect(redirectUrl)) {
              await recordSessionAppGrant({
                sessionId: pendingGrant.sessionId,
                userId: pendingGrant.userId,
                appId: pendingGrant.appId,
                oauthClientId: pendingGrant.oauthClientId,
              });
              await writeAuditLog({
                eventType: "oidc.authorize.granted",
                actorUserId: pendingGrant.userId,
                targetUserId: pendingGrant.userId,
                appId: pendingGrant.appId,
                ...pendingGrant.reqMeta,
                outcome: "success",
                metadata: {
                  oauthClientId: pendingGrant.oauthClientId,
                  role: pendingGrant.role,
                  source: pendingGrant.source,
                },
              });
            }
          }
        }

        // Never leave a trust_device cookie on the client
        if (ctx.context.responseHeaders) {
          const trustCookie = ctx.context.createAuthCookie(
            TRUST_DEVICE_COOKIE_NAME,
          );
          stripSessionCookiesFromHeaders(ctx.context.responseHeaders, [
            trustCookie.name,
          ]);
        }

        // User-level hooks.after runs BEFORE oauthProvider's hooks.after:
        // intercept passwordless & Google logins for TOTP-enrolled users so
        // oauthProvider cannot prematurely resume /oauth2/authorize.
        const newSessionData = ctx.context.newSession;
        if (
          newSessionData &&
          shouldInterceptForMandatoryTotp(path, {
            twoFactorEnabled: Boolean(newSessionData.user.twoFactorEnabled),
          })
        ) {
          await ctx.context.internalAdapter.deleteSession(
            newSessionData.session.token,
          );
          ctx.context.setNewSession(null);

          if (ctx.context.responseHeaders) {
            stripSessionCookiesFromHeaders(ctx.context.responseHeaders, [
              ctx.context.authCookies.sessionToken.name,
              ctx.context.authCookies.sessionData.name,
            ]);
          }
          deleteSessionCookie(ctx, true);

          const twoFactorCookie = ctx.context.createAuthCookie(
            TWO_FACTOR_COOKIE_NAME,
            { maxAge: TWO_FACTOR_COOKIE_MAX_AGE },
          );
          const identifier = `2fa-${generateRandomString(20)}`;
          const expiresAt = new Date(
            Date.now() + TWO_FACTOR_COOKIE_MAX_AGE * 1000,
          );

          const createdChallenge =
            await ctx.context.internalAdapter.createVerificationValue({
              value: newSessionData.user.id,
              identifier,
              expiresAt,
            });
          if (!createdChallenge) {
            throw APIError.from("INTERNAL_SERVER_ERROR", {
              message: "Failed to create two-factor challenge.",
              code: "FAILED_TO_CREATE_VERIFICATION",
            });
          }

          const createdAttempts =
            await ctx.context.internalAdapter.createVerificationValue({
              value: "0",
              identifier: `2fa-attempts-${identifier}`,
              expiresAt,
            });
          if (!createdAttempts) {
            await ctx.context.internalAdapter.deleteVerificationByIdentifier(
              identifier,
            );
            throw APIError.from("INTERNAL_SERVER_ERROR", {
              message: "Failed to initialize two-factor challenge.",
              code: "FAILED_TO_CREATE_VERIFICATION",
            });
          }

          await ctx.setSignedCookie(
            twoFactorCookie.name,
            identifier,
            ctx.context.secret,
            twoFactorCookie.attributes,
          );

          const isRedirectFlow =
            ctx.request?.method === "GET" ||
            (ctx.context.returned instanceof APIError &&
              ctx.context.returned.statusCode >= 300 &&
              ctx.context.returned.statusCode < 400);

          if (isRedirectFlow) {
            const pendingNext = extractPendingVerifyNextPath(ctx, env.APP_URL);
            const target = pendingNext
              ? `/login/verify-2fa?next=${encodeURIComponent(pendingNext)}`
              : "/login/verify-2fa";
            return ctx.redirect(target);
          }

          return ctx.json({
            twoFactorRedirect: true,
            twoFactorMethods: ["totp"],
          });
        }

        // Preserve mfaVerifiedAt & authMethod when /change-password rotates the active session
        if (path === "/change-password") {
          const preserved = pendingChangePasswordMfa.get(reqKey);
          pendingChangePasswordMfa.delete(reqKey);

          const { isError: isErrorResponse } = inspectReturnedError(
            ctx.context.returned,
          );
          if (preserved && !isErrorResponse) {
            const cookieToken = readSetCookieValue(
              ctx.context.responseHeaders,
              ctx.context.authCookies.sessionToken.name,
            );
            const fallbackBodyToken =
              ctx.context.returned &&
              typeof ctx.context.returned === "object" &&
              "token" in ctx.context.returned &&
              typeof ctx.context.returned.token === "string"
                ? ctx.context.returned.token
                : null;
            const rotatedToken =
              cookieToken ??
              ctx.context.newSession?.session.token ??
              fallbackBodyToken;

            if (rotatedToken) {
              await db
                .update(sessionTable)
                .set({
                  mfaVerifiedAt: preserved.mfaVerifiedAt,
                  authMethod: preserved.authMethod,
                })
                .where(eq(sessionTable.token, rotatedToken));
            }
          }
        }

        // Stamp mfaVerifiedAt & authMethod and emit auth/MFA audit events
        const authMethod = MFA_STAMP_AUTH_METHOD[path];
        if (authMethod) {
          const { isError: isErrorResponse, code: errorCode } =
            inspectReturnedError(ctx.context.returned);
          const pendingEnrollment =
            path === "/two-factor/verify-totp"
              ? pendingTotpEnrollments.get(reqKey)
              : undefined;
          if (path === "/two-factor/verify-totp") {
            pendingTotpEnrollments.delete(reqKey);
          }

          if (isErrorResponse) {
            if (authMethod === "totp" || authMethod === "backup_code") {
              await writeAuditLog({
                eventType: "auth.mfa.failed",
                actorUserId: pendingEnrollment?.userId ?? null,
                targetUserId: pendingEnrollment?.userId ?? null,
                ...reqMeta,
                outcome: "failed",
                metadata: {
                  method: authMethod,
                  ...(errorCode ? { code: errorCode } : {}),
                },
              });
            } else {
              await writeAuditLog({
                eventType: "auth.login.failed",
                ...reqMeta,
                outcome: "failed",
                metadata: {
                  method: authMethod,
                  ...(errorCode ? { code: errorCode } : {}),
                },
              });
            }
          } else {
            const cookieToken = readSetCookieValue(
              ctx.context.responseHeaders,
              ctx.context.authCookies.sessionToken.name,
            );
            const fallbackBodyToken =
              ctx.context.returned &&
              typeof ctx.context.returned === "object" &&
              "token" in ctx.context.returned &&
              typeof ctx.context.returned.token === "string"
                ? ctx.context.returned.token
                : null;
            const sessionToken =
              cookieToken ??
              ctx.context.newSession?.session.token ??
              fallbackBodyToken;

            let actorUserId: string | null =
              ctx.context.newSession?.user.id ??
              (ctx.context.returned &&
              typeof ctx.context.returned === "object" &&
              "user" in ctx.context.returned &&
              ctx.context.returned.user &&
              typeof (ctx.context.returned.user as { id?: unknown }).id ===
                "string"
                ? (ctx.context.returned.user as { id: string }).id
                : null) ??
              pendingEnrollment?.userId ??
              null;

            if (sessionToken) {
              const updatedRows = await db
                .update(sessionTable)
                .set({
                  mfaVerifiedAt: new Date(),
                  authMethod,
                })
                .where(eq(sessionTable.token, sessionToken))
                .returning({ userId: sessionTable.userId });
              if (!actorUserId && updatedRows[0]?.userId) {
                actorUserId = updatedRows[0].userId;
              }
            }

            if (pendingEnrollment) {
              await writeAuditLog({
                eventType: "auth.mfa.enrolled",
                actorUserId,
                targetUserId: actorUserId,
                ...reqMeta,
                outcome: "success",
                metadata: { method: "totp" },
              });
            }

            if (authMethod === "totp" || authMethod === "backup_code") {
              await writeAuditLog({
                eventType: "auth.mfa.verified",
                actorUserId,
                targetUserId: actorUserId,
                ...reqMeta,
                outcome: "success",
                metadata: { method: authMethod },
              });
            }

            if (!pendingEnrollment) {
              await writeAuditLog({
                eventType: "auth.login.success",
                actorUserId,
                targetUserId: actorUserId,
                ...reqMeta,
                outcome: "success",
                metadata: { method: authMethod },
              });
            }
          }
        } else {
          // Emit auth.login.failed on failed primary sign-in endpoints (never log credentials/tokens)
          const loginFailureMethod = LOGIN_FAILURE_METHOD[path];
          if (loginFailureMethod) {
            const { isError: isErrorResponse, code: errorCode } =
              inspectReturnedError(ctx.context.returned);
            if (isErrorResponse) {
              await writeAuditLog({
                eventType: "auth.login.failed",
                ...reqMeta,
                outcome: "failed",
                metadata: {
                  method: loginFailureMethod,
                  ...(errorCode ? { code: errorCode } : {}),
                },
              });
            }
          }
        }

        // Emit oidc.token.issued on successful /oauth2/token responses without logging raw tokens
        if (path === "/oauth2/token") {
          const { isError: isErrorResponse } = inspectReturnedError(
            ctx.context.returned,
          );
          if (!isErrorResponse && ctx.context.returned && typeof ctx.context.returned === "object") {
            const tokenRes = ctx.context.returned as {
              id_token?: unknown;
              access_token?: unknown;
              scope?: unknown;
            };
            const hasIssuedToken =
              typeof tokenRes.access_token === "string" ||
              typeof tokenRes.id_token === "string";
            if (hasIssuedToken) {
              const oauthClientId = extractOAuthTokenClientId(ctx);
              const userId = decodeJwtSubClaim(tokenRes.id_token);
              let appId: string | null = null;
              if (oauthClientId) {
                try {
                  const [appRow] = await db
                    .select({ id: portalApps.id })
                    .from(portalApps)
                    .where(eq(portalApps.oauthClientId, oauthClientId))
                    .limit(1);
                  appId = appRow?.id ?? null;
                } catch {
                  appId = null;
                }
              }
              const grantType =
                ctx.body &&
                typeof ctx.body === "object" &&
                typeof (ctx.body as { grant_type?: unknown }).grant_type ===
                  "string"
                  ? (ctx.body as { grant_type: string }).grant_type.slice(0, 64)
                  : null;
              const scope =
                typeof tokenRes.scope === "string"
                  ? tokenRes.scope.slice(0, 256)
                  : null;

              await writeAuditLog({
                eventType: "oidc.token.issued",
                actorUserId: userId,
                targetUserId: userId,
                appId,
                ...reqMeta,
                outcome: "success",
                metadata: {
                  ...(oauthClientId ? { oauthClientId } : {}),
                  ...(grantType ? { grantType } : {}),
                  ...(scope ? { scope } : {}),
                },
              });
            }
          }
        }
      }),
    },
    // Plugin order is load-bearing: nextCookies() MUST remain last.
    plugins: [
      twoFactor({
        issuer: env.SSO_BRAND_NAME,
        twoFactorCookieMaxAge: TWO_FACTOR_COOKIE_MAX_AGE,
        totpOptions: {
          digits: 6,
          period: 30,
        },
        backupCodeOptions: {
          amount: 10,
          length: 10,
          storeBackupCodes: "encrypted",
        },
        accountLockout: {
          enabled: true,
          maxFailedAttempts: 10,
          durationSeconds: 900,
        },
      }),
      magicLink({
        expiresIn: 600,
        disableSignUp: true,
        storeToken: "hashed",
        sendMagicLink: async ({ email, url }) => {
          const check = await validateInviteOnlyUserAccess(email);
          if (!check.allowed) {
            await writeAuditLog({
              eventType: "auth.magic_link.denied",
              outcome: "denied",
              metadata: { reason: check.reason },
            });
            return;
          }
          await sendMagicLinkEmail({
            to: check.user.email,
            url,
            expiresInMinutes: 10,
          });
        },
      }),
      emailOTP({
        expiresIn: 600,
        otpLength: 6,
        allowedAttempts: 3,
        disableSignUp: true,
        storeOTP: "hashed",
        sendVerificationOTP: async ({ email, otp, type }) => {
          const check = await validateInviteOnlyUserAccess(email);
          if (!check.allowed) {
            await writeAuditLog({
              eventType: "auth.email_otp.denied",
              outcome: "denied",
              metadata: { reason: check.reason, type },
            });
            return;
          }
          await sendEmailOtpEmail({
            to: check.user.email,
            otp,
            purpose: type,
            expiresInMinutes: 10,
          });
        },
      }),
      passkey({
        rpID: env.RP_ID,
        rpName: env.RP_NAME,
        origin: env.APP_URL,
        authenticatorSelection: {
          residentKey: "preferred",
          userVerification: "required",
        },
      }),
      jwt({
        disableSettingJwtHeader: true,
        jwt: {
          issuer: env.APP_URL,
        },
      }),
      oauthProvider({
        loginPage: "/login",
        consentPage: "/consent",
        scopes: ["openid", "profile", "email", "offline_access"],
        requireOpenId: true,
        accessTokenExpiresIn: env.ACCESS_TOKEN_TTL_SECONDS,
        idTokenExpiresIn: env.ACCESS_TOKEN_TTL_SECONDS,
        refreshTokenExpiresIn: 2_592_000,
        codeExpiresIn: 600,
        allowDynamicClientRegistration: false,
        allowUnauthenticatedClientRegistration: false,
        clientRegistrationRequirePKCE: true,
        clientPrivileges: ({ user: privUser, session: privSession }) =>
          hasSuperAdminMfaPrivilege({ user: privUser, session: privSession }),
        resourcePrivileges: ({ user: privUser, session: privSession }) =>
          hasSuperAdminMfaPrivilege({ user: privUser, session: privSession }),
        customIdTokenClaims: ({ user: tokenUser, scopes }) =>
          buildCustomIdTokenClaims({ user: tokenUser, scopes }),
        advertisedMetadata: {
          scopes_supported: ["openid", "profile", "email"],
          claims_supported: [
            "sub",
            "iss",
            "aud",
            "exp",
            "iat",
            "sid",
            "email",
            "email_verified",
            "name",
            "sso_user_type",
            "app_role",
            "groups",
          ],
        },
        ...(env.NODE_ENV !== "production"
          ? {
              allowInsecureRedirectUri: (url: URL) =>
                url.hostname === "localhost" || url.hostname === "127.0.0.1",
            }
          : {}),
        extensions: [
          {
            claims: {
              idToken: async ({ user: tokenUser, client, scopes, sessionId }) => {
                if (!tokenUser) {
                  return {};
                }
                return resolveClaimsOrThrowApiError({
                  userId: tokenUser.id,
                  oauthClientId: client.clientId,
                  scopes,
                  sessionId,
                });
              },
              accessToken: async ({ user: tokenUser, client, scopes, sessionId }) => {
                if (!tokenUser) {
                  return {};
                }
                return resolveClaimsOrThrowApiError({
                  userId: tokenUser.id,
                  oauthClientId: client.clientId,
                  scopes,
                  sessionId,
                });
              },
              userInfo: async ({ user: tokenUser, client, jwt: tokenJwt, scopes }) => {
                const clientId =
                  client?.clientId ??
                  (typeof tokenJwt.client_id === "string"
                    ? tokenJwt.client_id
                    : typeof tokenJwt.azp === "string"
                      ? tokenJwt.azp
                      : "");
                return resolveClaimsOrThrowApiError({
                  userId: tokenUser.id,
                  oauthClientId: clientId,
                  scopes,
                });
              },
            },
          },
        ],
      }),
      nextCookies(),
    ],
  });
}

type AuthInstance = ReturnType<typeof createAuthInstance>;

declare global {
  var __ssoOkiAuth: AuthInstance | undefined;
}

export function getAuth(): AuthInstance {
  if (!globalThis.__ssoOkiAuth) {
    globalThis.__ssoOkiAuth = createAuthInstance();
  }
  return globalThis.__ssoOkiAuth;
}

// Lazy proxy keeps module imports safe during build/tests when env vars are unset
export const auth: AuthInstance = new Proxy({} as AuthInstance, {
  get(_target, prop) {
    if (prop === "then") {
      return undefined;
    }
    const instance = getAuth();
    const value = Reflect.get(instance, prop, instance);
    return typeof value === "function" ? value.bind(instance) : value;
  },
  has(_target, prop) {
    return Reflect.has(getAuth(), prop);
  },
});
