import crypto from "node:crypto";
import { and, asc, desc, eq, inArray } from "drizzle-orm";
import { db as defaultDb, type Database } from "@/db";
import {
  appGroupAssignments,
  appUserAssignments,
  groupMembers,
  groups,
  oauthAccessToken,
  oauthClient,
  oauthRefreshToken,
  portalApps,
  sessionAppGrants,
  user,
  type AppAudience,
  type AppMode,
  type AppStatus,
  type GroupType,
  type PortalAppRow,
  type UserStatus,
  type UserType,
} from "@/db/schema";
import {
  assertAdminMutationPrivilege,
  type AdminMutationAction,
} from "@/lib/access/policy";
import { writeAuditLog as defaultWriteAuditLog } from "@/lib/audit";
import { auth } from "@/lib/auth";
import { runAppRevocations, type AdminRole } from "@/lib/auth/admin-guard";
import {
  assertSafeBackchannelUrl,
  isLoopbackHostname,
  revokeUserAppAccess as defaultRevokeUserAppAccess,
} from "@/lib/auth/revocation";
import { getEnv } from "@/lib/env";
import type { RequestMeta } from "@/lib/invites/service";
import { isSafeLaunchUrl } from "@/lib/portal/url";

const SLUG_RE = /^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$/;
const HEX_COLOR_RE = /^#[0-9a-fA-F]{6}$/;

export type AppServiceErrorStatus = 400 | 403 | 404 | 409 | 500;

export class AppServiceError extends Error {
  readonly status: AppServiceErrorStatus;
  readonly code: string;
  readonly details?: Record<string, unknown>;

  constructor(
    message: string,
    status: AppServiceErrorStatus = 400,
    code = "APP_SERVICE_ERROR",
    details?: Record<string, unknown>,
  ) {
    super(message);
    this.name = "AppServiceError";
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

export interface AdminActor {
  id: string;
  systemRole: AdminRole;
}

export interface CreateAppInput {
  name: string;
  slug: string;
  description?: string | null;
  category?: string;
  stackLabel?: string | null;
  iconText: string;
  iconUrl?: string | null;
  accentColor?: string;
  mode: AppMode;
  audience: AppAudience;
  launchUrl: string;
  redirectUris?: string[];
  postLogoutRedirectUris?: string[];
  backchannelLogoutUri?: string | null;
  allowOfflineAccess?: boolean;
  availableRoles?: string[];
  defaultRole?: string;
  status?: Exclude<AppStatus, "archived">;
  sortOrder?: number;
}

export interface UpdateAppInput {
  name?: string;
  description?: string | null;
  category?: string;
  stackLabel?: string | null;
  iconText?: string;
  iconUrl?: string | null;
  accentColor?: string;
  mode?: AppMode;
  audience?: AppAudience;
  launchUrl?: string;
  redirectUris?: string[];
  postLogoutRedirectUris?: string[];
  backchannelLogoutUri?: string | null;
  allowOfflineAccess?: boolean;
  availableRoles?: string[];
  defaultRole?: string;
  status?: AppStatus;
  sortOrder?: number;
}

export interface AdminCreateOAuthClientParams {
  headers: Headers;
  body: {
    client_name: string;
    client_uri: string;
    logo_uri?: string;
    redirect_uris: string[];
    post_logout_redirect_uris?: string[];
    backchannel_logout_uri?: string;
    token_endpoint_auth_method: "client_secret_basic" | "client_secret_post";
    application_type: "web";
    grant_types: string[];
    response_types: ["code"];
    scope: string;
    require_pkce: boolean;
    skip_consent: boolean;
    enable_end_session: boolean;
    metadata: Record<string, unknown>;
  };
}

export interface AppServiceDeps {
  db?: Database;
  writeAuditLog?: typeof defaultWriteAuditLog;
  adminCreateOAuthClient?: (
    params: AdminCreateOAuthClientParams,
  ) => Promise<{ client_id: string; client_secret?: string }>;
  revokeUserAppAccess?: typeof defaultRevokeUserAppAccess;
  now?: () => Date;
}

export interface AdminAppListItem {
  id: string;
  slug: string;
  name: string;
  description: string | null;
  category: string;
  stackLabel: string | null;
  iconText: string;
  iconUrl: string | null;
  accentColor: string;
  mode: AppMode;
  audience: AppAudience;
  launchUrl: string;
  oauthClientId: string | null;
  allowOfflineAccess: boolean;
  availableRoles: string[];
  defaultRole: string;
  status: AppStatus;
  sortOrder: number;
  redirectUris: string[];
  postLogoutRedirectUris: string[];
  backchannelLogoutUri: string | null;
  oauthDisabled: boolean;
  assignedUserCount: number;
  assignedGroupCount: number;
  createdAt: string;
  updatedAt: string;
}

export interface AdminAppUserAssignmentItem {
  id: string;
  userId: string;
  name: string;
  email: string;
  userType: UserType;
  systemRole: "super_admin" | "admin" | "user";
  status: UserStatus;
  accessEffect: "allow" | "deny";
  role: string | null;
  updatedAt: string;
}

export interface AdminAppGroupAssignmentItem {
  id: string;
  groupId: string;
  slug: string;
  name: string;
  groupType: GroupType;
  role: string;
  updatedAt: string;
}

export interface AdminAppDetail {
  id: string;
  slug: string;
  name: string;
  description: string | null;
  category: string;
  stackLabel: string | null;
  iconText: string;
  iconUrl: string | null;
  accentColor: string;
  mode: AppMode;
  audience: AppAudience;
  launchUrl: string;
  oauthClientId: string | null;
  allowOfflineAccess: boolean;
  availableRoles: string[];
  defaultRole: string;
  status: AppStatus;
  sortOrder: number;
  oauth: {
    clientId: string;
    disabled: boolean;
    redirectUris: string[];
    postLogoutRedirectUris: string[];
    backchannelLogoutUri: string | null;
    requirePKCE: boolean;
    skipConsent: boolean;
    enableEndSession: boolean;
    tokenEndpointAuthMethod: string | null;
    applicationType: string | null;
  } | null;
  userAssignments: AdminAppUserAssignmentItem[];
  groupAssignments: AdminAppGroupAssignmentItem[];
  createdAt: string;
  updatedAt: string;
}

/**
 * Matches @better-auth/oauth-provider@1.7.32 defaultHasher:
 * SHA-256 digest encoded as unpadded base64url.
 */
export function hashClientSecret(rawSecret: string): string {
  return crypto.createHash("sha256").update(rawSecret, "utf8").digest("base64url");
}

function generateClientSecretValue(): string {
  return crypto.randomBytes(32).toString("base64url");
}

function defaultAdminCreateOAuthClient(params: AdminCreateOAuthClientParams) {
  return auth.api.adminCreateOAuthClient({
    headers: params.headers,
    body: params.body,
  });
}

function resolveNodeEnv(): string {
  try {
    return getEnv().NODE_ENV;
  } catch {
    return process.env.NODE_ENV ?? "production";
  }
}

function mapOAuthClientError(err: unknown, fallbackMessage: string): AppServiceError {
  if (err instanceof AppServiceError) {
    return err;
  }

  const candidate = err as {
    statusCode?: number;
    status?: number | string;
    body?: { error_description?: string; message?: string };
    message?: string;
  };
  const statusNum =
    typeof candidate?.statusCode === "number"
      ? candidate.statusCode
      : typeof candidate?.status === "number"
        ? candidate.status
        : 400;
  const safeStatus: AppServiceErrorStatus =
    statusNum === 400 || statusNum === 403 || statusNum === 404 || statusNum === 409
      ? statusNum
      : 500;
  const rawMessage =
    candidate?.body?.error_description ??
    candidate?.body?.message ??
    (safeStatus < 500 && err instanceof Error ? err.message : undefined);

  return new AppServiceError(
    rawMessage?.slice(0, 240) || fallbackMessage,
    safeStatus,
    "OAUTH_CLIENT_ERROR",
  );
}

function normalizeText(value: string, label: string, maxLen: number): string {
  const trimmed = value.trim();
  if (!trimmed) {
    throw new AppServiceError(`${label} wajib diisi.`, 400, "INVALID_INPUT");
  }
  if (trimmed.length > maxLen) {
    throw new AppServiceError(
      `${label} maksimal ${maxLen} karakter.`,
      400,
      "INVALID_INPUT",
    );
  }
  return trimmed;
}

function normalizeOptionalText(
  value: string | null | undefined,
  label: string,
  maxLen: number,
): string | null {
  if (value === undefined || value === null) {
    return null;
  }
  const trimmed = value.trim();
  if (!trimmed) {
    return null;
  }
  if (trimmed.length > maxLen) {
    throw new AppServiceError(
      `${label} maksimal ${maxLen} karakter.`,
      400,
      "INVALID_INPUT",
    );
  }
  return trimmed;
}

function normalizeSlug(slug: string): string {
  const normalized = slug.trim().toLowerCase();
  if (!SLUG_RE.test(normalized)) {
    throw new AppServiceError(
      "Slug hanya boleh huruf kecil, angka, dan tanda hubung (maksimal 64 karakter).",
      400,
      "INVALID_SLUG",
    );
  }
  return normalized;
}

function normalizeAccentColor(raw: string | undefined): string {
  if (raw === undefined || raw.trim() === "") {
    return "#0F5132";
  }
  const trimmed = raw.trim();
  if (!HEX_COLOR_RE.test(trimmed)) {
    throw new AppServiceError(
      "Warna aksen harus berformat hex #RRGGBB.",
      400,
      "INVALID_COLOR",
    );
  }
  return trimmed.toUpperCase();
}

function assertSafeHttpUrl(
  raw: string,
  label: string,
  options?: { forbidFragment?: boolean },
): string {
  const trimmed = raw.trim();
  if (!isSafeLaunchUrl(trimmed)) {
    throw new AppServiceError(
      `${label} harus berupa URL http:// atau https:// yang valid tanpa kredensial.`,
      400,
      "INVALID_URL",
    );
  }
  if (options?.forbidFragment && trimmed.includes("#")) {
    throw new AppServiceError(
      `${label} tidak boleh mengandung fragmen (#).`,
      400,
      "INVALID_URL",
    );
  }
  return trimmed;
}

function normalizeOptionalHttpUrl(
  raw: string | null | undefined,
  label: string,
  options?: { forbidFragment?: boolean },
): string | null {
  if (raw === undefined || raw === null) {
    return null;
  }
  const trimmed = raw.trim();
  if (!trimmed) {
    return null;
  }
  return assertSafeHttpUrl(trimmed, label, options);
}

function validateRedirectUri(
  raw: string,
  label: string,
  nodeEnv: string,
): string {
  const valid = assertSafeHttpUrl(raw, label, { forbidFragment: true });
  const parsed = new URL(valid);
  if (parsed.protocol === "http:") {
    if (nodeEnv === "production" || !isLoopbackHostname(parsed.hostname)) {
      throw new AppServiceError(
        `${label} harus menggunakan https://${nodeEnv === "production" ? " di produksi" : " (http hanya diizinkan untuk localhost saat pengembangan)"}.`,
        400,
        "INVALID_URL",
      );
    }
  }
  return valid;
}

function validateBackchannelLogoutUri(
  raw: string | null | undefined,
  nodeEnv: string,
): string | null {
  if (raw === undefined || raw === null) {
    return null;
  }
  const trimmed = raw.trim();
  if (!trimmed) {
    return null;
  }
  try {
    return assertSafeBackchannelUrl(trimmed, { nodeEnv });
  } catch (err) {
    throw new AppServiceError(
      err instanceof Error ? err.message : "Back-channel logout URI tidak valid.",
      400,
      "INVALID_BACKCHANNEL_URI",
    );
  }
}

function normalizeUriList(
  uris: readonly string[] | undefined,
  label: string,
  nodeEnv: string,
): string[] {
  if (!uris || uris.length === 0) {
    return [];
  }
  const seen = new Set<string>();
  const normalized: string[] = [];
  for (const raw of uris) {
    if (typeof raw !== "string") {
      throw new AppServiceError(`${label} harus berupa daftar URL.`, 400, "INVALID_URL");
    }
    const trimmed = raw.trim();
    if (!trimmed) {
      continue;
    }
    const valid = validateRedirectUri(trimmed, label, nodeEnv);
    if (!seen.has(valid)) {
      seen.add(valid);
      normalized.push(valid);
    }
  }
  return normalized;
}

function normalizeAvailableRoles(roles: readonly string[]): string[] {
  if (roles.length === 0) {
    throw new AppServiceError(
      "Daftar peran aplikasi minimal memiliki 1 peran.",
      400,
      "INVALID_AVAILABLE_ROLES",
    );
  }
  const seen = new Set<string>();
  const normalized: string[] = [];
  for (const raw of roles) {
    if (typeof raw !== "string") {
      throw new AppServiceError(
        "Setiap peran aplikasi harus berupa teks.",
        400,
        "INVALID_AVAILABLE_ROLES",
      );
    }
    const trimmed = raw.trim();
    if (!trimmed) {
      throw new AppServiceError(
        "Peran aplikasi tidak boleh kosong.",
        400,
        "INVALID_AVAILABLE_ROLES",
      );
    }
    if (trimmed.length > 64) {
      throw new AppServiceError(
        "Nama peran aplikasi maksimal 64 karakter.",
        400,
        "INVALID_AVAILABLE_ROLES",
      );
    }
    if (seen.has(trimmed)) {
      throw new AppServiceError(
        `Peran aplikasi duplikat tidak diizinkan: ${trimmed}.`,
        400,
        "INVALID_AVAILABLE_ROLES",
      );
    }
    seen.add(trimmed);
    normalized.push(trimmed);
  }
  return normalized;
}

function normalizeDefaultRole(
  defaultRole: string | undefined,
  availableRoles: readonly string[],
): string {
  const candidate =
    defaultRole !== undefined ? defaultRole.trim() : availableRoles[availableRoles.length - 1]!;
  if (!candidate) {
    throw new AppServiceError(
      "Peran bawaan tidak boleh kosong.",
      400,
      "INVALID_DEFAULT_ROLE",
    );
  }
  if (!availableRoles.includes(candidate)) {
    throw new AppServiceError(
      `Peran bawaan "${candidate}" harus termasuk dalam daftar available_roles.`,
      400,
      "INVALID_DEFAULT_ROLE",
    );
  }
  return candidate;
}

function normalizeSortOrder(value: number | undefined): number {
  if (value === undefined) {
    return 0;
  }
  if (!Number.isInteger(value) || value < 0 || value > 9999) {
    throw new AppServiceError(
      "Urutan tampil harus berupa bilangan bulat 0–9999.",
      400,
      "INVALID_SORT_ORDER",
    );
  }
  return value;
}

function stringArraysEqual(a: readonly string[], b: readonly string[]): boolean {
  if (a.length !== b.length) {
    return false;
  }
  return a.every((val, idx) => val === b[idx]);
}

function buildOAuthScope(allowOfflineAccess: boolean): string {
  return allowOfflineAccess
    ? "openid profile email offline_access"
    : "openid profile email";
}

function buildOAuthGrantTypes(allowOfflineAccess: boolean): string[] {
  return allowOfflineAccess
    ? ["authorization_code", "refresh_token"]
    : ["authorization_code"];
}

function checkActorMutation(
  actor: AdminActor,
  action: AdminMutationAction,
  changedFields?: readonly string[],
): void {
  assertAdminMutationPrivilege({
    actorUserId: actor.id,
    actorSystemRole: actor.systemRole,
    action,
    ...(changedFields !== undefined ? { changedFields } : {}),
  });
}

export async function createPortalApp(
  input: CreateAppInput,
  actor: AdminActor,
  headers: Headers,
  reqMeta?: RequestMeta,
  deps?: AppServiceDeps,
): Promise<{ app: PortalAppRow; oneTimeClientSecret?: string }> {
  const database = deps?.db ?? defaultDb;
  const writeAuditLog = deps?.writeAuditLog ?? defaultWriteAuditLog;
  const createOAuthClient =
    deps?.adminCreateOAuthClient ?? defaultAdminCreateOAuthClient;

  if (input.mode === "sso") {
    checkActorMutation(actor, "create_sso_app");
  } else {
    checkActorMutation(actor, "update_app", []);
  }

  const name = normalizeText(input.name, "Nama aplikasi", 100);
  const slug = normalizeSlug(input.slug);
  const description = normalizeOptionalText(input.description, "Deskripsi", 500);
  const category =
    input.category !== undefined && input.category.trim() !== ""
      ? normalizeText(input.category, "Kategori", 60)
      : "Umum";
  const stackLabel = normalizeOptionalText(input.stackLabel, "Label stack", 60);
  const iconText = normalizeText(input.iconText, "Teks ikon", 6).toUpperCase();
  const iconUrl = normalizeOptionalHttpUrl(input.iconUrl, "URL ikon");
  const accentColor = normalizeAccentColor(input.accentColor);
  const launchUrl = assertSafeHttpUrl(input.launchUrl, "Launch URL");
  const sortOrder = normalizeSortOrder(input.sortOrder);
  const status: Exclude<AppStatus, "archived"> =
    input.status === "maintenance" ? "maintenance" : "active";

  const availableRoles =
    input.availableRoles !== undefined
      ? normalizeAvailableRoles(input.availableRoles)
      : ["member"];
  const defaultRole = normalizeDefaultRole(input.defaultRole, availableRoles);

  const nodeEnv = resolveNodeEnv();
  const allowOfflineAccess =
    input.mode === "sso" ? Boolean(input.allowOfflineAccess) : false;
  const redirectUris =
    input.mode === "sso"
      ? normalizeUriList(input.redirectUris, "Redirect URI", nodeEnv)
      : [];
  const postLogoutRedirectUris =
    input.mode === "sso"
      ? normalizeUriList(
          input.postLogoutRedirectUris,
          "Post-logout redirect URI",
          nodeEnv,
        )
      : [];
  const backchannelLogoutUri =
    input.mode === "sso"
      ? validateBackchannelLogoutUri(input.backchannelLogoutUri, nodeEnv)
      : null;

  if (input.mode === "sso" && redirectUris.length === 0) {
    throw new AppServiceError(
      "Minimal satu redirect URI wajib diisi untuk aplikasi SSO.",
      400,
      "REDIRECT_URIS_REQUIRED",
    );
  }

  const [existingSlug] = await database
    .select({ id: portalApps.id })
    .from(portalApps)
    .where(eq(portalApps.slug, slug))
    .limit(1);

  if (existingSlug) {
    throw new AppServiceError(
      "Slug aplikasi sudah digunakan.",
      409,
      "APP_SLUG_EXISTS",
    );
  }

  const portalAppId = crypto.randomUUID();
  let createdClientId: string | null = null;
  let oneTimeClientSecret: string | undefined;

  if (input.mode === "sso") {
    let registered: { client_id: string; client_secret?: string };
    try {
      registered = await createOAuthClient({
        headers,
        body: {
          client_name: name,
          client_uri: launchUrl,
          ...(iconUrl ? { logo_uri: iconUrl } : {}),
          redirect_uris: redirectUris,
          ...(postLogoutRedirectUris.length > 0
            ? { post_logout_redirect_uris: postLogoutRedirectUris }
            : {}),
          ...(backchannelLogoutUri
            ? { backchannel_logout_uri: backchannelLogoutUri }
            : {}),
          token_endpoint_auth_method: "client_secret_basic",
          application_type: "web",
          grant_types: buildOAuthGrantTypes(allowOfflineAccess),
          response_types: ["code"],
          scope: buildOAuthScope(allowOfflineAccess),
          require_pkce: true,
          skip_consent: true,
          enable_end_session: true,
          metadata: { portalAppId },
        },
      });
    } catch (err) {
      throw mapOAuthClientError(err, "Gagal mendaftarkan OAuth client aplikasi.");
    }

    if (!registered.client_id || !registered.client_secret) {
      if (registered.client_id) {
        try {
          await database
            .delete(oauthClient)
            .where(eq(oauthClient.clientId, registered.client_id));
        } catch {
          // Best-effort cleanup
        }
      }
      throw new AppServiceError(
        "OAuth client tidak mengembalikan client_id/client_secret yang valid.",
        500,
        "OAUTH_CLIENT_ERROR",
      );
    }

    createdClientId = registered.client_id;
    oneTimeClientSecret = registered.client_secret;
  }

  let createdApp: PortalAppRow;
  try {
    createdApp = await database.transaction(async (tx) => {
      const [inserted] = await tx
        .insert(portalApps)
        .values({
          id: portalAppId,
          slug,
          name,
          description,
          category,
          stackLabel,
          iconText,
          iconUrl,
          accentColor,
          mode: input.mode,
          audience: input.audience,
          launchUrl,
          oauthClientId: createdClientId,
          allowOfflineAccess,
          availableRoles,
          defaultRole,
          status,
          sortOrder,
        })
        .returning();

      if (!inserted) {
        throw new Error("Failed to insert portal application");
      }
      return inserted;
    });
  } catch (err) {
    if (createdClientId) {
      try {
        await database
          .delete(oauthClient)
          .where(eq(oauthClient.clientId, createdClientId));
      } catch (cleanupErr) {
        console.error("[apps-service] Failed to clean up orphan OAuth client", {
          errorName:
            cleanupErr instanceof Error ? cleanupErr.name : "UnknownError",
        });
      }
    }
    throw err;
  }

  await writeAuditLog({
    eventType: "admin.app.created",
    actorUserId: actor.id,
    appId: createdApp.id,
    ipAddress: reqMeta?.ipAddress ?? null,
    userAgent: reqMeta?.userAgent ?? null,
    outcome: "success",
    metadata: {
      slug: createdApp.slug,
      mode: createdApp.mode,
      audience: createdApp.audience,
      status: createdApp.status,
      oauthClientId: createdApp.oauthClientId,
    },
  });

  return {
    app: createdApp,
    ...(oneTimeClientSecret ? { oneTimeClientSecret } : {}),
  };
}

export async function updatePortalApp(
  appId: string,
  input: UpdateAppInput,
  actor: AdminActor,
  headers: Headers,
  reqMeta?: RequestMeta,
  deps?: AppServiceDeps,
): Promise<{
  app: PortalAppRow;
  purgedExternalCount: number;
  oneTimeClientSecret?: string;
}> {
  const database = deps?.db ?? defaultDb;
  const writeAuditLog = deps?.writeAuditLog ?? defaultWriteAuditLog;
  const createOAuthClient =
    deps?.adminCreateOAuthClient ?? defaultAdminCreateOAuthClient;
  const revokeUserAppAccess =
    deps?.revokeUserAppAccess ?? defaultRevokeUserAppAccess;
  const now = (deps?.now ?? (() => new Date()))();
  const nodeEnv = resolveNodeEnv();

  const [existing] = await database
    .select()
    .from(portalApps)
    .where(eq(portalApps.id, appId))
    .limit(1);

  if (!existing) {
    throw new AppServiceError("Aplikasi tidak ditemukan.", 404, "APP_NOT_FOUND");
  }

  const [existingOAuth] = existing.oauthClientId
    ? await database
        .select({
          clientId: oauthClient.clientId,
          userId: oauthClient.userId,
          redirectUris: oauthClient.redirectUris,
          postLogoutRedirectUris: oauthClient.postLogoutRedirectUris,
          backchannelLogoutUri: oauthClient.backchannelLogoutUri,
          disabled: oauthClient.disabled,
        })
        .from(oauthClient)
        .where(eq(oauthClient.clientId, existing.oauthClientId))
        .limit(1)
    : [];

  // Build exact changedFields for fail-closed policy authorization
  const changedFields: string[] = [];

  if (input.name !== undefined && input.name.trim() !== existing.name) {
    changedFields.push("name");
  }
  if (input.description !== undefined) {
    const nextDesc = input.description?.trim() || null;
    if (nextDesc !== existing.description) changedFields.push("description");
  }
  if (input.category !== undefined && input.category.trim() !== existing.category) {
    changedFields.push("category");
  }
  if (input.stackLabel !== undefined) {
    const nextStack = input.stackLabel?.trim() || null;
    if (nextStack !== existing.stackLabel) changedFields.push("stackLabel");
  }
  if (
    input.iconText !== undefined &&
    input.iconText.trim().toUpperCase() !== existing.iconText
  ) {
    changedFields.push("iconText");
  }
  if (input.iconUrl !== undefined) {
    const nextIcon = input.iconUrl?.trim() || null;
    if (nextIcon !== existing.iconUrl) changedFields.push("iconUrl");
  }
  if (input.accentColor !== undefined) {
    const nextColor = input.accentColor.trim().toUpperCase();
    if (nextColor !== existing.accentColor.toUpperCase()) {
      changedFields.push("accentColor");
    }
  }
  if (input.launchUrl !== undefined && input.launchUrl.trim() !== existing.launchUrl) {
    changedFields.push("launchUrl");
  }
  if (input.sortOrder !== undefined && input.sortOrder !== existing.sortOrder) {
    changedFields.push("sortOrder");
  }
  if (input.status !== undefined && input.status !== existing.status) {
    changedFields.push("status");
  }
  if (input.mode !== undefined && input.mode !== existing.mode) {
    checkActorMutation(actor, "create_sso_app");
    changedFields.push("mode");
  }
  if (input.audience !== undefined && input.audience !== existing.audience) {
    changedFields.push("audience");
  }
  if (input.allowOfflineAccess !== undefined && input.allowOfflineAccess !== existing.allowOfflineAccess) {
    changedFields.push("allow_offline_access");
  }

  const prevRedirectUris = existingOAuth?.redirectUris ?? [];
  const prevPostLogoutUris = existingOAuth?.postLogoutRedirectUris ?? [];
  const prevBackchannelUri = existingOAuth?.backchannelLogoutUri ?? null;

  if (input.redirectUris !== undefined) {
    const candidate = input.redirectUris.map((u) => u.trim()).filter(Boolean);
    if (!stringArraysEqual(candidate, prevRedirectUris)) {
      changedFields.push("redirect_uris");
    }
  }
  if (input.postLogoutRedirectUris !== undefined) {
    const candidate = input.postLogoutRedirectUris
      .map((u) => u.trim())
      .filter(Boolean);
    if (!stringArraysEqual(candidate, prevPostLogoutUris)) {
      changedFields.push("post_logout_redirect_uris");
    }
  }
  if (input.backchannelLogoutUri !== undefined) {
    const candidate = input.backchannelLogoutUri?.trim() || null;
    if (candidate !== prevBackchannelUri) {
      changedFields.push("backchannel_logout_uri");
    }
  }

  if (
    existing.mode === "sso" &&
    (input.status === "archived" ||
      (existing.status === "archived" && input.status !== undefined))
  ) {
    checkActorMutation(actor, "archive_sso_app");
  }

  if (existing.mode === "sso") {
    const rolesChanged =
      input.availableRoles !== undefined &&
      !stringArraysEqual(
        input.availableRoles.map((r) => r.trim()),
        existing.availableRoles,
      );
    const defaultRoleChanged =
      input.defaultRole !== undefined &&
      input.defaultRole.trim() !== existing.defaultRole;
    if (rolesChanged || defaultRoleChanged) {
      checkActorMutation(actor, "create_sso_app");
    }
  }

  checkActorMutation(actor, "update_app", changedFields);

  const nextMode = input.mode ?? existing.mode;
  if (existing.mode === "sso" && nextMode === "bookmark") {
    throw new AppServiceError(
      "Aplikasi SSO tidak dapat diturunkan menjadi bookmark. Arsipkan aplikasi jika tidak lagi digunakan.",
      400,
      "MODE_DOWNGRADE_FORBIDDEN",
    );
  }

  const nextName =
    input.name !== undefined
      ? normalizeText(input.name, "Nama aplikasi", 100)
      : existing.name;
  const nextDescription =
    input.description !== undefined
      ? normalizeOptionalText(input.description, "Deskripsi", 500)
      : existing.description;
  const nextCategory =
    input.category !== undefined
      ? normalizeText(input.category, "Kategori", 60)
      : existing.category;
  const nextStackLabel =
    input.stackLabel !== undefined
      ? normalizeOptionalText(input.stackLabel, "Label stack", 60)
      : existing.stackLabel;
  const nextIconText =
    input.iconText !== undefined
      ? normalizeText(input.iconText, "Teks ikon", 6).toUpperCase()
      : existing.iconText;
  const nextIconUrl =
    input.iconUrl !== undefined
      ? normalizeOptionalHttpUrl(input.iconUrl, "URL ikon")
      : existing.iconUrl;
  const nextAccentColor =
    input.accentColor !== undefined
      ? normalizeAccentColor(input.accentColor)
      : existing.accentColor;
  const nextLaunchUrl =
    input.launchUrl !== undefined
      ? assertSafeHttpUrl(input.launchUrl, "Launch URL")
      : existing.launchUrl;
  const nextSortOrder =
    input.sortOrder !== undefined
      ? normalizeSortOrder(input.sortOrder)
      : existing.sortOrder;
  const nextAudience = input.audience ?? existing.audience;
  const nextStatus = input.status ?? existing.status;
  const nextAllowOfflineAccess =
    nextMode === "sso"
      ? (input.allowOfflineAccess ?? existing.allowOfflineAccess)
      : false;

  const nextAvailableRoles =
    input.availableRoles !== undefined
      ? normalizeAvailableRoles(input.availableRoles)
      : existing.availableRoles;
  const nextDefaultRole = normalizeDefaultRole(
    input.defaultRole ?? existing.defaultRole,
    nextAvailableRoles,
  );

  const nextRedirectUris =
    input.redirectUris !== undefined
      ? normalizeUriList(input.redirectUris, "Redirect URI", nodeEnv)
      : prevRedirectUris;
  const nextPostLogoutUris =
    input.postLogoutRedirectUris !== undefined
      ? normalizeUriList(
          input.postLogoutRedirectUris,
          "Post-logout redirect URI",
          nodeEnv,
        )
      : prevPostLogoutUris;
  const nextBackchannelUri =
    input.backchannelLogoutUri !== undefined
      ? validateBackchannelLogoutUri(input.backchannelLogoutUri, nodeEnv)
      : prevBackchannelUri;

  const upgradingToSso = existing.mode === "bookmark" && nextMode === "sso";
  if ((upgradingToSso || nextMode === "sso") && input.redirectUris !== undefined && nextRedirectUris.length === 0) {
    throw new AppServiceError(
      "Minimal satu redirect URI wajib diisi untuk aplikasi SSO.",
      400,
      "REDIRECT_URIS_REQUIRED",
    );
  }
  if (upgradingToSso && nextRedirectUris.length === 0) {
    throw new AppServiceError(
      "Minimal satu redirect URI wajib diisi saat mengubah aplikasi ke mode SSO.",
      400,
      "REDIRECT_URIS_REQUIRED",
    );
  }

  const removedRoles =
    input.availableRoles !== undefined
      ? existing.availableRoles.filter((role) => !nextAvailableRoles.includes(role))
      : [];

  const audienceDowngraded =
    existing.audience === "external_allowed" && nextAudience === "internal_only";
  const isArchiving =
    existing.status !== "archived" && nextStatus === "archived";
  const isUnarchiving =
    existing.status === "archived" && nextStatus !== "archived";

  // Pre-check Review Focus #4 before calling any external/Better Auth OAuth client mutation
  if (removedRoles.length > 0) {
    const userRoleRefs = await database
      .select({ role: appUserAssignments.role })
      .from(appUserAssignments)
      .where(
        and(
          eq(appUserAssignments.appId, existing.id),
          eq(appUserAssignments.accessEffect, "allow"),
          inArray(appUserAssignments.role, removedRoles),
        ),
      );
    const groupRoleRefs = await database
      .select({ role: appGroupAssignments.role })
      .from(appGroupAssignments)
      .where(
        and(
          eq(appGroupAssignments.appId, existing.id),
          inArray(appGroupAssignments.role, removedRoles),
        ),
      );

    const rolesInUse = Array.from(
      new Set([
        ...userRoleRefs
          .map((row) => row.role)
          .filter((role): role is string => Boolean(role)),
        ...groupRoleRefs.map((row) => row.role),
      ]),
    ).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));

    if (rolesInUse.length > 0) {
      throw new AppServiceError(
        `Tidak dapat menghapus peran yang masih digunakan oleh penetapan aktif: ${rolesInUse.join(", ")}.`,
        409,
        "ROLE_IN_USE",
        { rolesInUse },
      );
    }
  }

  let nextOAuthClientId = existing.oauthClientId;
  let upgradedClientSecret: string | undefined;

  if (upgradingToSso) {
    let registered: { client_id: string; client_secret?: string };
    try {
      registered = await createOAuthClient({
        headers,
        body: {
          client_name: nextName,
          client_uri: nextLaunchUrl,
          ...(nextIconUrl ? { logo_uri: nextIconUrl } : {}),
          redirect_uris: nextRedirectUris,
          ...(nextPostLogoutUris.length > 0
            ? { post_logout_redirect_uris: nextPostLogoutUris }
            : {}),
          ...(nextBackchannelUri
            ? { backchannel_logout_uri: nextBackchannelUri }
            : {}),
          token_endpoint_auth_method: "client_secret_basic",
          application_type: "web",
          grant_types: buildOAuthGrantTypes(nextAllowOfflineAccess),
          response_types: ["code"],
          scope: buildOAuthScope(nextAllowOfflineAccess),
          require_pkce: true,
          skip_consent: true,
          enable_end_session: true,
          metadata: { portalAppId: existing.id },
        },
      });
    } catch (err) {
      throw mapOAuthClientError(err, "Gagal mendaftarkan OAuth client aplikasi.");
    }

    if (!registered.client_id || !registered.client_secret) {
      throw new AppServiceError(
        "OAuth client tidak mengembalikan kredensial yang valid.",
        500,
        "OAUTH_CLIENT_ERROR",
      );
    }
    nextOAuthClientId = registered.client_id;
    upgradedClientSecret = registered.client_secret;
  }

  let hasOAuthSync = false;

  if (existing.oauthClientId && !upgradingToSso) {
    if (
      nextName !== existing.name ||
      nextLaunchUrl !== existing.launchUrl ||
      nextIconUrl !== existing.iconUrl ||
      (input.redirectUris !== undefined &&
        !stringArraysEqual(nextRedirectUris, prevRedirectUris)) ||
      (input.postLogoutRedirectUris !== undefined &&
        !stringArraysEqual(nextPostLogoutUris, prevPostLogoutUris)) ||
      (input.backchannelLogoutUri !== undefined &&
        nextBackchannelUri !== prevBackchannelUri) ||
      nextAllowOfflineAccess !== existing.allowOfflineAccess ||
      isArchiving ||
      isUnarchiving
    ) {
      hasOAuthSync = true;
    }
  }

  let purgedExternalCount = 0;
  let deletedExtUserAssignments = 0;
  let deletedExtGroupAssignments = 0;
  const audiencePurgedUserIds = new Set<string>();
  const audiencePurgedSessionsByUser = new Map<string, Set<string>>();
  const archiveAffectedUserIds = new Set<string>();
  const archiveSessionsByUser = new Map<string, Set<string>>();
  let updatedApp: PortalAppRow;

  const recordSessionForUser = (
    targetMap: Map<string, Set<string>>,
    userId: string,
    sessionId: string,
  ) => {
    let bucket = targetMap.get(userId);
    if (!bucket) {
      bucket = new Set<string>();
      targetMap.set(userId, bucket);
    }
    bucket.add(sessionId);
  };

  try {
    updatedApp = await database.transaction(async (tx) => {
      // Sequential awaits ONLY inside node-postgres transaction!
      if (audienceDowngraded) {
        const extUserAssignRows = await tx
          .select({
            id: appUserAssignments.id,
            userId: appUserAssignments.userId,
          })
          .from(appUserAssignments)
          .innerJoin(user, eq(appUserAssignments.userId, user.id))
          .where(
            and(
              eq(appUserAssignments.appId, existing.id),
              eq(user.userType, "external"),
            ),
          );

        const extGroupAssignRows = await tx
          .select({
            id: appGroupAssignments.id,
            groupId: appGroupAssignments.groupId,
          })
          .from(appGroupAssignments)
          .innerJoin(groups, eq(appGroupAssignments.groupId, groups.id))
          .where(
            and(
              eq(appGroupAssignments.appId, existing.id),
              eq(groups.groupType, "external"),
            ),
          );

        const extGroupIds = extGroupAssignRows.map((row) => row.groupId);
        if (extGroupIds.length > 0) {
          const extGroupMembers = await tx
            .select({ userId: groupMembers.userId })
            .from(groupMembers)
            .innerJoin(user, eq(groupMembers.userId, user.id))
            .where(
              and(
                inArray(groupMembers.groupId, extGroupIds),
                eq(user.userType, "external"),
              ),
            );
          for (const member of extGroupMembers) {
            audiencePurgedUserIds.add(member.userId);
          }
        }

        const extGrantRows = await tx
          .select({
            id: sessionAppGrants.id,
            userId: sessionAppGrants.userId,
            sessionId: sessionAppGrants.sessionId,
          })
          .from(sessionAppGrants)
          .innerJoin(user, eq(sessionAppGrants.userId, user.id))
          .where(
            and(
              eq(sessionAppGrants.appId, existing.id),
              eq(user.userType, "external"),
            ),
          );
        for (const row of extGrantRows) {
          audiencePurgedUserIds.add(row.userId);
          recordSessionForUser(
            audiencePurgedSessionsByUser,
            row.userId,
            row.sessionId,
          );
        }
        for (const row of extUserAssignRows) {
          audiencePurgedUserIds.add(row.userId);
        }

        if (existing.oauthClientId) {
          const extAccessRows = await tx
            .select({
              id: oauthAccessToken.id,
              userId: oauthAccessToken.userId,
            })
            .from(oauthAccessToken)
            .innerJoin(user, eq(oauthAccessToken.userId, user.id))
            .where(
              and(
                eq(oauthAccessToken.clientId, existing.oauthClientId),
                eq(user.userType, "external"),
              ),
            );
          for (const row of extAccessRows) {
            if (row.userId) audiencePurgedUserIds.add(row.userId);
          }

          const extRefreshRows = await tx
            .select({
              id: oauthRefreshToken.id,
              userId: oauthRefreshToken.userId,
            })
            .from(oauthRefreshToken)
            .innerJoin(user, eq(oauthRefreshToken.userId, user.id))
            .where(
              and(
                eq(oauthRefreshToken.clientId, existing.oauthClientId),
                eq(user.userType, "external"),
              ),
            );
          for (const row of extRefreshRows) {
            audiencePurgedUserIds.add(row.userId);
          }

          const extAccessIds = extAccessRows.map((row) => row.id);
          if (extAccessIds.length > 0) {
            await tx
              .delete(oauthAccessToken)
              .where(inArray(oauthAccessToken.id, extAccessIds))
              .returning({ id: oauthAccessToken.id });
          }

          const extRefreshIds = extRefreshRows.map((row) => row.id);
          if (extRefreshIds.length > 0) {
            await tx
              .delete(oauthRefreshToken)
              .where(inArray(oauthRefreshToken.id, extRefreshIds))
              .returning({ id: oauthRefreshToken.id });
          }
        }

        const extGrantIds = extGrantRows.map((row) => row.id);
        if (extGrantIds.length > 0) {
          await tx
            .delete(sessionAppGrants)
            .where(inArray(sessionAppGrants.id, extGrantIds))
            .returning({ id: sessionAppGrants.id });
        }

        const extUserAssignIds = extUserAssignRows.map((row) => row.id);
        if (extUserAssignIds.length > 0) {
          const deletedUsers = await tx
            .delete(appUserAssignments)
            .where(inArray(appUserAssignments.id, extUserAssignIds))
            .returning({ id: appUserAssignments.id });
          deletedExtUserAssignments = deletedUsers.length;
        }

        const extGroupAssignIds = extGroupAssignRows.map((row) => row.id);
        if (extGroupAssignIds.length > 0) {
          const deletedGroups = await tx
            .delete(appGroupAssignments)
            .where(inArray(appGroupAssignments.id, extGroupAssignIds))
            .returning({ id: appGroupAssignments.id });
          deletedExtGroupAssignments = deletedGroups.length;
        }

        purgedExternalCount =
          deletedExtUserAssignments + deletedExtGroupAssignments;
      }

      if (isArchiving) {
        const grantUsers = await tx
          .select({
            userId: sessionAppGrants.userId,
            sessionId: sessionAppGrants.sessionId,
          })
          .from(sessionAppGrants)
          .where(eq(sessionAppGrants.appId, existing.id));
        for (const row of grantUsers) {
          archiveAffectedUserIds.add(row.userId);
          recordSessionForUser(archiveSessionsByUser, row.userId, row.sessionId);
        }

        if (existing.oauthClientId) {
          const accessUsers = await tx
            .select({ userId: oauthAccessToken.userId })
            .from(oauthAccessToken)
            .where(eq(oauthAccessToken.clientId, existing.oauthClientId));
          for (const row of accessUsers) {
            if (row.userId) archiveAffectedUserIds.add(row.userId);
          }

          const refreshUsers = await tx
            .select({ userId: oauthRefreshToken.userId })
            .from(oauthRefreshToken)
            .where(eq(oauthRefreshToken.clientId, existing.oauthClientId));
          for (const row of refreshUsers) {
            archiveAffectedUserIds.add(row.userId);
          }

          await tx
            .delete(oauthAccessToken)
            .where(eq(oauthAccessToken.clientId, existing.oauthClientId))
            .returning({ id: oauthAccessToken.id });
          await tx
            .delete(oauthRefreshToken)
            .where(eq(oauthRefreshToken.clientId, existing.oauthClientId))
            .returning({ id: oauthRefreshToken.id });
        }

        await tx
          .delete(sessionAppGrants)
          .where(eq(sessionAppGrants.appId, existing.id))
          .returning({ id: sessionAppGrants.id });
      }

      if (existing.oauthClientId && !upgradingToSso && hasOAuthSync) {
        const oauthPatch: Partial<typeof oauthClient.$inferInsert> = {
          updatedAt: now,
        };
        if (nextName !== existing.name) oauthPatch.name = nextName;
        if (nextLaunchUrl !== existing.launchUrl) oauthPatch.uri = nextLaunchUrl;
        if (nextIconUrl !== existing.iconUrl) oauthPatch.icon = nextIconUrl;
        if (input.redirectUris !== undefined && !stringArraysEqual(nextRedirectUris, prevRedirectUris)) {
          oauthPatch.redirectUris = nextRedirectUris;
        }
        if (
          input.postLogoutRedirectUris !== undefined &&
          !stringArraysEqual(nextPostLogoutUris, prevPostLogoutUris)
        ) {
          oauthPatch.postLogoutRedirectUris =
            nextPostLogoutUris.length > 0 ? nextPostLogoutUris : null;
        }
        if (input.backchannelLogoutUri !== undefined && nextBackchannelUri !== prevBackchannelUri) {
          oauthPatch.backchannelLogoutUri = nextBackchannelUri;
        }
        if (nextAllowOfflineAccess !== existing.allowOfflineAccess) {
          oauthPatch.grantTypes = buildOAuthGrantTypes(nextAllowOfflineAccess);
          oauthPatch.scopes = buildOAuthScope(nextAllowOfflineAccess).split(" ");
        }
        if (isArchiving) {
          oauthPatch.disabled = true;
        } else if (isUnarchiving) {
          oauthPatch.disabled = false;
        }

        await tx
          .update(oauthClient)
          .set(oauthPatch)
          .where(eq(oauthClient.clientId, existing.oauthClientId));
      }

      const [saved] = await tx
        .update(portalApps)
        .set({
          name: nextName,
          description: nextDescription,
          category: nextCategory,
          stackLabel: nextStackLabel,
          iconText: nextIconText,
          iconUrl: nextIconUrl,
          accentColor: nextAccentColor,
          mode: nextMode,
          audience: nextAudience,
          launchUrl: nextLaunchUrl,
          oauthClientId: nextOAuthClientId,
          allowOfflineAccess: nextAllowOfflineAccess,
          availableRoles: nextAvailableRoles,
          defaultRole: nextDefaultRole,
          status: nextStatus,
          sortOrder: nextSortOrder,
          updatedAt: now,
        })
        .where(eq(portalApps.id, existing.id))
        .returning();

      if (!saved) {
        throw new Error("Failed to update portal application");
      }
      return saved;
    });
  } catch (err) {
    if (upgradingToSso && nextOAuthClientId) {
      try {
        await database
          .delete(oauthClient)
          .where(eq(oauthClient.clientId, nextOAuthClientId));
      } catch {
        // Best-effort cleanup
      }
    }
    throw err;
  }

  // Run revocations & Back-Channel Logout AFTER transaction commit, passing pre-captured sessionIds so sid is preserved
  if (audienceDowngraded && audiencePurgedUserIds.size > 0) {
    const revocations = await runAppRevocations(
      Array.from(audiencePurgedUserIds),
      (userId) =>
        revokeUserAppAccess({
          userId,
          appId: existing.id,
          actorUserId: actor.id,
          reason: "audience_downgraded_to_internal",
          reqMeta,
          preCapturedSessionIds: Array.from(
            audiencePurgedSessionsByUser.get(userId) ?? [],
          ),
        }),
      "app-audience-downgrade",
    );

    await writeAuditLog({
      eventType: "admin.access.updated",
      actorUserId: actor.id,
      appId: existing.id,
      ipAddress: reqMeta?.ipAddress ?? null,
      userAgent: reqMeta?.userAgent ?? null,
      outcome: "success",
      metadata: {
        reason: "audience_downgraded_to_internal",
        prevAudience: existing.audience,
        nextAudience,
        purgedExternalCount,
        deletedExtUserAssignments,
        deletedExtGroupAssignments,
        revokedUserCount: revocations.succeeded.length,
        ...(revocations.failedCount > 0
          ? { failedRevocationCount: revocations.failedCount }
          : {}),
      },
    });
  } else if (audienceDowngraded) {
    await writeAuditLog({
      eventType: "admin.access.updated",
      actorUserId: actor.id,
      appId: existing.id,
      ipAddress: reqMeta?.ipAddress ?? null,
      userAgent: reqMeta?.userAgent ?? null,
      outcome: "success",
      metadata: {
        reason: "audience_downgraded_to_internal",
        prevAudience: existing.audience,
        nextAudience,
        purgedExternalCount: 0,
        deletedExtUserAssignments: 0,
        deletedExtGroupAssignments: 0,
        revokedUserCount: 0,
      },
    });
  }

  if (isArchiving && archiveAffectedUserIds.size > 0) {
    const revocations = await runAppRevocations(
      Array.from(archiveAffectedUserIds),
      (userId) =>
        revokeUserAppAccess({
          userId,
          appId: existing.id,
          actorUserId: actor.id,
          reason: "app_archived",
          reqMeta,
          preCapturedSessionIds: Array.from(
            archiveSessionsByUser.get(userId) ?? [],
          ),
        }),
      "app-archived",
    );

    await writeAuditLog({
      eventType: "admin.app.archived",
      actorUserId: actor.id,
      appId: existing.id,
      ipAddress: reqMeta?.ipAddress ?? null,
      userAgent: reqMeta?.userAgent ?? null,
      outcome: "success",
      metadata: {
        slug: existing.slug,
        mode: existing.mode,
        oauthClientId: existing.oauthClientId,
        revokedUserCount: revocations.succeeded.length,
        ...(revocations.failedCount > 0
          ? { failedRevocationCount: revocations.failedCount }
          : {}),
      },
    });
  } else if (isArchiving) {
    await writeAuditLog({
      eventType: "admin.app.archived",
      actorUserId: actor.id,
      appId: existing.id,
      ipAddress: reqMeta?.ipAddress ?? null,
      userAgent: reqMeta?.userAgent ?? null,
      outcome: "success",
      metadata: {
        slug: existing.slug,
        mode: existing.mode,
        oauthClientId: existing.oauthClientId,
        revokedUserCount: 0,
      },
    });
  }

  await writeAuditLog({
    eventType: "admin.app.updated",
    actorUserId: actor.id,
    appId: existing.id,
    ipAddress: reqMeta?.ipAddress ?? null,
    userAgent: reqMeta?.userAgent ?? null,
    outcome: "success",
    metadata: {
      slug: existing.slug,
      changedFields,
      purgedExternalCount,
      status: updatedApp.status,
      audience: updatedApp.audience,
    },
  });

  return {
    app: updatedApp,
    purgedExternalCount,
    ...(upgradedClientSecret ? { oneTimeClientSecret: upgradedClientSecret } : {}),
  };
}

export async function rotateAppClientSecret(
  appId: string,
  actor: AdminActor,
  _headers: Headers,
  reqMeta?: RequestMeta,
  deps?: AppServiceDeps,
): Promise<{ clientId: string; oneTimeClientSecret: string }> {
  checkActorMutation(actor, "rotate_client_secret");

  const database = deps?.db ?? defaultDb;
  const writeAuditLog = deps?.writeAuditLog ?? defaultWriteAuditLog;
  const now = (deps?.now ?? (() => new Date()))();

  const [app] = await database
    .select()
    .from(portalApps)
    .where(eq(portalApps.id, appId))
    .limit(1);

  if (!app) {
    throw new AppServiceError("Aplikasi tidak ditemukan.", 404, "APP_NOT_FOUND");
  }

  if (app.mode !== "sso" || !app.oauthClientId) {
    throw new AppServiceError(
      "Rotasi client secret hanya berlaku untuk aplikasi SSO.",
      400,
      "NOT_SSO_APP",
    );
  }

  const [clientRow] = await database
    .select({ clientId: oauthClient.clientId })
    .from(oauthClient)
    .where(eq(oauthClient.clientId, app.oauthClientId))
    .limit(1);

  if (!clientRow) {
    throw new AppServiceError(
      "Data OAuth client tidak ditemukan.",
      404,
      "OAUTH_CLIENT_NOT_FOUND",
    );
  }

  // Generate and store SHA-256 base64url hash matching @better-auth/oauth-provider@1.7.32
  // so any super_admin (not just the original creator) can rotate the client secret.
  const oneTimeClientSecret = generateClientSecretValue();
  const hashedSecret = hashClientSecret(oneTimeClientSecret);

  await database
    .update(oauthClient)
    .set({
      clientSecret: hashedSecret,
      updatedAt: now,
    })
    .where(eq(oauthClient.clientId, app.oauthClientId))
    .returning({ clientId: oauthClient.clientId });

  await writeAuditLog({
    eventType: "admin.app.secret_rotated",
    actorUserId: actor.id,
    appId: app.id,
    ipAddress: reqMeta?.ipAddress ?? null,
    userAgent: reqMeta?.userAgent ?? null,
    outcome: "success",
    metadata: {
      slug: app.slug,
      oauthClientId: app.oauthClientId,
    },
  });

  return {
    clientId: app.oauthClientId,
    oneTimeClientSecret,
  };
}

export async function listAdminApps(
  deps?: Pick<AppServiceDeps, "db">,
): Promise<AdminAppListItem[]> {
  const database = deps?.db ?? defaultDb;

  const appRows = await database
    .select({
      id: portalApps.id,
      slug: portalApps.slug,
      name: portalApps.name,
      description: portalApps.description,
      category: portalApps.category,
      stackLabel: portalApps.stackLabel,
      iconText: portalApps.iconText,
      iconUrl: portalApps.iconUrl,
      accentColor: portalApps.accentColor,
      mode: portalApps.mode,
      audience: portalApps.audience,
      launchUrl: portalApps.launchUrl,
      oauthClientId: portalApps.oauthClientId,
      allowOfflineAccess: portalApps.allowOfflineAccess,
      availableRoles: portalApps.availableRoles,
      defaultRole: portalApps.defaultRole,
      status: portalApps.status,
      sortOrder: portalApps.sortOrder,
      createdAt: portalApps.createdAt,
      updatedAt: portalApps.updatedAt,
    })
    .from(portalApps)
    .orderBy(asc(portalApps.sortOrder), asc(portalApps.name));

  if (appRows.length === 0) {
    return [];
  }

  const clientIds = appRows
    .map((app) => app.oauthClientId)
    .filter((id): id is string => Boolean(id));
  const appIds = appRows.map((app) => app.id);

  // Explicit column projection — NEVER select oauthClient.clientSecret!
  const [clientRows, userAssignRows, groupAssignRows] = await Promise.all([
    clientIds.length > 0
      ? database
          .select({
            clientId: oauthClient.clientId,
            disabled: oauthClient.disabled,
            redirectUris: oauthClient.redirectUris,
            postLogoutRedirectUris: oauthClient.postLogoutRedirectUris,
            backchannelLogoutUri: oauthClient.backchannelLogoutUri,
          })
          .from(oauthClient)
          .where(inArray(oauthClient.clientId, clientIds))
      : Promise.resolve([]),
    database
      .select({
        appId: appUserAssignments.appId,
        accessEffect: appUserAssignments.accessEffect,
      })
      .from(appUserAssignments)
      .where(inArray(appUserAssignments.appId, appIds)),
    database
      .select({ appId: appGroupAssignments.appId })
      .from(appGroupAssignments)
      .where(inArray(appGroupAssignments.appId, appIds)),
  ]);

  const clientById = new Map(clientRows.map((row) => [row.clientId, row]));

  const userCountByApp = new Map<string, number>();
  for (const row of userAssignRows) {
    if (row.accessEffect === "allow") {
      userCountByApp.set(row.appId, (userCountByApp.get(row.appId) ?? 0) + 1);
    }
  }

  const groupCountByApp = new Map<string, number>();
  for (const row of groupAssignRows) {
    groupCountByApp.set(row.appId, (groupCountByApp.get(row.appId) ?? 0) + 1);
  }

  return appRows.map((app) => {
    const client = app.oauthClientId
      ? clientById.get(app.oauthClientId)
      : undefined;
    return {
      id: app.id,
      slug: app.slug,
      name: app.name,
      description: app.description,
      category: app.category,
      stackLabel: app.stackLabel,
      iconText: app.iconText,
      iconUrl: app.iconUrl,
      accentColor: app.accentColor,
      mode: app.mode,
      audience: app.audience,
      launchUrl: app.launchUrl,
      oauthClientId: app.oauthClientId,
      allowOfflineAccess: app.allowOfflineAccess,
      availableRoles: app.availableRoles,
      defaultRole: app.defaultRole,
      status: app.status,
      sortOrder: app.sortOrder,
      redirectUris: client?.redirectUris ?? [],
      postLogoutRedirectUris: client?.postLogoutRedirectUris ?? [],
      backchannelLogoutUri: client?.backchannelLogoutUri ?? null,
      oauthDisabled: client?.disabled === true,
      assignedUserCount: userCountByApp.get(app.id) ?? 0,
      assignedGroupCount: groupCountByApp.get(app.id) ?? 0,
      createdAt: app.createdAt.toISOString(),
      updatedAt: app.updatedAt.toISOString(),
    };
  });
}

export async function getAdminAppDetail(
  appId: string,
  deps?: Pick<AppServiceDeps, "db">,
): Promise<AdminAppDetail | null> {
  const database = deps?.db ?? defaultDb;

  const [app] = await database
    .select({
      id: portalApps.id,
      slug: portalApps.slug,
      name: portalApps.name,
      description: portalApps.description,
      category: portalApps.category,
      stackLabel: portalApps.stackLabel,
      iconText: portalApps.iconText,
      iconUrl: portalApps.iconUrl,
      accentColor: portalApps.accentColor,
      mode: portalApps.mode,
      audience: portalApps.audience,
      launchUrl: portalApps.launchUrl,
      oauthClientId: portalApps.oauthClientId,
      allowOfflineAccess: portalApps.allowOfflineAccess,
      availableRoles: portalApps.availableRoles,
      defaultRole: portalApps.defaultRole,
      status: portalApps.status,
      sortOrder: portalApps.sortOrder,
      createdAt: portalApps.createdAt,
      updatedAt: portalApps.updatedAt,
    })
    .from(portalApps)
    .where(eq(portalApps.id, appId))
    .limit(1);

  if (!app) {
    return null;
  }

  // Explicit column projection — NEVER select oauthClient.clientSecret!
  const [clientRows, userAssignRows, groupAssignRows] = await Promise.all([
    app.oauthClientId
      ? database
          .select({
            clientId: oauthClient.clientId,
            disabled: oauthClient.disabled,
            redirectUris: oauthClient.redirectUris,
            postLogoutRedirectUris: oauthClient.postLogoutRedirectUris,
            backchannelLogoutUri: oauthClient.backchannelLogoutUri,
            requirePKCE: oauthClient.requirePKCE,
            skipConsent: oauthClient.skipConsent,
            enableEndSession: oauthClient.enableEndSession,
            tokenEndpointAuthMethod: oauthClient.tokenEndpointAuthMethod,
            applicationType: oauthClient.applicationType,
          })
          .from(oauthClient)
          .where(eq(oauthClient.clientId, app.oauthClientId))
          .limit(1)
      : Promise.resolve([]),
    database
      .select({
        id: appUserAssignments.id,
        userId: user.id,
        name: user.name,
        email: user.email,
        userType: user.userType,
        systemRole: user.systemRole,
        status: user.status,
        accessEffect: appUserAssignments.accessEffect,
        role: appUserAssignments.role,
        updatedAt: appUserAssignments.updatedAt,
      })
      .from(appUserAssignments)
      .innerJoin(user, eq(appUserAssignments.userId, user.id))
      .where(eq(appUserAssignments.appId, app.id))
      .orderBy(desc(appUserAssignments.accessEffect), asc(user.name)),
    database
      .select({
        id: appGroupAssignments.id,
        groupId: groups.id,
        slug: groups.slug,
        name: groups.name,
        groupType: groups.groupType,
        role: appGroupAssignments.role,
        updatedAt: appGroupAssignments.updatedAt,
      })
      .from(appGroupAssignments)
      .innerJoin(groups, eq(appGroupAssignments.groupId, groups.id))
      .where(eq(appGroupAssignments.appId, app.id))
      .orderBy(asc(groups.groupType), asc(groups.name)),
  ]);

  const client = clientRows[0] ?? null;

  return {
    id: app.id,
    slug: app.slug,
    name: app.name,
    description: app.description,
    category: app.category,
    stackLabel: app.stackLabel,
    iconText: app.iconText,
    iconUrl: app.iconUrl,
    accentColor: app.accentColor,
    mode: app.mode,
    audience: app.audience,
    launchUrl: app.launchUrl,
    oauthClientId: app.oauthClientId,
    allowOfflineAccess: app.allowOfflineAccess,
    availableRoles: app.availableRoles,
    defaultRole: app.defaultRole,
    status: app.status,
    sortOrder: app.sortOrder,
    oauth: client
      ? {
          clientId: client.clientId,
          disabled: client.disabled === true,
          redirectUris: client.redirectUris ?? [],
          postLogoutRedirectUris: client.postLogoutRedirectUris ?? [],
          backchannelLogoutUri: client.backchannelLogoutUri ?? null,
          requirePKCE: client.requirePKCE !== false,
          skipConsent: client.skipConsent === true,
          enableEndSession: client.enableEndSession === true,
          tokenEndpointAuthMethod: client.tokenEndpointAuthMethod ?? null,
          applicationType: client.applicationType ?? null,
        }
      : null,
    userAssignments: userAssignRows.map((row) => ({
      id: row.id,
      userId: row.userId,
      name: row.name,
      email: row.email,
      userType: row.userType,
      systemRole: row.systemRole,
      status: row.status,
      accessEffect: row.accessEffect,
      role: row.role,
      updatedAt: row.updatedAt.toISOString(),
    })),
    groupAssignments: groupAssignRows.map((row) => ({
      id: row.id,
      groupId: row.groupId,
      slug: row.slug,
      name: row.name,
      groupType: row.groupType,
      role: row.role,
      updatedAt: row.updatedAt.toISOString(),
    })),
    createdAt: app.createdAt.toISOString(),
    updatedAt: app.updatedAt.toISOString(),
  };
}
