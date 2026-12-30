import crypto from "node:crypto";
import { parseEnvelope, symmetricDecrypt } from "better-auth/crypto";
import { and, desc, eq } from "drizzle-orm";
import { SignJWT, importJWK, type JWK } from "jose";
import { db as defaultDb, type Database } from "@/db";
import {
  jwks,
  oauthAccessToken,
  oauthClient,
  oauthRefreshToken,
  portalApps,
  session,
  sessionAppGrants,
} from "@/db/schema";
import { writeAuditLog as defaultWriteAuditLog } from "@/lib/audit";
import { getEnv } from "@/lib/env";
import type { RequestMeta } from "@/lib/invites/service";

export const BACKCHANNEL_LOGOUT_EVENT_URI =
  "http://schemas.openid.net/event/backchannel-logout";
export const BACKCHANNEL_LOGOUT_TIMEOUT_MS = 5_000;
export const BACKCHANNEL_LOGOUT_TTL_SECONDS = 120;
export const LOGOUT_TOKEN_JWT_TYP = "logout+jwt";

export interface BackchannelDeliveryResult {
  appId: string;
  oauthClientId: string;
  uri: string;
  delivered: boolean;
  status?: number;
  error?: string;
}

export interface LogoutTokenClaims {
  iss: string;
  sub: string;
  aud: string;
  iat: number;
  exp: number;
  jti: string;
  sid?: string;
  events: Record<string, Record<string, never>>;
}

export interface RevocationDeps {
  db?: Database;
  writeAuditLog?: typeof defaultWriteAuditLog;
  fetchImpl?: typeof fetch;
  signLogoutToken?: (payload: LogoutTokenClaims) => Promise<string>;
  issuer?: string;
  now?: () => Date;
  timeoutMs?: number;
}

interface LogoutTarget {
  appId: string;
  oauthClientId: string;
  backchannelLogoutUri: string;
  sessionId?: string;
}

function buildUniqueLogoutTargets(rows: LogoutTarget[]): LogoutTarget[] {
  const byAppAndSession = new Map<string, LogoutTarget>();
  for (const row of rows) {
    const uri = row.backchannelLogoutUri.trim();
    if (!uri) {
      continue;
    }
    const key = `${row.appId}\0${row.sessionId ?? ""}`;
    if (!byAppAndSession.has(key)) {
      byAppAndSession.set(key, {
        ...row,
        backchannelLogoutUri: uri,
      });
    }
  }
  return Array.from(byAppAndSession.values());
}

async function dispatchLogoutTargets(params: {
  targets: LogoutTarget[];
  database: Database;
  userId: string;
  actorUserId: string | null;
  issuer: string;
  now: Date;
  timeoutMs: number;
  reqMeta?: RequestMeta;
  fetchImpl: typeof fetch;
  customSigner?: RevocationDeps["signLogoutToken"];
  writeAuditLog: typeof defaultWriteAuditLog;
}): Promise<BackchannelDeliveryResult[]> {
  if (params.targets.length === 0) {
    return [];
  }

  const signLogoutToken = createLogoutTokenSigner(
    params.database,
    params.now,
    params.customSigner,
  );

  const settled = await Promise.allSettled(
    params.targets.map((target) =>
      deliverLogoutToTarget({
        target,
        userId: params.userId,
        actorUserId: params.actorUserId,
        issuer: params.issuer,
        now: params.now,
        timeoutMs: params.timeoutMs,
        reqMeta: params.reqMeta,
        fetchImpl: params.fetchImpl,
        signLogoutToken,
        writeAuditLog: params.writeAuditLog,
      }),
    ),
  );

  return settled.map((entry, idx) => {
    if (entry.status === "fulfilled") {
      return entry.value;
    }
    const target = params.targets[idx]!;
    return {
      appId: target.appId,
      oauthClientId: target.oauthClientId,
      uri: target.backchannelLogoutUri,
      delivered: false,
      error: sanitizeErrorMessage(entry.reason),
    };
  });
}

interface ResolvedSigningKey {
  kid: string;
  alg: string;
  key: CryptoKey | Uint8Array;
}

function assertSafeBackchannelUrl(rawUrl: string): string {
  const parsed = new URL(rawUrl);
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    throw new Error("backchannel_logout_uri must use http or https");
  }
  if (parsed.username || parsed.password) {
    throw new Error("backchannel_logout_uri must not contain credentials");
  }
  return parsed.toString();
}

function sanitizeErrorMessage(err: unknown): string {
  if (err instanceof Error) {
    if (err.name === "TimeoutError" || err.name === "AbortError") {
      return "timeout";
    }
    return err.message.slice(0, 180) || err.name;
  }
  return "delivery_failed";
}

async function resolveActiveSigningKey(
  database: Database,
  now: Date,
): Promise<ResolvedSigningKey> {
  const rows = await database
    .select({
      id: jwks.id,
      alg: jwks.alg,
      privateKey: jwks.privateKey,
      createdAt: jwks.createdAt,
      expiresAt: jwks.expiresAt,
    })
    .from(jwks)
    .orderBy(desc(jwks.createdAt));

  const active = rows.find(
    (row) => !row.expiresAt || row.expiresAt.getTime() > now.getTime(),
  );
  if (!active) {
    throw new Error("No active JWKS signing key available");
  }

  const parsedOuter = JSON.parse(active.privateKey) as unknown;
  let jwk: JWK;

  if (typeof parsedOuter === "string") {
    const secret = getEnv().BETTER_AUTH_SECRET;
    const envelope = parseEnvelope(parsedOuter);
    const decrypted = envelope
      ? await symmetricDecrypt({
          key: {
            currentVersion: envelope.version,
            keys: new Map([[envelope.version, secret]]),
            legacySecret: secret,
          },
          data: parsedOuter,
        })
      : await symmetricDecrypt({
          key: secret,
          data: parsedOuter,
        });
    jwk = JSON.parse(decrypted) as JWK;
  } else if (
    parsedOuter &&
    typeof parsedOuter === "object" &&
    "kty" in parsedOuter
  ) {
    jwk = parsedOuter as JWK;
  } else {
    throw new Error("Unsupported JWKS private key format");
  }

  const alg = active.alg ?? "EdDSA";
  const key = await importJWK(jwk, alg);
  return { kid: active.id, alg, key };
}

function createLogoutTokenSigner(
  database: Database,
  now: Date,
  customSigner?: RevocationDeps["signLogoutToken"],
): (payload: LogoutTokenClaims) => Promise<string> {
  if (customSigner) {
    return customSigner;
  }

  let cachedKeyPromise: Promise<ResolvedSigningKey> | null = null;
  return async (payload: LogoutTokenClaims) => {
    cachedKeyPromise ??= resolveActiveSigningKey(database, now);
    const { kid, alg, key } = await cachedKeyPromise;
    return new SignJWT(payload as unknown as Record<string, unknown>)
      .setProtectedHeader({ alg, kid, typ: LOGOUT_TOKEN_JWT_TYP })
      .sign(key);
  };
}

async function deliverLogoutToTarget(params: {
  target: LogoutTarget;
  userId: string;
  actorUserId: string | null;
  issuer: string;
  now: Date;
  timeoutMs: number;
  reqMeta?: RequestMeta;
  fetchImpl: typeof fetch;
  signLogoutToken: (payload: LogoutTokenClaims) => Promise<string>;
  writeAuditLog: typeof defaultWriteAuditLog;
}): Promise<BackchannelDeliveryResult> {
  const {
    target,
    userId,
    actorUserId,
    issuer,
    now,
    timeoutMs,
    reqMeta,
    fetchImpl,
    signLogoutToken,
    writeAuditLog,
  } = params;

  const baseAudit = {
    eventType: "oidc.backchannel_logout.sent",
    actorUserId,
    targetUserId: userId,
    appId: target.appId,
    ipAddress: reqMeta?.ipAddress ?? null,
    userAgent: reqMeta?.userAgent ?? null,
  };

  try {
    const safeUri = assertSafeBackchannelUrl(target.backchannelLogoutUri);
    const iat = Math.floor(now.getTime() / 1000);
    const claims: LogoutTokenClaims = {
      iss: issuer,
      sub: userId,
      aud: target.oauthClientId,
      iat,
      exp: iat + BACKCHANNEL_LOGOUT_TTL_SECONDS,
      jti: crypto.randomUUID(),
      ...(target.sessionId ? { sid: target.sessionId } : {}),
      events: { [BACKCHANNEL_LOGOUT_EVENT_URI]: {} },
    };

    const logoutToken = await signLogoutToken(claims);
    const response = await fetchImpl(safeUri, {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
      },
      body: new URLSearchParams({ logout_token: logoutToken }).toString(),
      signal: AbortSignal.timeout(timeoutMs),
    });

    if (!response.ok) {
      const error = `HTTP ${response.status}`;
      await writeAuditLog({
        ...baseAudit,
        outcome: "failed",
        metadata: {
          oauthClientId: target.oauthClientId,
          status: response.status,
          error,
        },
      });
      return {
        appId: target.appId,
        oauthClientId: target.oauthClientId,
        uri: safeUri,
        delivered: false,
        status: response.status,
        error,
      };
    }

    await writeAuditLog({
      ...baseAudit,
      outcome: "success",
      metadata: {
        oauthClientId: target.oauthClientId,
        status: response.status,
      },
    });

    return {
      appId: target.appId,
      oauthClientId: target.oauthClientId,
      uri: safeUri,
      delivered: true,
      status: response.status,
    };
  } catch (err) {
    const error = sanitizeErrorMessage(err);
    await writeAuditLog({
      ...baseAudit,
      outcome: "failed",
      metadata: {
        oauthClientId: target.oauthClientId,
        error,
      },
    });
    return {
      appId: target.appId,
      oauthClientId: target.oauthClientId,
      uri: target.backchannelLogoutUri,
      delivered: false,
      error,
    };
  }
}

export async function revokeUserCompletely(
  input: {
    userId: string;
    actorUserId: string | null;
    reason: string;
    reqMeta?: RequestMeta;
  },
  deps?: RevocationDeps,
): Promise<{
  revokedSessions: number;
  revokedTokens: number;
  logoutDeliveries: BackchannelDeliveryResult[];
}> {
  const database = deps?.db ?? defaultDb;
  const writeAuditLog = deps?.writeAuditLog ?? defaultWriteAuditLog;
  const fetchImpl = deps?.fetchImpl ?? fetch;
  const now = (deps?.now ?? (() => new Date()))();
  const timeoutMs = deps?.timeoutMs ?? BACKCHANNEL_LOGOUT_TIMEOUT_MS;
  const issuer = deps?.issuer ?? getEnv().APP_URL;

  // Snapshot targets BEFORE deleting sessions so ON DELETE CASCADE cannot erase session_app_grants
  const grantRows = await database
    .select({
      appId: sessionAppGrants.appId,
      oauthClientId: sessionAppGrants.oauthClientId,
      sessionId: sessionAppGrants.sessionId,
      backchannelLogoutUri: oauthClient.backchannelLogoutUri,
    })
    .from(sessionAppGrants)
    .leftJoin(
      oauthClient,
      eq(sessionAppGrants.oauthClientId, oauthClient.clientId),
    )
    .where(eq(sessionAppGrants.userId, input.userId));

  const targets = buildUniqueLogoutTargets(
    grantRows
      .filter((row) => Boolean(row.backchannelLogoutUri?.trim()))
      .map((row) => ({
        appId: row.appId,
        oauthClientId: row.oauthClientId,
        backchannelLogoutUri: row.backchannelLogoutUri!.trim(),
        sessionId: row.sessionId,
      })),
  );

  // Commit ALL session and OAuth token deletions BEFORE any external HTTP logout dispatch
  const { revokedSessions, revokedTokens } = await database.transaction(
    async (tx) => {
      const deletedAccess = await tx
        .delete(oauthAccessToken)
        .where(eq(oauthAccessToken.userId, input.userId))
        .returning({ id: oauthAccessToken.id });
      const deletedRefresh = await tx
        .delete(oauthRefreshToken)
        .where(eq(oauthRefreshToken.userId, input.userId))
        .returning({ id: oauthRefreshToken.id });
      await tx
        .delete(sessionAppGrants)
        .where(eq(sessionAppGrants.userId, input.userId))
        .returning({ id: sessionAppGrants.id });
      const deletedSessions = await tx
        .delete(session)
        .where(eq(session.userId, input.userId))
        .returning({ id: session.id });

      return {
        revokedSessions: deletedSessions.length,
        revokedTokens: deletedAccess.length + deletedRefresh.length,
      };
    },
  );

  const logoutDeliveries = await dispatchLogoutTargets({
    targets,
    database,
    userId: input.userId,
    actorUserId: input.actorUserId,
    issuer,
    now,
    timeoutMs,
    reqMeta: input.reqMeta,
    fetchImpl,
    customSigner: deps?.signLogoutToken,
    writeAuditLog,
  });

  const targetAppCount = new Set(targets.map((t) => t.appId)).size;

  await writeAuditLog({
    eventType: "user.revoked_all",
    actorUserId: input.actorUserId,
    targetUserId: input.userId,
    ipAddress: input.reqMeta?.ipAddress ?? null,
    userAgent: input.reqMeta?.userAgent ?? null,
    outcome: "success",
    metadata: {
      reason: input.reason,
      revokedSessions,
      revokedTokens,
      targetAppCount,
      deliveryCount: targets.length,
    },
  });

  return { revokedSessions, revokedTokens, logoutDeliveries };
}

export async function revokeUserAppAccess(
  input: {
    userId: string;
    appId: string;
    actorUserId: string | null;
    reason: string;
    reqMeta?: RequestMeta;
  },
  deps?: RevocationDeps,
): Promise<{
  revokedTokens: number;
  logoutDelivery: BackchannelDeliveryResult | null;
  logoutDeliveries: BackchannelDeliveryResult[];
}> {
  const database = deps?.db ?? defaultDb;
  const writeAuditLog = deps?.writeAuditLog ?? defaultWriteAuditLog;
  const fetchImpl = deps?.fetchImpl ?? fetch;
  const now = (deps?.now ?? (() => new Date()))();
  const timeoutMs = deps?.timeoutMs ?? BACKCHANNEL_LOGOUT_TIMEOUT_MS;
  const issuer = deps?.issuer ?? getEnv().APP_URL;

  const [appRow] = await database
    .select({
      appId: portalApps.id,
      oauthClientId: portalApps.oauthClientId,
      backchannelLogoutUri: oauthClient.backchannelLogoutUri,
    })
    .from(portalApps)
    .leftJoin(oauthClient, eq(portalApps.oauthClientId, oauthClient.clientId))
    .where(eq(portalApps.id, input.appId))
    .limit(1);

  const existingGrants = await database
    .select({ sessionId: sessionAppGrants.sessionId })
    .from(sessionAppGrants)
    .where(
      and(
        eq(sessionAppGrants.userId, input.userId),
        eq(sessionAppGrants.appId, input.appId),
      ),
    );

  const oauthClientId = appRow?.oauthClientId ?? null;

  // Preserve central SSO session: delete ONLY target client OAuth tokens and app grants
  const revokedTokens = await database.transaction(async (tx) => {
    let tokenCount = 0;
    if (oauthClientId) {
      const deletedAccess = await tx
        .delete(oauthAccessToken)
        .where(
          and(
            eq(oauthAccessToken.userId, input.userId),
            eq(oauthAccessToken.clientId, oauthClientId),
          ),
        )
        .returning({ id: oauthAccessToken.id });
      const deletedRefresh = await tx
        .delete(oauthRefreshToken)
        .where(
          and(
            eq(oauthRefreshToken.userId, input.userId),
            eq(oauthRefreshToken.clientId, oauthClientId),
          ),
        )
        .returning({ id: oauthRefreshToken.id });
      tokenCount = deletedAccess.length + deletedRefresh.length;
    }

    await tx
      .delete(sessionAppGrants)
      .where(
        and(
          eq(sessionAppGrants.userId, input.userId),
          eq(sessionAppGrants.appId, input.appId),
        ),
      )
      .returning({ id: sessionAppGrants.id });

    return tokenCount;
  });

  const logoutUri = appRow?.backchannelLogoutUri?.trim();
  const targets: LogoutTarget[] =
    oauthClientId && logoutUri
      ? existingGrants.length > 0
        ? buildUniqueLogoutTargets(
            existingGrants.map((grant) => ({
              appId: input.appId,
              oauthClientId,
              backchannelLogoutUri: logoutUri,
              sessionId: grant.sessionId,
            })),
          )
        : [
            {
              appId: input.appId,
              oauthClientId,
              backchannelLogoutUri: logoutUri,
            },
          ]
      : [];

  const logoutDeliveries = await dispatchLogoutTargets({
    targets,
    database,
    userId: input.userId,
    actorUserId: input.actorUserId,
    issuer,
    now,
    timeoutMs,
    reqMeta: input.reqMeta,
    fetchImpl,
    customSigner: deps?.signLogoutToken,
    writeAuditLog,
  });

  const logoutDelivery = logoutDeliveries[0] ?? null;

  await writeAuditLog({
    eventType: "user.app_access.revoked",
    actorUserId: input.actorUserId,
    targetUserId: input.userId,
    appId: input.appId,
    ipAddress: input.reqMeta?.ipAddress ?? null,
    userAgent: input.reqMeta?.userAgent ?? null,
    outcome: "success",
    metadata: {
      reason: input.reason,
      revokedTokens,
      oauthClientId,
      deliveryCount: logoutDeliveries.length,
    },
  });

  return { revokedTokens, logoutDelivery, logoutDeliveries };
}
