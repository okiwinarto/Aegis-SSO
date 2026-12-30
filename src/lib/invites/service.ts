import crypto from "node:crypto";
import { hashPassword as betterAuthHashPassword } from "better-auth/crypto";
import { and, eq, gt, inArray, isNull, sql } from "drizzle-orm";
import { z } from "zod";
import { db as defaultDb, type Database } from "@/db";
import {
  account,
  appUserAssignments,
  groupMembers,
  groups,
  portalApps,
  user,
  userInvites,
  type PresetAppRole,
  type SystemRole,
  type UserType,
} from "@/db/schema";
import {
  assertAdminMutationPrivilege,
  assertAudienceConstraint,
} from "@/lib/access/policy";
import { writeAuditLog as defaultWriteAuditLog } from "@/lib/audit";
import { getEnv } from "@/lib/env";

export const MIN_PASSWORD_LENGTH = 12;
export const MAX_PASSWORD_LENGTH = 128;
export const INVITE_TTL_HOURS = 72;
const INVITE_TOKEN_BYTES = 32;
const MAX_NAME_LENGTH = 120;

export type InviteErrorStatus = 400 | 404 | 409 | 410;

export class InviteError extends Error {
  readonly code: string;
  readonly status: InviteErrorStatus;

  constructor(message: string, status: InviteErrorStatus, code: string) {
    super(message);
    this.name = "InviteError";
    this.status = status;
    this.code = code;
  }
}

export interface RequestMeta {
  ipAddress?: string | null;
  userAgent?: string | null;
}

export interface AdminActor {
  userId: string;
  systemRole: SystemRole;
  name?: string | null;
}

export interface CreateInviteInput {
  email: string;
  name: string;
  userType: UserType;
  systemRole?: SystemRole;
  presetGroupIds?: string[];
  presetAppRoles?: PresetAppRole[];
}

export interface CreateInviteResult {
  inviteId: string;
  rawToken: string;
  inviteUrl: string;
  expiresAt: Date;
}

export interface InvitePreview {
  inviteId: string;
  email: string;
  name: string;
  userType: UserType;
  systemRole: SystemRole;
  expiresAt: Date;
}

export interface AcceptInviteInput {
  name: string;
  password: string;
}

export interface AcceptInviteResult {
  userId: string;
  email: string;
}

export interface InviteServiceDeps {
  db?: Database;
  writeAuditLog?: typeof defaultWriteAuditLog;
  hashPassword?: (password: string) => Promise<string>;
  now?: () => Date;
}

const emailSchema = z.email();

export function normalizeEmail(email: string): string {
  return email.trim().toLowerCase();
}

export function hashInviteToken(rawToken: string): string {
  return crypto.createHash("sha256").update(rawToken, "utf8").digest("hex");
}

function getPgErrorInfo(err: unknown): { code?: string; constraint?: string } {
  if (!err || typeof err !== "object") {
    return {};
  }
  const top = err as { code?: unknown; constraint?: unknown; cause?: unknown };
  const cause =
    top.cause && typeof top.cause === "object"
      ? (top.cause as { code?: unknown; constraint?: unknown })
      : undefined;

  const code =
    typeof top.code === "string"
      ? top.code
      : typeof cause?.code === "string"
        ? cause.code
        : undefined;
  const constraint =
    typeof top.constraint === "string"
      ? top.constraint
      : typeof cause?.constraint === "string"
        ? cause.constraint
        : undefined;

  return { code, constraint };
}

function validateAndNormalizeName(rawName: string): string {
  const trimmed = rawName.trim();
  if (trimmed.length === 0 || trimmed.length > MAX_NAME_LENGTH) {
    throw new InviteError(
      `Name must be between 1 and ${MAX_NAME_LENGTH} characters.`,
      400,
      "INVALID_NAME",
    );
  }
  return trimmed;
}

export async function createInvite(
  input: CreateInviteInput,
  actor: AdminActor,
  reqMeta?: RequestMeta,
  deps?: InviteServiceDeps,
): Promise<CreateInviteResult> {
  const database = deps?.db ?? defaultDb;
  const auditLog = deps?.writeAuditLog ?? defaultWriteAuditLog;
  const now = (deps?.now ?? (() => new Date()))();

  const normalizedEmail = normalizeEmail(input.email);
  if (!emailSchema.safeParse(normalizedEmail).success) {
    throw new InviteError("A valid email address is required.", 400, "INVALID_EMAIL");
  }
  const normalizedName = validateAndNormalizeName(input.name);
  const systemRole: SystemRole = input.systemRole ?? "user";

  assertAdminMutationPrivilege({
    actorUserId: actor.userId,
    actorSystemRole: actor.systemRole,
    action: "create_user",
    targetNewSystemRole: systemRole,
  });

  assertAudienceConstraint({
    userType: input.userType,
    systemRole,
  });

  const presetGroupIds = [...new Set(input.presetGroupIds ?? [])];
  const presetAppRoles = input.presetAppRoles ?? [];
  const seenAppIds = new Set<string>();
  for (const entry of presetAppRoles) {
    if (seenAppIds.has(entry.appId)) {
      throw new InviteError(
        "Duplicate appId entries are not allowed in presetAppRoles.",
        400,
        "DUPLICATE_PRESET_APP",
      );
    }
    seenAppIds.add(entry.appId);
  }

  if (presetGroupIds.length > 0) {
    const groupRows = await database
      .select({
        id: groups.id,
        groupType: groups.groupType,
      })
      .from(groups)
      .where(inArray(groups.id, presetGroupIds));

    if (groupRows.length !== presetGroupIds.length) {
      throw new InviteError(
        "One or more preset groups do not exist.",
        400,
        "GROUP_NOT_FOUND",
      );
    }

    for (const groupRow of groupRows) {
      assertAudienceConstraint({
        userType: input.userType,
        groupType: groupRow.groupType,
      });
    }
  }

  if (presetAppRoles.length > 0) {
    const appIds = presetAppRoles.map((entry) => entry.appId);
    const appRows = await database
      .select({
        id: portalApps.id,
        audience: portalApps.audience,
        status: portalApps.status,
        availableRoles: portalApps.availableRoles,
      })
      .from(portalApps)
      .where(inArray(portalApps.id, appIds));

    const appById = new Map(appRows.map((row) => [row.id, row]));
    for (const entry of presetAppRoles) {
      const appRow = appById.get(entry.appId);
      if (!appRow) {
        throw new InviteError(
          "One or more preset applications do not exist.",
          400,
          "APP_NOT_FOUND",
        );
      }
      if (appRow.status === "archived") {
        throw new InviteError(
          "Archived applications cannot be assigned on invite.",
          400,
          "APP_ARCHIVED",
        );
      }
      assertAudienceConstraint({
        userType: input.userType,
        appAudience: appRow.audience,
      });
      if (!appRow.availableRoles.includes(entry.role)) {
        throw new InviteError(
          "Requested role is not valid for the selected application.",
          400,
          "INVALID_APP_ROLE",
        );
      }
    }
  }

  const appUrl = getEnv().APP_URL;
  const rawToken = crypto.randomBytes(INVITE_TOKEN_BYTES).toString("base64url");
  const tokenHash = hashInviteToken(rawToken);
  const inviteId = crypto.randomUUID();
  const expiresAt = new Date(now.getTime() + INVITE_TTL_HOURS * 60 * 60 * 1000);

  try {
    await database.transaction(async (tx) => {
      if (typeof tx.execute === "function") {
        await tx.execute(
          sql`select pg_advisory_xact_lock(hashtext(${`user_invite:${normalizedEmail}`}))`,
        );
      }

      const [existingUser] = await tx
        .select({ id: user.id })
        .from(user)
        .where(sql`lower(trim(${user.email})) = ${normalizedEmail}`)
        .limit(1);

      if (existingUser) {
        throw new InviteError(
          "A user with this email already exists.",
          409,
          "USER_ALREADY_EXISTS",
        );
      }

      const [existingInvite] = await tx
        .select({ id: userInvites.id })
        .from(userInvites)
        .where(
          and(
            sql`lower(trim(${userInvites.email})) = ${normalizedEmail}`,
            isNull(userInvites.acceptedAt),
            isNull(userInvites.revokedAt),
            gt(userInvites.expiresAt, now),
          ),
        )
        .limit(1);

      if (existingInvite) {
        throw new InviteError(
          "An active pending invite already exists for this email.",
          409,
          "INVITE_ALREADY_EXISTS",
        );
      }

      await tx.insert(userInvites).values({
        id: inviteId,
        email: normalizedEmail,
        name: normalizedName,
        userType: input.userType,
        systemRole,
        tokenHash,
        presetGroupIds,
        presetAppRoles,
        invitedBy: actor.userId,
        expiresAt,
      });
    });
  } catch (err) {
    const { code, constraint } = getPgErrorInfo(err);
    if (code === "23505") {
      if (constraint === "user_invites_token_hash_unique") {
        throw new InviteError(
          "Invite token collision occurred. Please retry.",
          409,
          "INVITE_TOKEN_COLLISION",
        );
      }
      if (constraint === "user_invites_pkey") {
        throw new InviteError(
          "Invite identifier collision occurred. Please retry.",
          409,
          "INVITE_ID_COLLISION",
        );
      }
      if (constraint && constraint.includes("email")) {
        throw new InviteError(
          "An active pending invite already exists for this email.",
          409,
          "INVITE_ALREADY_EXISTS",
        );
      }
    }
    throw err;
  }

  const inviteUrl = `${appUrl}/accept-invite?token=${encodeURIComponent(rawToken)}`;

  await auditLog({
    eventType: "invite.created",
    actorUserId: actor.userId,
    ipAddress: reqMeta?.ipAddress ?? null,
    userAgent: reqMeta?.userAgent ?? null,
    outcome: "success",
    metadata: {
      inviteId,
      email: normalizedEmail,
      userType: input.userType,
      systemRole,
      presetGroupCount: presetGroupIds.length,
      presetAppCount: presetAppRoles.length,
      expiresAt: expiresAt.toISOString(),
    },
  });

  return {
    inviteId,
    rawToken,
    inviteUrl,
    expiresAt,
  };
}

export async function verifyInviteToken(
  rawToken: string,
  deps?: InviteServiceDeps,
): Promise<InvitePreview | null> {
  const trimmedToken = typeof rawToken === "string" ? rawToken.trim() : "";
  if (!trimmedToken) {
    return null;
  }

  const database = deps?.db ?? defaultDb;
  const now = (deps?.now ?? (() => new Date()))();
  const tokenHash = hashInviteToken(trimmedToken);

  const [row] = await database
    .select({
      id: userInvites.id,
      email: userInvites.email,
      name: userInvites.name,
      userType: userInvites.userType,
      systemRole: userInvites.systemRole,
      expiresAt: userInvites.expiresAt,
    })
    .from(userInvites)
    .where(
      and(
        eq(userInvites.tokenHash, tokenHash),
        isNull(userInvites.acceptedAt),
        isNull(userInvites.revokedAt),
        gt(userInvites.expiresAt, now),
      ),
    )
    .limit(1);

  if (!row) {
    return null;
  }

  return {
    inviteId: row.id,
    email: normalizeEmail(row.email),
    name: row.name,
    userType: row.userType,
    systemRole: row.systemRole,
    expiresAt: row.expiresAt,
  };
}

export async function acceptInvite(
  rawToken: string,
  input: AcceptInviteInput,
  reqMeta?: RequestMeta,
  deps?: InviteServiceDeps,
): Promise<AcceptInviteResult> {
  if (
    typeof input.password !== "string" ||
    input.password.length < MIN_PASSWORD_LENGTH
  ) {
    throw new InviteError(
      `Password must be at least ${MIN_PASSWORD_LENGTH} characters long.`,
      400,
      "WEAK_PASSWORD",
    );
  }

  if (input.password.length > MAX_PASSWORD_LENGTH) {
    throw new InviteError(
      `Password must be at most ${MAX_PASSWORD_LENGTH} characters long.`,
      400,
      "PASSWORD_TOO_LONG",
    );
  }

  const trimmedName = validateAndNormalizeName(input.name);
  const trimmedToken = typeof rawToken === "string" ? rawToken.trim() : "";
  if (!trimmedToken) {
    throw new InviteError("Invite token not found.", 404, "INVITE_NOT_FOUND");
  }

  const database = deps?.db ?? defaultDb;
  const auditLog = deps?.writeAuditLog ?? defaultWriteAuditLog;
  const hashPassword = deps?.hashPassword ?? betterAuthHashPassword;
  const now = (deps?.now ?? (() => new Date()))();
  const tokenHash = hashInviteToken(trimmedToken);

  let committed: {
    userId: string;
    email: string;
    inviteId: string;
    userType: UserType;
    systemRole: SystemRole;
  };

  try {
    committed = await database.transaction(async (tx) => {
      const [invite] = await tx
        .update(userInvites)
        .set({ acceptedAt: now })
        .where(
          and(
            eq(userInvites.tokenHash, tokenHash),
            isNull(userInvites.acceptedAt),
            isNull(userInvites.revokedAt),
            gt(userInvites.expiresAt, now),
          ),
        )
        .returning();

      if (!invite) {
        const [existing] = await tx
          .select({
            id: userInvites.id,
            acceptedAt: userInvites.acceptedAt,
            revokedAt: userInvites.revokedAt,
            expiresAt: userInvites.expiresAt,
          })
          .from(userInvites)
          .where(eq(userInvites.tokenHash, tokenHash))
          .limit(1);

        if (!existing) {
          throw new InviteError("Invite not found.", 404, "INVITE_NOT_FOUND");
        }
        if (existing.acceptedAt) {
          throw new InviteError(
            "Invite has already been used.",
            409,
            "INVITE_ALREADY_ACCEPTED",
          );
        }
        if (existing.revokedAt) {
          throw new InviteError(
            "Invite has been revoked.",
            410,
            "INVITE_REVOKED",
          );
        }
        throw new InviteError("Invite has expired.", 410, "INVITE_EXPIRED");
      }

      const normalizedEmail = normalizeEmail(invite.email);

      assertAudienceConstraint({
        userType: invite.userType,
        systemRole: invite.systemRole,
      });

      const [existingUser] = await tx
        .select({ id: user.id })
        .from(user)
        .where(sql`lower(trim(${user.email})) = ${normalizedEmail}`)
        .limit(1);

      if (existingUser) {
        throw new InviteError(
          "A user with this email already exists.",
          409,
          "USER_ALREADY_EXISTS",
        );
      }

      const presetGroupIds = [...new Set(invite.presetGroupIds)];
      let verifiedGroupIds: string[] = [];
      if (presetGroupIds.length > 0) {
        const groupRows = await tx
          .select({
            id: groups.id,
            groupType: groups.groupType,
          })
          .from(groups)
          .where(inArray(groups.id, presetGroupIds));

        for (const groupRow of groupRows) {
          assertAudienceConstraint({
            userType: invite.userType,
            groupType: groupRow.groupType,
          });
        }
        verifiedGroupIds = groupRows.map((row) => row.id);
      }

      const verifiedAppRoles: PresetAppRole[] = [];
      if (invite.presetAppRoles.length > 0) {
        const appIds = [...new Set(invite.presetAppRoles.map((entry) => entry.appId))];
        const appRows = await tx
          .select({
            id: portalApps.id,
            audience: portalApps.audience,
            status: portalApps.status,
            availableRoles: portalApps.availableRoles,
          })
          .from(portalApps)
          .where(inArray(portalApps.id, appIds));

        const appById = new Map(appRows.map((row) => [row.id, row]));
        for (const entry of invite.presetAppRoles) {
          const appRow = appById.get(entry.appId);
          if (!appRow || appRow.status === "archived") {
            continue;
          }
          assertAudienceConstraint({
            userType: invite.userType,
            appAudience: appRow.audience,
          });
          if (appRow.availableRoles.includes(entry.role)) {
            verifiedAppRoles.push(entry);
          }
        }
      }

      // Hash only after atomic invite consumption and policy checks succeed
      const passwordHash = await hashPassword(input.password);
      const userId = crypto.randomUUID();

      await tx.insert(user).values({
        id: userId,
        name: trimmedName,
        email: normalizedEmail,
        emailVerified: true,
        userType: invite.userType,
        systemRole: invite.systemRole,
        status: "active",
        twoFactorEnabled: false,
      });

      await tx.insert(account).values({
        id: crypto.randomUUID(),
        accountId: userId,
        providerId: "credential",
        userId,
        password: passwordHash,
      });

      if (verifiedGroupIds.length > 0) {
        await tx
          .insert(groupMembers)
          .values(
            verifiedGroupIds.map((groupId) => ({
              groupId,
              userId,
              addedBy: invite.invitedBy,
            })),
          )
          .onConflictDoNothing();
      }

      if (verifiedAppRoles.length > 0) {
        await tx
          .insert(appUserAssignments)
          .values(
            verifiedAppRoles.map((entry) => ({
              id: crypto.randomUUID(),
              appId: entry.appId,
              userId,
              accessEffect: "allow" as const,
              role: entry.role,
              assignedBy: invite.invitedBy,
            })),
          )
          .onConflictDoNothing();
      }

      return {
        userId,
        email: normalizedEmail,
        inviteId: invite.id,
        userType: invite.userType,
        systemRole: invite.systemRole,
      };
    });
  } catch (err) {
    if (getPgErrorInfo(err).code === "23505") {
      throw new InviteError(
        "A user with this email already exists.",
        409,
        "USER_ALREADY_EXISTS",
      );
    }
    throw err;
  }

  await auditLog({
    eventType: "invite.accepted",
    actorUserId: committed.userId,
    targetUserId: committed.userId,
    ipAddress: reqMeta?.ipAddress ?? null,
    userAgent: reqMeta?.userAgent ?? null,
    outcome: "success",
    metadata: {
      inviteId: committed.inviteId,
      email: committed.email,
      userType: committed.userType,
      systemRole: committed.systemRole,
    },
  });

  return {
    userId: committed.userId,
    email: committed.email,
  };
}
