import { and, asc, desc, eq, gt, gte, inArray, lte, ne, or, sql } from "drizzle-orm";
import { alias } from "drizzle-orm/pg-core";
import { db } from "@/db";
import {
  appGroupAssignments,
  appUserAssignments,
  auditLogs,
  groupMembers,
  groups,
  portalApps,
  session,
  user,
  userInvites,
  type AppAudience,
  type AppMode,
  type AppStatus,
  type AuditOutcome,
  type GroupType,
  type PresetAppRole,
  type SystemRole,
  type UserStatus,
  type UserType,
} from "@/db/schema";
import {
  resolveEffectiveAppAccess,
  type AccessResolutionResult,
} from "@/lib/access/policy";
import { escapeLikePattern } from "@/lib/auth/admin-guard";
import { getEnv } from "@/lib/env";

export interface AdminUserListItem {
  id: string;
  name: string;
  email: string;
  userType: UserType;
  systemRole: SystemRole;
  status: UserStatus;
  twoFactorEnabled: boolean;
  createdAt: string;
  updatedAt: string;
  groupCount: number;
  appAssignmentCount: number;
  activeSessionCount: number;
  lastActiveAt: string | null;
}

export interface AdminInviteListItem {
  id: string;
  email: string;
  name: string;
  userType: UserType;
  systemRole: SystemRole;
  presetGroupIds: string[];
  presetAppRoles: PresetAppRole[];
  invitedBy: string | null;
  expiresAt: string;
  acceptedAt: string | null;
  revokedAt: string | null;
  createdAt: string;
  status: "pending" | "accepted" | "expired" | "revoked";
}

export interface AdminUserGroupItem {
  id: string;
  slug: string;
  name: string;
  groupType: GroupType;
  createdAt: string;
}

export interface AdminEffectiveAppItem {
  appId: string;
  slug: string;
  name: string;
  category: string;
  mode: AppMode;
  audience: AppAudience;
  status: AppStatus;
  availableRoles: string[];
  defaultRole: string;
  directAssignment: {
    accessEffect: "allow" | "deny";
    role: string | null;
  } | null;
  groupRoles: Array<{
    groupId: string;
    groupName: string;
    role: string;
  }>;
  effective: AccessResolutionResult;
}

export interface AdminUserDetailPayload {
  user: {
    id: string;
    name: string;
    email: string;
    userType: UserType;
    systemRole: SystemRole;
    status: UserStatus;
    twoFactorEnabled: boolean;
    createdAt: string;
    updatedAt: string;
  };
  groups: AdminUserGroupItem[];
  activeSessionCount: number;
  effectiveApps: AdminEffectiveAppItem[];
}

export interface AdminGroupListItem {
  id: string;
  slug: string;
  name: string;
  description: string | null;
  groupType: GroupType;
  createdAt: string;
  updatedAt: string;
  memberCount: number;
  members: Array<{
    userId: string;
    name: string;
    email: string;
    userType: UserType;
    systemRole: SystemRole;
    status: UserStatus;
  }>;
  assignedApps: Array<{
    appId: string;
    slug: string;
    name: string;
    audience: AppAudience;
    status: AppStatus;
    role: string;
    availableRoles: string[];
  }>;
}

export interface AdminAppOption {
  id: string;
  slug: string;
  name: string;
  category: string;
  audience: AppAudience;
  status: AppStatus;
  availableRoles: string[];
  defaultRole: string;
}

export async function listAdminUsers(filters?: {
  userType?: UserType;
  status?: UserStatus;
  q?: string;
}): Promise<AdminUserListItem[]> {
  const conditions = [];
  if (filters?.userType) {
    conditions.push(eq(user.userType, filters.userType));
  }
  if (filters?.status) {
    conditions.push(eq(user.status, filters.status));
  }
  const trimmedQ = filters?.q?.trim();
  if (trimmedQ) {
    const pattern = `%${escapeLikePattern(trimmedQ)}%`;
    conditions.push(
      or(
        sql`${user.name} ILIKE ${pattern} ESCAPE '\\'`,
        sql`${user.email} ILIKE ${pattern} ESCAPE '\\'`,
      ),
    );
  }

  const userRows = await db
    .select({
      id: user.id,
      name: user.name,
      email: user.email,
      userType: user.userType,
      systemRole: user.systemRole,
      status: user.status,
      twoFactorEnabled: user.twoFactorEnabled,
      createdAt: user.createdAt,
      updatedAt: user.updatedAt,
    })
    .from(user)
    .where(conditions.length > 0 ? and(...conditions) : undefined)
    .orderBy(asc(user.name), asc(user.email))
    .limit(500);

  if (userRows.length === 0) {
    return [];
  }

  const userIds = userRows.map((row) => row.id);
  const now = new Date();
  const maxAgeCutoff = new Date(
    now.getTime() - getEnv().SESSION_MAX_AGE_SECONDS * 1000,
  );

  const [memberRows, assignmentRows, sessionRows] = await Promise.all([
    db
      .select({ userId: groupMembers.userId })
      .from(groupMembers)
      .where(inArray(groupMembers.userId, userIds)),
    db
      .select({
        userId: appUserAssignments.userId,
        accessEffect: appUserAssignments.accessEffect,
      })
      .from(appUserAssignments)
      .where(inArray(appUserAssignments.userId, userIds)),
    db
      .select({
        userId: session.userId,
        updatedAt: session.updatedAt,
      })
      .from(session)
      .where(
        and(
          inArray(session.userId, userIds),
          gt(session.expiresAt, now),
          gt(session.createdAt, maxAgeCutoff),
        ),
      ),
  ]);

  const groupCountMap = new Map<string, number>();
  for (const row of memberRows) {
    groupCountMap.set(row.userId, (groupCountMap.get(row.userId) ?? 0) + 1);
  }

  const appCountMap = new Map<string, number>();
  for (const row of assignmentRows) {
    if (row.accessEffect === "allow") {
      appCountMap.set(row.userId, (appCountMap.get(row.userId) ?? 0) + 1);
    }
  }

  const sessionCountMap = new Map<string, number>();
  const lastActiveMap = new Map<string, Date>();
  for (const row of sessionRows) {
    sessionCountMap.set(row.userId, (sessionCountMap.get(row.userId) ?? 0) + 1);
    const prev = lastActiveMap.get(row.userId);
    if (!prev || row.updatedAt.getTime() > prev.getTime()) {
      lastActiveMap.set(row.userId, row.updatedAt);
    }
  }

  return userRows.map((row) => ({
    id: row.id,
    name: row.name,
    email: row.email,
    userType: row.userType,
    systemRole: row.systemRole,
    status: row.status,
    twoFactorEnabled: row.twoFactorEnabled === true,
    createdAt: row.createdAt.toISOString(),
    updatedAt: row.updatedAt.toISOString(),
    groupCount: groupCountMap.get(row.id) ?? 0,
    appAssignmentCount: appCountMap.get(row.id) ?? 0,
    activeSessionCount: sessionCountMap.get(row.id) ?? 0,
    lastActiveAt: lastActiveMap.get(row.id)?.toISOString() ?? null,
  }));
}

export async function listAdminInvites(): Promise<AdminInviteListItem[]> {
  const rows = await db
    .select({
      id: userInvites.id,
      email: userInvites.email,
      name: userInvites.name,
      userType: userInvites.userType,
      systemRole: userInvites.systemRole,
      presetGroupIds: userInvites.presetGroupIds,
      presetAppRoles: userInvites.presetAppRoles,
      invitedBy: userInvites.invitedBy,
      expiresAt: userInvites.expiresAt,
      acceptedAt: userInvites.acceptedAt,
      revokedAt: userInvites.revokedAt,
      createdAt: userInvites.createdAt,
    })
    .from(userInvites)
    .orderBy(desc(userInvites.createdAt))
    .limit(200);

  const nowMs = Date.now();
  return rows.map((row) => {
    let status: AdminInviteListItem["status"] = "pending";
    if (row.acceptedAt) {
      status = "accepted";
    } else if (row.revokedAt) {
      status = "revoked";
    } else if (row.expiresAt.getTime() <= nowMs) {
      status = "expired";
    }

    return {
      id: row.id,
      email: row.email,
      name: row.name,
      userType: row.userType,
      systemRole: row.systemRole,
      presetGroupIds: row.presetGroupIds,
      presetAppRoles: row.presetAppRoles,
      invitedBy: row.invitedBy,
      expiresAt: row.expiresAt.toISOString(),
      acceptedAt: row.acceptedAt ? row.acceptedAt.toISOString() : null,
      revokedAt: row.revokedAt ? row.revokedAt.toISOString() : null,
      createdAt: row.createdAt.toISOString(),
      status,
    };
  });
}

export async function getAdminUserDetail(
  userId: string,
): Promise<AdminUserDetailPayload | null> {
  const [target] = await db
    .select({
      id: user.id,
      name: user.name,
      email: user.email,
      userType: user.userType,
      systemRole: user.systemRole,
      status: user.status,
      twoFactorEnabled: user.twoFactorEnabled,
      createdAt: user.createdAt,
      updatedAt: user.updatedAt,
    })
    .from(user)
    .where(eq(user.id, userId))
    .limit(1);

  if (!target) {
    return null;
  }

  const now = new Date();
  const maxAgeCutoff = new Date(
    now.getTime() - getEnv().SESSION_MAX_AGE_SECONDS * 1000,
  );

  const [memberGroups, sessionRows, apps, directRows] = await Promise.all([
    db
      .select({
        id: groups.id,
        slug: groups.slug,
        name: groups.name,
        groupType: groups.groupType,
        createdAt: groupMembers.createdAt,
      })
      .from(groupMembers)
      .innerJoin(groups, eq(groupMembers.groupId, groups.id))
      .where(eq(groupMembers.userId, target.id))
      .orderBy(asc(groups.groupType), asc(groups.name)),
    db
      .select({ id: session.id })
      .from(session)
      .where(
        and(
          eq(session.userId, target.id),
          gt(session.expiresAt, now),
          gt(session.createdAt, maxAgeCutoff),
        ),
      ),
    db
      .select({
        id: portalApps.id,
        slug: portalApps.slug,
        name: portalApps.name,
        category: portalApps.category,
        mode: portalApps.mode,
        audience: portalApps.audience,
        status: portalApps.status,
        availableRoles: portalApps.availableRoles,
        defaultRole: portalApps.defaultRole,
      })
      .from(portalApps)
      .where(ne(portalApps.status, "archived"))
      .orderBy(asc(portalApps.sortOrder), asc(portalApps.name)),
    db
      .select({
        appId: appUserAssignments.appId,
        accessEffect: appUserAssignments.accessEffect,
        role: appUserAssignments.role,
      })
      .from(appUserAssignments)
      .where(eq(appUserAssignments.userId, target.id)),
  ]);

  const groupIds = memberGroups.map((g) => g.id);
  const groupNameById = new Map(memberGroups.map((g) => [g.id, g.name]));
  const groupTypeById = new Map(memberGroups.map((g) => [g.id, g.groupType]));

  const groupAssignRows =
    groupIds.length > 0
      ? await db
          .select({
            appId: appGroupAssignments.appId,
            groupId: appGroupAssignments.groupId,
            role: appGroupAssignments.role,
          })
          .from(appGroupAssignments)
          .where(inArray(appGroupAssignments.groupId, groupIds))
      : [];

  const directByApp = new Map(directRows.map((row) => [row.appId, row]));
  const groupRolesByApp = new Map<
    string,
    Array<{ groupId: string; groupName: string; role: string; groupType: GroupType }>
  >();

  for (const row of groupAssignRows) {
    const bucket = groupRolesByApp.get(row.appId) ?? [];
    bucket.push({
      groupId: row.groupId,
      groupName: groupNameById.get(row.groupId) ?? row.groupId,
      role: row.role,
      groupType: groupTypeById.get(row.groupId) ?? "internal",
    });
    groupRolesByApp.set(row.appId, bucket);
  }

  const effectiveApps: AdminEffectiveAppItem[] = apps.map((app) => {
    const directRow = directByApp.get(app.id) ?? null;
    const rawGroupRoles = groupRolesByApp.get(app.id) ?? [];
    const eligibleGroupRoles =
      target.userType === "external"
        ? rawGroupRoles.filter((item) => item.groupType === "external")
        : rawGroupRoles;

    const effective = resolveEffectiveAppAccess({
      user: {
        userType: target.userType,
        systemRole: target.systemRole,
        status: target.status,
      },
      app,
      directAssignment: directRow
        ? { accessEffect: directRow.accessEffect, role: directRow.role }
        : null,
      groupAssignments: eligibleGroupRoles.map((item) => ({ role: item.role })),
    });

    return {
      appId: app.id,
      slug: app.slug,
      name: app.name,
      category: app.category,
      mode: app.mode,
      audience: app.audience,
      status: app.status,
      availableRoles: app.availableRoles,
      defaultRole: app.defaultRole,
      directAssignment: directRow
        ? { accessEffect: directRow.accessEffect, role: directRow.role }
        : null,
      groupRoles: rawGroupRoles.map((item) => ({
        groupId: item.groupId,
        groupName: item.groupName,
        role: item.role,
      })),
      effective,
    };
  });

  return {
    user: {
      id: target.id,
      name: target.name,
      email: target.email,
      userType: target.userType,
      systemRole: target.systemRole,
      status: target.status,
      twoFactorEnabled: target.twoFactorEnabled === true,
      createdAt: target.createdAt.toISOString(),
      updatedAt: target.updatedAt.toISOString(),
    },
    groups: memberGroups.map((g) => ({
      id: g.id,
      slug: g.slug,
      name: g.name,
      groupType: g.groupType,
      createdAt: g.createdAt.toISOString(),
    })),
    activeSessionCount: sessionRows.length,
    effectiveApps,
  };
}

export async function listAdminGroups(): Promise<AdminGroupListItem[]> {
  const groupRows = await db
    .select({
      id: groups.id,
      slug: groups.slug,
      name: groups.name,
      description: groups.description,
      groupType: groups.groupType,
      createdAt: groups.createdAt,
      updatedAt: groups.updatedAt,
    })
    .from(groups)
    .orderBy(asc(groups.groupType), asc(groups.name));

  if (groupRows.length === 0) {
    return [];
  }

  const groupIds = groupRows.map((g) => g.id);

  const [memberRows, assignedAppRows] = await Promise.all([
    db
      .select({
        groupId: groupMembers.groupId,
        userId: user.id,
        name: user.name,
        email: user.email,
        userType: user.userType,
        systemRole: user.systemRole,
        status: user.status,
      })
      .from(groupMembers)
      .innerJoin(user, eq(groupMembers.userId, user.id))
      .where(inArray(groupMembers.groupId, groupIds))
      .orderBy(asc(user.name), asc(user.email)),
    db
      .select({
        groupId: appGroupAssignments.groupId,
        appId: portalApps.id,
        slug: portalApps.slug,
        name: portalApps.name,
        audience: portalApps.audience,
        status: portalApps.status,
        role: appGroupAssignments.role,
        availableRoles: portalApps.availableRoles,
      })
      .from(appGroupAssignments)
      .innerJoin(portalApps, eq(appGroupAssignments.appId, portalApps.id))
      .where(
        and(
          inArray(appGroupAssignments.groupId, groupIds),
          ne(portalApps.status, "archived"),
        ),
      )
      .orderBy(asc(portalApps.sortOrder), asc(portalApps.name)),
  ]);

  const membersByGroup = new Map<string, AdminGroupListItem["members"]>();
  for (const row of memberRows) {
    const bucket = membersByGroup.get(row.groupId) ?? [];
    bucket.push({
      userId: row.userId,
      name: row.name,
      email: row.email,
      userType: row.userType,
      systemRole: row.systemRole,
      status: row.status,
    });
    membersByGroup.set(row.groupId, bucket);
  }

  const appsByGroup = new Map<string, AdminGroupListItem["assignedApps"]>();
  for (const row of assignedAppRows) {
    const bucket = appsByGroup.get(row.groupId) ?? [];
    bucket.push({
      appId: row.appId,
      slug: row.slug,
      name: row.name,
      audience: row.audience,
      status: row.status,
      role: row.role,
      availableRoles: row.availableRoles,
    });
    appsByGroup.set(row.groupId, bucket);
  }

  return groupRows.map((g) => {
    const members = membersByGroup.get(g.id) ?? [];
    return {
      id: g.id,
      slug: g.slug,
      name: g.name,
      description: g.description,
      groupType: g.groupType,
      createdAt: g.createdAt.toISOString(),
      updatedAt: g.updatedAt.toISOString(),
      memberCount: members.length,
      members,
      assignedApps: appsByGroup.get(g.id) ?? [],
    };
  });
}

export async function listActiveAppOptions(): Promise<AdminAppOption[]> {
  return db
    .select({
      id: portalApps.id,
      slug: portalApps.slug,
      name: portalApps.name,
      category: portalApps.category,
      audience: portalApps.audience,
      status: portalApps.status,
      availableRoles: portalApps.availableRoles,
      defaultRole: portalApps.defaultRole,
    })
    .from(portalApps)
    .where(ne(portalApps.status, "archived"))
    .orderBy(asc(portalApps.sortOrder), asc(portalApps.name));
}

export interface AuditLogEntry {
  id: string;
  eventType: string;
  outcome: AuditOutcome;
  actorUserId: string | null;
  actorEmail: string | null;
  actorName: string | null;
  targetUserId: string | null;
  targetEmail: string | null;
  targetName: string | null;
  appId: string | null;
  appName: string | null;
  appSlug: string | null;
  ipAddress: string | null;
  userAgent: string | null;
  metadata: Record<string, unknown>;
  createdAt: string;
}

export interface AuditLogsPagination {
  page: number;
  limit: number;
  total: number;
  totalPages: number;
}

export interface AuditLogsResponse {
  items: AuditLogEntry[];
  pagination: AuditLogsPagination;
}

export interface AuditLogFilters {
  eventType?: string;
  outcome?: AuditOutcome;
  q?: string;
  appId?: string;
  from?: Date;
  to?: Date;
  page?: number;
  limit?: number;
}

export const MAX_AUDIT_LOG_LIMIT = 100;
export const DEFAULT_AUDIT_LOG_LIMIT = 25;

const SENSITIVE_METADATA_KEY_RE =
  /^(?:.*(?:secret|password|private[_-]?key|api[_-]?key|backup[_-]?code|authorization|bearer|cookie|token[_-]?hash|(?:raw|access|refresh|id|logout|session|invite|reset|verification|csrf)[_-]?token|otp[_-]?code|totp[_-]?(?:secret|code))|token|totp)$/i;

function sanitizeMetadataValue(value: unknown, depth: number): unknown {
  if (value === null || value === undefined) {
    return value;
  }
  if (depth > 6) {
    return typeof value === "object" ? "[TRUNCATED]" : value;
  }
  if (Array.isArray(value)) {
    return value.map((item) => sanitizeMetadataValue(item, depth + 1));
  }
  if (typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      out[k] = SENSITIVE_METADATA_KEY_RE.test(k)
        ? "[REDACTED]"
        : sanitizeMetadataValue(v, depth + 1);
    }
    return out;
  }
  return value;
}

export function redactAuditMetadata(
  metadata: Record<string, unknown> | null | undefined,
): Record<string, unknown> {
  if (!metadata || typeof metadata !== "object" || Array.isArray(metadata)) {
    return {};
  }
  return sanitizeMetadataValue(metadata, 0) as Record<string, unknown>;
}

export async function listAuditLogs(
  filters: AuditLogFilters = {},
): Promise<AuditLogsResponse> {
  const actorUser = alias(user, "actor_user");
  const targetUser = alias(user, "target_user");

  const page = Math.max(1, Math.trunc(filters.page ?? 1));
  const limit = Math.min(
    MAX_AUDIT_LOG_LIMIT,
    Math.max(1, Math.trunc(filters.limit ?? DEFAULT_AUDIT_LOG_LIMIT)),
  );
  const offset = (page - 1) * limit;

  const conditions = [];
  if (filters.eventType) {
    conditions.push(eq(auditLogs.eventType, filters.eventType));
  }
  if (filters.outcome) {
    conditions.push(eq(auditLogs.outcome, filters.outcome));
  }
  if (filters.appId) {
    conditions.push(eq(auditLogs.appId, filters.appId));
  }
  if (filters.from) {
    conditions.push(gte(auditLogs.createdAt, filters.from));
  }
  if (filters.to) {
    conditions.push(lte(auditLogs.createdAt, filters.to));
  }
  const trimmedQ = filters.q?.trim();
  if (trimmedQ) {
    const pattern = `%${escapeLikePattern(trimmedQ)}%`;
    conditions.push(
      or(
        sql`${actorUser.email} ILIKE ${pattern} ESCAPE '\\'`,
        sql`${actorUser.name} ILIKE ${pattern} ESCAPE '\\'`,
        sql`${targetUser.email} ILIKE ${pattern} ESCAPE '\\'`,
        sql`${targetUser.name} ILIKE ${pattern} ESCAPE '\\'`,
        sql`${portalApps.name} ILIKE ${pattern} ESCAPE '\\'`,
      ),
    );
  }

  const whereClause = conditions.length > 0 ? and(...conditions) : undefined;

  const [[countRow], rows] = await Promise.all([
    db
      .select({ total: sql<number>`count(*)::int` })
      .from(auditLogs)
      .leftJoin(actorUser, eq(auditLogs.actorUserId, actorUser.id))
      .leftJoin(targetUser, eq(auditLogs.targetUserId, targetUser.id))
      .leftJoin(portalApps, eq(auditLogs.appId, portalApps.id))
      .where(whereClause),
    db
      .select({
        id: auditLogs.id,
        eventType: auditLogs.eventType,
        outcome: auditLogs.outcome,
        actorUserId: auditLogs.actorUserId,
        actorEmail: actorUser.email,
        actorName: actorUser.name,
        targetUserId: auditLogs.targetUserId,
        targetEmail: targetUser.email,
        targetName: targetUser.name,
        appId: auditLogs.appId,
        appName: portalApps.name,
        appSlug: portalApps.slug,
        ipAddress: auditLogs.ipAddress,
        userAgent: auditLogs.userAgent,
        metadata: auditLogs.metadata,
        createdAt: auditLogs.createdAt,
      })
      .from(auditLogs)
      .leftJoin(actorUser, eq(auditLogs.actorUserId, actorUser.id))
      .leftJoin(targetUser, eq(auditLogs.targetUserId, targetUser.id))
      .leftJoin(portalApps, eq(auditLogs.appId, portalApps.id))
      .where(whereClause)
      .orderBy(desc(auditLogs.createdAt), desc(auditLogs.id))
      .limit(limit)
      .offset(offset),
  ]);

  const total = Number(countRow?.total ?? 0);
  const totalPages = total === 0 ? 0 : Math.ceil(total / limit);

  return {
    items: rows.map((row) => ({
      id: row.id,
      eventType: row.eventType,
      outcome: row.outcome,
      actorUserId: row.actorUserId,
      actorEmail: row.actorEmail ?? null,
      actorName: row.actorName ?? null,
      targetUserId: row.targetUserId,
      targetEmail: row.targetEmail ?? null,
      targetName: row.targetName ?? null,
      appId: row.appId,
      appName: row.appName ?? null,
      appSlug: row.appSlug ?? null,
      ipAddress: row.ipAddress,
      userAgent: row.userAgent,
      metadata: redactAuditMetadata(row.metadata),
      createdAt:
        row.createdAt instanceof Date
          ? row.createdAt.toISOString()
          : new Date(row.createdAt).toISOString(),
    })),
    pagination: {
      page,
      limit,
      total,
      totalPages,
    },
  };
}

export async function listAuditEventTypes(): Promise<string[]> {
  const rows = await db
    .selectDistinct({ eventType: auditLogs.eventType })
    .from(auditLogs)
    .orderBy(asc(auditLogs.eventType))
    .limit(200);
  return rows.map((row) => row.eventType);
}
