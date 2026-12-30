import crypto from "node:crypto";
import { and, asc, eq, inArray, ne } from "drizzle-orm";
import { db } from "@/db";
import {
  appGroupAssignments,
  appUserAssignments,
  groupMembers,
  groups,
  portalApps,
  sessionAppGrants,
  user,
  type AppAudience,
  type AppMode,
  type AppStatus,
  type PortalAppRow,
  type UserRow,
} from "@/db/schema";
import {
  PolicyError,
  resolveEffectiveAppAccess,
  resolveScopedGroups,
  type AccessResolutionResult,
} from "./policy";

export interface AppIdentifier {
  appId?: string;
  oauthClientId?: string;
  slug?: string;
}

export interface ResolvedDbAppAccess {
  user: UserRow | null;
  app: PortalAppRow | null;
  access: AccessResolutionResult;
  scopedGroups: string[];
}

export interface PortalAppView {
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
  status: AppStatus;
  sortOrder: number;
  role: string;
  source: "direct" | "group";
  canBypassMaintenance: boolean;
}

function buildAppPredicate(identifier: AppIdentifier) {
  if (identifier.appId) {
    return eq(portalApps.id, identifier.appId);
  }
  if (identifier.oauthClientId) {
    return eq(portalApps.oauthClientId, identifier.oauthClientId);
  }
  if (identifier.slug) {
    return eq(portalApps.slug, identifier.slug);
  }
  throw new PolicyError(
    "At least one app identifier (appId, oauthClientId, or slug) is required.",
    400,
    "INVALID_APP_IDENTIFIER",
  );
}

export async function getUserAppAccess(
  userId: string,
  identifier: AppIdentifier,
): Promise<ResolvedDbAppAccess> {
  const appPredicate = buildAppPredicate(identifier);

  const [userRow] = await db
    .select()
    .from(user)
    .where(eq(user.id, userId))
    .limit(1);

  if (!userRow) {
    return {
      user: null,
      app: null,
      access: { allowed: false, reason: "user_inactive" },
      scopedGroups: [],
    };
  }

  const [appRow] = await db.select().from(portalApps).where(appPredicate).limit(1);

  if (!appRow) {
    return {
      user: userRow,
      app: null,
      access: { allowed: false, reason: "not_assigned" },
      scopedGroups: [],
    };
  }

  const [directRows, userGroupRows, allAppGroupRows] = await Promise.all([
    db
      .select({
        accessEffect: appUserAssignments.accessEffect,
        role: appUserAssignments.role,
      })
      .from(appUserAssignments)
      .where(
        and(
          eq(appUserAssignments.appId, appRow.id),
          eq(appUserAssignments.userId, userRow.id),
        ),
      )
      .limit(1),
    db
      .select({
        id: groups.id,
        slug: groups.slug,
        groupType: groups.groupType,
      })
      .from(groupMembers)
      .innerJoin(groups, eq(groupMembers.groupId, groups.id))
      .where(
        userRow.userType === "external"
          ? and(
              eq(groupMembers.userId, userRow.id),
              eq(groups.groupType, "external"),
            )
          : eq(groupMembers.userId, userRow.id),
      ),
    db
      .select({
        groupId: appGroupAssignments.groupId,
        role: appGroupAssignments.role,
      })
      .from(appGroupAssignments)
      .where(eq(appGroupAssignments.appId, appRow.id)),
  ]);

  // Defense-in-depth: never let stray internal group rows affect external users
  const eligibleUserGroupRows =
    userRow.userType === "external"
      ? userGroupRows.filter((row) => row.groupType === "external")
      : userGroupRows;

  const userGroupIds = new Set(eligibleUserGroupRows.map((g) => g.id));
  const matchingGroupAssignments = allAppGroupRows
    .filter((row) => userGroupIds.has(row.groupId))
    .map((row) => ({ role: row.role }));

  const access = resolveEffectiveAppAccess({
    user: userRow,
    app: appRow,
    directAssignment: directRows[0] ?? null,
    groupAssignments: matchingGroupAssignments,
  });

  const scopedGroups = access.allowed
    ? resolveScopedGroups({
        appAudience: appRow.audience,
        userGroups: eligibleUserGroupRows,
        appAssignedGroupIds: allAppGroupRows.map((row) => row.groupId),
      })
    : [];

  return {
    user: userRow,
    app: appRow,
    access,
    scopedGroups,
  };
}

export async function listPortalAppsForUser(
  userId: string,
): Promise<PortalAppView[]> {
  const [userRow] = await db
    .select({
      id: user.id,
      userType: user.userType,
      systemRole: user.systemRole,
      status: user.status,
    })
    .from(user)
    .where(eq(user.id, userId))
    .limit(1);

  if (!userRow || userRow.status !== "active") {
    return [];
  }

  const [apps, directRows, userGroupRows] = await Promise.all([
    db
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
        status: portalApps.status,
        availableRoles: portalApps.availableRoles,
        defaultRole: portalApps.defaultRole,
        sortOrder: portalApps.sortOrder,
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
      .where(eq(appUserAssignments.userId, userRow.id)),
    db
      .select({ id: groups.id, groupType: groups.groupType })
      .from(groupMembers)
      .innerJoin(groups, eq(groupMembers.groupId, groups.id))
      .where(
        userRow.userType === "external"
          ? and(
              eq(groupMembers.userId, userRow.id),
              eq(groups.groupType, "external"),
            )
          : eq(groupMembers.userId, userRow.id),
      ),
  ]);

  // Defense-in-depth: never let stray internal group rows grant roles to external users
  const eligibleUserGroupRows =
    userRow.userType === "external"
      ? userGroupRows.filter((row) => row.groupType === "external")
      : userGroupRows;

  const userGroupIds = eligibleUserGroupRows.map((row) => row.id);
  const groupAssignRows =
    userGroupIds.length > 0
      ? await db
          .select({
            appId: appGroupAssignments.appId,
            role: appGroupAssignments.role,
          })
          .from(appGroupAssignments)
          .where(inArray(appGroupAssignments.groupId, userGroupIds))
      : [];

  const directByApp = new Map(directRows.map((row) => [row.appId, row]));
  const groupsByApp = new Map<string, Array<{ role: string }>>();
  for (const row of groupAssignRows) {
    const bucket = groupsByApp.get(row.appId) ?? [];
    bucket.push({ role: row.role });
    groupsByApp.set(row.appId, bucket);
  }

  const views: PortalAppView[] = [];

  for (const app of apps) {
    if (app.status === "archived") {
      continue;
    }

    const directAssignment = directByApp.get(app.id) ?? null;
    const groupAssignments = groupsByApp.get(app.id) ?? [];

    const effective = resolveEffectiveAppAccess({
      user: userRow,
      app,
      directAssignment,
      groupAssignments,
    });

    let role: string | null = null;
    let source: "direct" | "group" | null = null;
    let canBypassMaintenance = false;

    if (effective.allowed) {
      role = effective.role;
      source = effective.source;
      canBypassMaintenance = app.status === "maintenance";
    } else if (effective.reason === "app_maintenance") {
      // Show assigned maintenance apps with their effective role and bypass flag=false
      const assignedPreview = resolveEffectiveAppAccess({
        user: userRow,
        app: { ...app, status: "active" },
        directAssignment,
        groupAssignments,
      });
      if (!assignedPreview.allowed) {
        continue;
      }
      role = assignedPreview.role;
      source = assignedPreview.source;
      canBypassMaintenance = false;
    } else {
      continue;
    }

    views.push({
      id: app.id,
      slug: app.slug,
      name: app.name,
      description: app.description,
      category: app.category,
      stackLabel: userRow.userType === "external" ? null : app.stackLabel,
      iconText: app.iconText,
      iconUrl: app.iconUrl,
      accentColor: app.accentColor,
      mode: app.mode,
      audience: app.audience,
      launchUrl: app.launchUrl,
      status: app.status,
      sortOrder: app.sortOrder,
      role,
      source,
      canBypassMaintenance,
    });
  }

  return views;
}

export async function recordSessionAppGrant(input: {
  sessionId: string;
  userId: string;
  appId: string;
  oauthClientId: string;
}): Promise<void> {
  const now = new Date();
  await db
    .insert(sessionAppGrants)
    .values({
      id: crypto.randomUUID(),
      sessionId: input.sessionId,
      userId: input.userId,
      appId: input.appId,
      oauthClientId: input.oauthClientId,
      grantedAt: now,
    })
    .onConflictDoUpdate({
      target: [sessionAppGrants.sessionId, sessionAppGrants.appId],
      set: {
        userId: input.userId,
        oauthClientId: input.oauthClientId,
        grantedAt: now,
      },
    });
}
