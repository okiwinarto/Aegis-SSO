import type {
  AccessEffect,
  AppAudience,
  AppStatus,
  GroupType,
  SystemRole,
  UserStatus,
  UserType,
} from "@/db/schema";

export type PolicyErrorStatus = 400 | 403;

export class PolicyError extends Error {
  readonly status: PolicyErrorStatus;
  readonly code: string;

  constructor(
    message: string,
    status: PolicyErrorStatus = 403,
    code = "POLICY_VIOLATION",
  ) {
    super(message);
    this.name = "PolicyError";
    this.status = status;
    this.code = code;
  }
}

export type AccessDenialReason =
  | "user_inactive"
  | "audience_blocked"
  | "explicit_deny"
  | "not_assigned"
  | "app_archived"
  | "app_maintenance";

export interface DirectAssignmentInput {
  accessEffect: AccessEffect;
  role: string | null;
}

export interface GroupAssignmentInput {
  role: string;
}

export interface AccessResolutionInput {
  user: {
    userType: UserType;
    systemRole: SystemRole;
    status: UserStatus;
  };
  app: {
    audience: AppAudience;
    status: AppStatus;
    availableRoles: readonly string[];
    defaultRole: string;
  };
  directAssignment: DirectAssignmentInput | null;
  groupAssignments: readonly GroupAssignmentInput[];
}

export type AccessResolutionResult =
  | { allowed: true; role: string; source: "direct" | "group" }
  | { allowed: false; reason: AccessDenialReason };

export interface GroupScopingInput {
  appAudience: AppAudience;
  userGroups: ReadonlyArray<{
    id: string;
    slug: string;
    groupType: GroupType;
  }>;
  appAssignedGroupIds: readonly string[];
}

export interface AudienceConstraintInput {
  userType?: UserType;
  groupType?: GroupType;
  appAudience?: AppAudience;
  systemRole?: SystemRole;
}

export const SECURITY_CRITICAL_OIDC_FIELDS = new Set<string>([
  "audience",
  "redirect_uris",
  "redirectUris",
  "post_logout_redirect_uris",
  "postLogoutRedirectUris",
  "backchannel_logout_uri",
  "backchannelLogoutUri",
  "allow_offline_access",
  "allowOfflineAccess",
]);

export type AdminMutationAction =
  | "manage_user"
  | "create_user"
  | "suspend_user"
  | "reset_mfa"
  | "change_system_role"
  | "create_sso_app"
  | "archive_sso_app"
  | "update_app"
  | "rotate_client_secret"
  | "assign_app_access"
  | "assign_group_access";

export interface AdminPrivilegeInput {
  actorUserId: string;
  actorSystemRole: SystemRole;
  action: AdminMutationAction;
  targetUserId?: string;
  targetCurrentSystemRole?: SystemRole;
  targetNewSystemRole?: SystemRole;
  changedFields?: readonly string[];
}

const SUPER_ADMIN_EXCLUSIVE_ACTIONS = new Set<AdminMutationAction>([
  "create_sso_app",
  "archive_sso_app",
  "rotate_client_secret",
  "change_system_role",
]);

function normalizeAvailableRoles(roles: readonly string[]): string[] {
  const seen = new Set<string>();
  const normalized: string[] = [];
  for (const role of roles) {
    if (typeof role === "string" && role.length > 0 && !seen.has(role)) {
      seen.add(role);
      normalized.push(role);
    }
  }
  return normalized;
}

function getRoleRank(role: string, availableRoles: readonly string[]): number {
  const index = availableRoles.indexOf(role);
  return index === -1 ? Number.MAX_SAFE_INTEGER : index;
}

function getFallbackRole(
  defaultRole: string,
  availableRoles: readonly string[],
): string | null {
  if (availableRoles.length === 0) {
    return null;
  }
  if (availableRoles.includes(defaultRole)) {
    return defaultRole;
  }
  // availableRoles is ordered highest-privilege first
  return availableRoles[availableRoles.length - 1] ?? null;
}

export function resolveEffectiveAppAccess(
  input: AccessResolutionInput,
): AccessResolutionResult {
  const { user, app, directAssignment, groupAssignments } = input;

  if (user.status !== "active") {
    return { allowed: false, reason: "user_inactive" };
  }

  if (app.status === "archived") {
    return { allowed: false, reason: "app_archived" };
  }

  if (user.userType === "external" && app.audience === "internal_only") {
    return { allowed: false, reason: "audience_blocked" };
  }

  if (directAssignment?.accessEffect === "deny") {
    return { allowed: false, reason: "explicit_deny" };
  }

  const availableRoles = normalizeAvailableRoles(app.availableRoles);
  if (availableRoles.length === 0) {
    return { allowed: false, reason: "not_assigned" };
  }

  let resolvedRole: string | null = null;
  let source: "direct" | "group" = "group";

  if (directAssignment?.accessEffect === "allow") {
    source = "direct";
    resolvedRole =
      directAssignment.role && availableRoles.includes(directAssignment.role)
        ? directAssignment.role
        : getFallbackRole(app.defaultRole, availableRoles);
  } else if (groupAssignments.length > 0) {
    source = "group";
    const ranked = [...groupAssignments].sort(
      (a, b) =>
        getRoleRank(a.role, availableRoles) -
        getRoleRank(b.role, availableRoles),
    );
    const best = ranked[0];
    if (best && availableRoles.includes(best.role)) {
      resolvedRole = best.role;
    }
  }

  if (!resolvedRole) {
    return { allowed: false, reason: "not_assigned" };
  }

  if (app.status === "maintenance") {
    const canBypass =
      resolvedRole === "admin" ||
      (user.systemRole === "super_admin" && user.userType === "internal");
    if (!canBypass) {
      return { allowed: false, reason: "app_maintenance" };
    }
  }

  return { allowed: true, role: resolvedRole, source };
}

export function resolveScopedGroups(input: GroupScopingInput): string[] {
  const assignedGroupIds = new Set(input.appAssignedGroupIds);
  const slugs = new Set<string>();

  for (const group of input.userGroups) {
    const isAssignedToApp = assignedGroupIds.has(group.id);
    if (input.appAudience === "external_allowed") {
      if (isAssignedToApp) {
        slugs.add(group.slug);
      }
    } else if (group.groupType === "internal" || isAssignedToApp) {
      slugs.add(group.slug);
    }
  }

  return Array.from(slugs).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
}

export function assertAudienceConstraint(
  input: AudienceConstraintInput,
): void {
  if (
    input.userType === "external" &&
    (input.systemRole === "admin" || input.systemRole === "super_admin")
  ) {
    throw new PolicyError(
      "External users cannot hold admin or super_admin system roles.",
      400,
      "EXTERNAL_ADMIN_FORBIDDEN",
    );
  }

  if (input.userType === "external" && input.groupType === "internal") {
    throw new PolicyError(
      "External users cannot be added to internal groups.",
      403,
      "GROUP_AUDIENCE_FORBIDDEN",
    );
  }

  if (input.userType === "external" && input.appAudience === "internal_only") {
    throw new PolicyError(
      "External users cannot access internal-only applications.",
      403,
      "AUDIENCE_FORBIDDEN",
    );
  }

  if (input.groupType === "external" && input.appAudience === "internal_only") {
    throw new PolicyError(
      "External groups cannot be assigned to internal-only applications.",
      403,
      "GROUP_AUDIENCE_FORBIDDEN",
    );
  }
}

export function assertAdminMutationPrivilege(
  input: AdminPrivilegeInput,
): void {
  const {
    actorUserId,
    actorSystemRole,
    action,
    targetUserId,
    targetCurrentSystemRole,
    targetNewSystemRole,
    changedFields,
  } = input;

  if (actorSystemRole !== "super_admin" && actorSystemRole !== "admin") {
    throw new PolicyError(
      "Administrator privileges are required.",
      403,
      "ADMIN_REQUIRED",
    );
  }

  if (actorSystemRole === "super_admin") {
    return;
  }

  if (SUPER_ADMIN_EXCLUSIVE_ACTIONS.has(action)) {
    throw new PolicyError(
      "Only a super_admin can perform this action.",
      403,
      "SUPER_ADMIN_REQUIRED",
    );
  }

  if (action === "update_app") {
    if (changedFields === undefined) {
      throw new PolicyError(
        "changedFields is required when authorizing update_app.",
        400,
        "CHANGED_FIELDS_REQUIRED",
      );
    }
    const touchesCriticalField = changedFields.some((field) =>
      SECURITY_CRITICAL_OIDC_FIELDS.has(field),
    );
    if (touchesCriticalField) {
      throw new PolicyError(
        "Only a super_admin can modify security-critical OIDC fields.",
        403,
        "SUPER_ADMIN_REQUIRED",
      );
    }
  }

  if (action === "assign_app_access") {
    if (!targetUserId) {
      throw new PolicyError(
        "targetUserId is required when authorizing assign_app_access.",
        400,
        "TARGET_USER_REQUIRED",
      );
    }
    if (!targetCurrentSystemRole) {
      throw new PolicyError(
        "targetCurrentSystemRole is required when authorizing assign_app_access.",
        400,
        "TARGET_ROLE_REQUIRED",
      );
    }
    if (targetUserId === actorUserId) {
      throw new PolicyError(
        "Administrators cannot self-assign application access.",
        403,
        "SELF_ASSIGN_FORBIDDEN",
      );
    }
    if (
      targetCurrentSystemRole === "admin" ||
      targetCurrentSystemRole === "super_admin"
    ) {
      throw new PolicyError(
        "Only a super_admin can modify admin or super_admin access assignments.",
        403,
        "SUPER_ADMIN_REQUIRED",
      );
    }
  }

  if (action === "assign_group_access") {
    return;
  }

  if (
    action === "create_user" &&
    (targetNewSystemRole === "admin" || targetNewSystemRole === "super_admin")
  ) {
    throw new PolicyError(
      "Only a super_admin can create admin or super_admin accounts.",
      403,
      "SUPER_ADMIN_REQUIRED",
    );
  }

  if (
    action === "manage_user" ||
    action === "suspend_user" ||
    action === "reset_mfa"
  ) {
    if (!targetUserId) {
      throw new PolicyError(
        "targetUserId is required when authorizing user-targeted mutations.",
        400,
        "TARGET_USER_REQUIRED",
      );
    }
    if (!targetCurrentSystemRole) {
      throw new PolicyError(
        "targetCurrentSystemRole is required when authorizing user-targeted mutations.",
        400,
        "TARGET_ROLE_REQUIRED",
      );
    }
    if (
      targetCurrentSystemRole === "admin" ||
      targetCurrentSystemRole === "super_admin"
    ) {
      throw new PolicyError(
        "Only a super_admin can modify admin or super_admin accounts.",
        403,
        "SUPER_ADMIN_REQUIRED",
      );
    }

    if (
      targetNewSystemRole !== undefined &&
      targetNewSystemRole !== targetCurrentSystemRole
    ) {
      throw new PolicyError(
        "Only a super_admin can change system roles.",
        403,
        "SUPER_ADMIN_REQUIRED",
      );
    }
  }
}
