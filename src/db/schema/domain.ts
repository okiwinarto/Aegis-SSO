import {
  boolean,
  index,
  integer,
  jsonb,
  pgTable,
  primaryKey,
  text,
  timestamp,
  uniqueIndex,
} from "drizzle-orm/pg-core";
import { session, user, type SystemRole, type UserType } from "./auth";

export const APP_MODES = ["sso", "bookmark"] as const;
export type AppMode = (typeof APP_MODES)[number];

export const APP_AUDIENCES = ["internal_only", "external_allowed"] as const;
export type AppAudience = (typeof APP_AUDIENCES)[number];

export const APP_STATUSES = ["active", "maintenance", "archived"] as const;
export type AppStatus = (typeof APP_STATUSES)[number];

export const GROUP_TYPES = ["internal", "external"] as const;
export type GroupType = (typeof GROUP_TYPES)[number];

export const ACCESS_EFFECTS = ["allow", "deny"] as const;
export type AccessEffect = (typeof ACCESS_EFFECTS)[number];

export const AUDIT_OUTCOMES = ["success", "denied", "failed"] as const;
export type AuditOutcome = (typeof AUDIT_OUTCOMES)[number];

export interface PresetAppRole {
  appId: string;
  role: string;
}

export const userInvites = pgTable(
  "user_invites",
  {
    id: text("id").primaryKey(),
    email: text("email").notNull(),
    name: text("name").notNull(),
    userType: text("user_type").$type<UserType>().default("internal").notNull(),
    systemRole: text("system_role").$type<SystemRole>().default("user").notNull(),
    tokenHash: text("token_hash").notNull().unique(),
    presetGroupIds: jsonb("preset_group_ids").$type<string[]>().default([]).notNull(),
    presetAppRoles: jsonb("preset_app_roles").$type<PresetAppRole[]>().default([]).notNull(),
    invitedBy: text("invited_by").references(() => user.id, { onDelete: "set null" }),
    expiresAt: timestamp("expires_at", { withTimezone: true }).notNull(),
    acceptedAt: timestamp("accepted_at", { withTimezone: true }),
    revokedAt: timestamp("revoked_at", { withTimezone: true }),
    createdAt: timestamp("created_at", { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [index("user_invites_email_idx").on(table.email)],
);

export const groups = pgTable("groups", {
  id: text("id").primaryKey(),
  slug: text("slug").notNull().unique(),
  name: text("name").notNull(),
  description: text("description"),
  groupType: text("group_type").$type<GroupType>().default("internal").notNull(),
  createdAt: timestamp("created_at", { withTimezone: true }).defaultNow().notNull(),
  updatedAt: timestamp("updated_at", { withTimezone: true })
    .defaultNow()
    .$onUpdate(() => new Date())
    .notNull(),
});

export const groupMembers = pgTable(
  "group_members",
  {
    groupId: text("group_id")
      .notNull()
      .references(() => groups.id, { onDelete: "cascade" }),
    userId: text("user_id")
      .notNull()
      .references(() => user.id, { onDelete: "cascade" }),
    addedBy: text("added_by").references(() => user.id, { onDelete: "set null" }),
    createdAt: timestamp("created_at", { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [
    primaryKey({ columns: [table.groupId, table.userId] }),
    index("group_members_user_id_idx").on(table.userId),
  ],
);

export const portalApps = pgTable("portal_apps", {
  id: text("id").primaryKey(),
  slug: text("slug").notNull().unique(),
  name: text("name").notNull(),
  description: text("description"),
  category: text("category").default("Umum").notNull(),
  stackLabel: text("stack_label"),
  iconText: text("icon_text").notNull(),
  iconUrl: text("icon_url"),
  accentColor: text("accent_color").default("#0F5132").notNull(),
  mode: text("mode").$type<AppMode>().default("sso").notNull(),
  audience: text("audience").$type<AppAudience>().default("internal_only").notNull(),
  launchUrl: text("launch_url").notNull(),
  oauthClientId: text("oauth_client_id").unique(),
  allowOfflineAccess: boolean("allow_offline_access").default(false).notNull(),
  availableRoles: jsonb("available_roles").$type<string[]>().default(["member"]).notNull(),
  defaultRole: text("default_role").default("member").notNull(),
  status: text("status").$type<AppStatus>().default("active").notNull(),
  sortOrder: integer("sort_order").default(0).notNull(),
  createdAt: timestamp("created_at", { withTimezone: true }).defaultNow().notNull(),
  updatedAt: timestamp("updated_at", { withTimezone: true })
    .defaultNow()
    .$onUpdate(() => new Date())
    .notNull(),
});

export const appUserAssignments = pgTable(
  "app_user_assignments",
  {
    id: text("id").primaryKey(),
    appId: text("app_id")
      .notNull()
      .references(() => portalApps.id, { onDelete: "cascade" }),
    userId: text("user_id")
      .notNull()
      .references(() => user.id, { onDelete: "cascade" }),
    accessEffect: text("access_effect").$type<AccessEffect>().default("allow").notNull(),
    role: text("role"),
    assignedBy: text("assigned_by").references(() => user.id, { onDelete: "set null" }),
    createdAt: timestamp("created_at", { withTimezone: true }).defaultNow().notNull(),
    updatedAt: timestamp("updated_at", { withTimezone: true })
      .defaultNow()
      .$onUpdate(() => new Date())
      .notNull(),
  },
  (table) => [
    uniqueIndex("app_user_assignments_app_user_idx").on(table.appId, table.userId),
    index("app_user_assignments_user_id_idx").on(table.userId),
  ],
);

export const appGroupAssignments = pgTable(
  "app_group_assignments",
  {
    id: text("id").primaryKey(),
    appId: text("app_id")
      .notNull()
      .references(() => portalApps.id, { onDelete: "cascade" }),
    groupId: text("group_id")
      .notNull()
      .references(() => groups.id, { onDelete: "cascade" }),
    role: text("role").notNull(),
    assignedBy: text("assigned_by").references(() => user.id, { onDelete: "set null" }),
    createdAt: timestamp("created_at", { withTimezone: true }).defaultNow().notNull(),
    updatedAt: timestamp("updated_at", { withTimezone: true })
      .defaultNow()
      .$onUpdate(() => new Date())
      .notNull(),
  },
  (table) => [
    uniqueIndex("app_group_assignments_app_group_idx").on(table.appId, table.groupId),
    index("app_group_assignments_group_id_idx").on(table.groupId),
  ],
);

export const sessionAppGrants = pgTable(
  "session_app_grants",
  {
    id: text("id").primaryKey(),
    sessionId: text("session_id")
      .notNull()
      .references(() => session.id, { onDelete: "cascade" }),
    userId: text("user_id")
      .notNull()
      .references(() => user.id, { onDelete: "cascade" }),
    appId: text("app_id")
      .notNull()
      .references(() => portalApps.id, { onDelete: "cascade" }),
    oauthClientId: text("oauth_client_id").notNull(),
    grantedAt: timestamp("granted_at", { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [
    uniqueIndex("session_app_grants_session_app_idx").on(table.sessionId, table.appId),
    index("session_app_grants_user_id_idx").on(table.userId),
    index("session_app_grants_app_id_idx").on(table.appId),
  ],
);

export const auditLogs = pgTable(
  "audit_logs",
  {
    id: text("id").primaryKey(),
    eventType: text("event_type").notNull(),
    actorUserId: text("actor_user_id").references(() => user.id, { onDelete: "set null" }),
    targetUserId: text("target_user_id").references(() => user.id, { onDelete: "set null" }),
    appId: text("app_id").references(() => portalApps.id, { onDelete: "set null" }),
    ipAddress: text("ip_address"),
    userAgent: text("user_agent"),
    outcome: text("outcome").$type<AuditOutcome>().notNull(),
    metadata: jsonb("metadata").$type<Record<string, unknown>>().default({}).notNull(),
    createdAt: timestamp("created_at", { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [
    index("audit_logs_created_at_idx").on(table.createdAt),
    index("audit_logs_event_type_idx").on(table.eventType),
    index("audit_logs_actor_user_id_idx").on(table.actorUserId),
    index("audit_logs_app_id_idx").on(table.appId),
  ],
);

export const authSettings = pgTable("auth_settings", {
  id: text("id").primaryKey(),
  magicLinkEnabled: boolean("magic_link_enabled").default(true).notNull(),
  emailOtpEnabled: boolean("email_otp_enabled").default(false).notNull(),
  passkeyEnabled: boolean("passkey_enabled").default(false).notNull(),
  googleEnabled: boolean("google_enabled").default(false).notNull(),
  updatedByUserId: text("updated_by_user_id").references(() => user.id, {
    onDelete: "set null",
  }),
  updatedAt: timestamp("updated_at", { withTimezone: true })
    .defaultNow()
    .notNull(),
});
