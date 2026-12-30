export * from "./auth";
export * from "./domain";

import type {
  account,
  jwks,
  oauthAccessToken,
  oauthClient,
  oauthClientAssertion,
  oauthClientResource,
  oauthConsent,
  oauthRefreshToken,
  oauthResource,
  passkey,
  rateLimit,
  session,
  twoFactor,
  user,
  verification,
} from "./auth";
import type {
  appGroupAssignments,
  appUserAssignments,
  auditLogs,
  authSettings,
  groupMembers,
  groups,
  portalApps,
  sessionAppGrants,
  userInvites,
} from "./domain";

export type UserRow = typeof user.$inferSelect;
export type NewUserRow = typeof user.$inferInsert;
export type SessionRow = typeof session.$inferSelect;
export type AccountRow = typeof account.$inferSelect;
export type VerificationRow = typeof verification.$inferSelect;
export type TwoFactorRow = typeof twoFactor.$inferSelect;
export type JwksRow = typeof jwks.$inferSelect;
export type PasskeyRow = typeof passkey.$inferSelect;
export type OAuthClientRow = typeof oauthClient.$inferSelect;
export type OAuthResourceRow = typeof oauthResource.$inferSelect;
export type OAuthClientResourceRow = typeof oauthClientResource.$inferSelect;
export type OAuthRefreshTokenRow = typeof oauthRefreshToken.$inferSelect;
export type OAuthAccessTokenRow = typeof oauthAccessToken.$inferSelect;
export type OAuthConsentRow = typeof oauthConsent.$inferSelect;
export type OAuthClientAssertionRow = typeof oauthClientAssertion.$inferSelect;
export type RateLimitRow = typeof rateLimit.$inferSelect;

export type UserInviteRow = typeof userInvites.$inferSelect;
export type NewUserInviteRow = typeof userInvites.$inferInsert;
export type GroupRow = typeof groups.$inferSelect;
export type NewGroupRow = typeof groups.$inferInsert;
export type GroupMemberRow = typeof groupMembers.$inferSelect;
export type PortalAppRow = typeof portalApps.$inferSelect;
export type NewPortalAppRow = typeof portalApps.$inferInsert;
export type AppUserAssignmentRow = typeof appUserAssignments.$inferSelect;
export type AppGroupAssignmentRow = typeof appGroupAssignments.$inferSelect;
export type SessionAppGrantRow = typeof sessionAppGrants.$inferSelect;
export type AuditLogRow = typeof auditLogs.$inferSelect;
export type NewAuditLogRow = typeof auditLogs.$inferInsert;
export type AuthSettingsRow = typeof authSettings.$inferSelect;
