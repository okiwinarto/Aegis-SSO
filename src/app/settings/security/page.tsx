import Link from "next/link";
import { headers } from "next/headers";
import { redirect } from "next/navigation";
import { and, desc, eq, gt } from "drizzle-orm";
import { ArrowLeft } from "lucide-react";
import { PortalNavbar } from "@/components/layout/portal-navbar";
import { SecurityConsole } from "@/components/settings/security-console";
import { db } from "@/db";
import {
  account,
  groupMembers,
  groups,
  passkey,
  session,
} from "@/db/schema";
import { getVerifiedSession } from "@/lib/auth/mfa-gate";
import { getPublicAuthConfigWithMethods } from "@/lib/auth/public-config";
import { getEnv } from "@/lib/env";
import { MAX_PASSWORD_LENGTH, MIN_PASSWORD_LENGTH } from "@/lib/invites/service";

export const dynamic = "force-dynamic";

export default async function SecuritySettingsPage() {
  const verified = await getVerifiedSession(await headers());
  if (verified.state === "unauthenticated") {
    redirect("/login?next=%2Fsettings%2Fsecurity");
  }
  if (verified.state === "suspended") {
    redirect("/access-denied?reason=suspended");
  }
  if (verified.state === "needs_mfa_setup") {
    redirect("/setup-mfa?next=%2Fsettings%2Fsecurity");
  }
  if (verified.state === "needs_mfa_verify") {
    redirect("/login/verify-2fa?next=%2Fsettings%2Fsecurity");
  }

  const userId = verified.user.id;
  const isExternal = verified.user.userType === "external";
  const now = new Date();
  const maxAgeCutoff = new Date(
    now.getTime() - getEnv().SESSION_MAX_AGE_SECONDS * 1000,
  );

  const [groupRows, passkeyRows, accountRows, sessionRows] = await Promise.all([
    db
      .select({
        id: groups.id,
        name: groups.name,
        slug: groups.slug,
      })
      .from(groupMembers)
      .innerJoin(groups, eq(groupMembers.groupId, groups.id))
      .where(
        isExternal
          ? and(
              eq(groupMembers.userId, userId),
              eq(groups.groupType, "external"),
            )
          : eq(groupMembers.userId, userId),
      ),
    db
      .select({
        id: passkey.id,
        name: passkey.name,
        deviceType: passkey.deviceType,
        backedUp: passkey.backedUp,
        createdAt: passkey.createdAt,
      })
      .from(passkey)
      .where(eq(passkey.userId, userId))
      .orderBy(desc(passkey.createdAt)),
    db
      .select({
        id: account.id,
        providerId: account.providerId,
        createdAt: account.createdAt,
      })
      .from(account)
      .where(eq(account.userId, userId)),
    db
      .select({
        id: session.id,
        ipAddress: session.ipAddress,
        userAgent: session.userAgent,
        createdAt: session.createdAt,
        updatedAt: session.updatedAt,
        expiresAt: session.expiresAt,
        authMethod: session.authMethod,
        mfaVerifiedAt: session.mfaVerifiedAt,
      })
      .from(session)
      .where(
        and(
          eq(session.userId, userId),
          gt(session.expiresAt, now),
          gt(session.createdAt, maxAgeCutoff),
        ),
      )
      .orderBy(desc(session.updatedAt)),
  ]);

  const hasPasswordAccount = accountRows.some(
    (row) => row.providerId === "credential",
  );
  const googleRow = accountRows.find((row) => row.providerId === "google");
  const { brandName, authMethods } = await getPublicAuthConfigWithMethods();

  return (
    <div className="bg-editorial-canvas min-h-screen">
      <PortalNavbar
        brandName={brandName}
        user={{
          id: verified.user.id,
          name: verified.user.name,
          email: verified.user.email,
          userType: verified.user.userType,
          systemRole: verified.user.systemRole,
        }}
      />

      <main className="mx-auto max-w-6xl space-y-6 px-4 py-8 sm:px-6 lg:px-8 lg:py-10">
        <div className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
          <div className="space-y-1.5">
            <Link
              href="/portal"
              className="inline-flex items-center gap-1.5 text-xs font-medium text-[var(--ink-muted)] hover:text-[var(--ink)]"
            >
              <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Kembali ke Portal</span>
            </Link>
            <h1 className="text-2xl font-bold tracking-tight text-[var(--ink)] sm:text-3xl">
              Keamanan Akun
            </h1>
            <p className="text-sm text-[var(--ink-muted)]">
              Kelola kata sandi, Authenticator 2FA, dan sesi perangkat aktif
              Anda.
            </p>
          </div>
        </div>

        <SecurityConsole
          brandName={brandName}
          minPasswordLength={MIN_PASSWORD_LENGTH}
          maxPasswordLength={MAX_PASSWORD_LENGTH}
          passkeyEnabled={authMethods.passkeyEnabled}
          googleEnabled={authMethods.googleEnabled}
          user={{
            id: verified.user.id,
            name: verified.user.name,
            email: verified.user.email,
            userType: verified.user.userType,
            systemRole: verified.user.systemRole,
          }}
          groups={groupRows}
          hasPasswordAccount={hasPasswordAccount}
          googleAccount={
            googleRow
              ? {
                  id: googleRow.id,
                  createdAt: googleRow.createdAt
                    ? googleRow.createdAt.toISOString()
                    : null,
                }
              : null
          }
          initialPasskeys={passkeyRows.map((pk) => ({
            id: pk.id,
            name: pk.name,
            deviceType: pk.deviceType,
            backedUp: pk.backedUp,
            createdAt: pk.createdAt ? pk.createdAt.toISOString() : null,
          }))}
          initialSessions={sessionRows.map((row) => ({
            id: row.id,
            ipAddress: row.ipAddress,
            userAgent: row.userAgent,
            createdAt: row.createdAt.toISOString(),
            updatedAt: row.updatedAt.toISOString(),
            expiresAt: row.expiresAt.toISOString(),
            authMethod: row.authMethod,
            mfaVerifiedAt: row.mfaVerifiedAt
              ? row.mfaVerifiedAt.toISOString()
              : null,
            isCurrent: row.id === verified.session.id,
          }))}
        />
      </main>
    </div>
  );
}
