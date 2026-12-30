import { headers } from "next/headers";
import { redirect } from "next/navigation";
import { PortalNavbar } from "@/components/layout/portal-navbar";
import { LaunchHandoffCard } from "@/components/portal/launch-handoff-card";
import { getVerifiedSession } from "@/lib/auth/mfa-gate";
import { getPublicAuthConfig } from "@/lib/auth/public-config";
import { loadLaunchTarget } from "@/lib/portal/launch";

export const dynamic = "force-dynamic";

export default async function LaunchAppPage({
  params,
}: {
  params: Promise<{ slug: string }>;
}) {
  const { slug } = await params;
  const decodedSlug = (() => {
    try {
      return decodeURIComponent(slug);
    } catch {
      return slug;
    }
  })();

  const returnPath = `/launch/${encodeURIComponent(decodedSlug)}`;
  const verified = await getVerifiedSession(await headers());
  if (verified.state === "unauthenticated") {
    redirect(`/login?next=${encodeURIComponent(returnPath)}`);
  }
  if (verified.state === "suspended") {
    redirect("/access-denied?reason=suspended");
  }
  if (verified.state === "needs_mfa_setup") {
    redirect(`/setup-mfa?next=${encodeURIComponent(returnPath)}`);
  }
  if (verified.state === "needs_mfa_verify") {
    redirect(`/login/verify-2fa?next=${encodeURIComponent(returnPath)}`);
  }

  const target = await loadLaunchTarget(verified.user.id, decodedSlug);
  if (target.outcome === "denied") {
    const query = new URLSearchParams({ reason: target.reason });
    if (target.appSlug) {
      query.set("app", target.appSlug);
    }
    redirect(`/access-denied?${query.toString()}`);
  }
  if (target.outcome === "maintenance") {
    redirect(`/app-maintenance?app=${encodeURIComponent(target.app.slug)}`);
  }

  const { brandName } = getPublicAuthConfig();

  return (
    <div className="bg-editorial-canvas flex min-h-screen flex-col">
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

      <div className="flex flex-1 items-center justify-center px-4 py-12 sm:px-6">
        <LaunchHandoffCard
          app={target.app}
          role={target.role}
          isManual={target.isManual}
          isMaintenanceBypass={target.isMaintenanceBypass}
          userEmail={verified.user.email}
        />
      </div>
    </div>
  );
}
