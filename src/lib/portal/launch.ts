import { getUserAppAccess } from "@/lib/access/service";
import type { AppMode, AppStatus } from "@/db/schema";
import { isSafeLaunchUrl } from "./url";

export { isSafeLaunchUrl };

export interface LaunchTargetApp {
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
  launchUrl: string;
  status: AppStatus;
}

export type LoadLaunchTargetResult =
  | {
      outcome: "allow";
      app: LaunchTargetApp;
      role: string;
      source: "direct" | "group";
      isManual: boolean;
      isMaintenanceBypass: boolean;
    }
  | {
      outcome: "maintenance";
      app: { slug: string; name: string };
    }
  | {
      outcome: "denied";
      reason: string;
      appSlug?: string;
    };

export async function loadLaunchTarget(
  userId: string,
  slug: string,
): Promise<LoadLaunchTargetResult> {
  const trimmedSlug = slug.trim();
  if (!trimmedSlug) {
    return { outcome: "denied", reason: "not_assigned" };
  }

  const resolved = await getUserAppAccess(userId, { slug: trimmedSlug });

  if (!resolved.user || !resolved.app) {
    return {
      outcome: "denied",
      reason: resolved.access.allowed ? "not_assigned" : resolved.access.reason,
      appSlug: resolved.app?.slug ?? trimmedSlug,
    };
  }

  if (!resolved.access.allowed) {
    if (resolved.access.reason === "app_maintenance") {
      return {
        outcome: "maintenance",
        app: {
          slug: resolved.app.slug,
          name: resolved.app.name,
        },
      };
    }

    return {
      outcome: "denied",
      reason: resolved.access.reason,
      appSlug: resolved.app.slug,
    };
  }

  if (!isSafeLaunchUrl(resolved.app.launchUrl)) {
    return {
      outcome: "denied",
      reason: "unsafe_launch_url",
      appSlug: resolved.app.slug,
    };
  }

  return {
    outcome: "allow",
    app: {
      id: resolved.app.id,
      slug: resolved.app.slug,
      name: resolved.app.name,
      description: resolved.app.description,
      category: resolved.app.category,
      stackLabel:
        resolved.user.userType === "external" ? null : resolved.app.stackLabel,
      iconText: resolved.app.iconText,
      iconUrl: resolved.app.iconUrl,
      accentColor: resolved.app.accentColor,
      mode: resolved.app.mode,
      launchUrl: resolved.app.launchUrl,
      status: resolved.app.status,
    },
    role: resolved.access.role,
    source: resolved.access.source,
    isManual: resolved.app.mode === "bookmark",
    isMaintenanceBypass: resolved.app.status === "maintenance",
  };
}
