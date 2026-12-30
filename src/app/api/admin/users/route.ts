import type { NextRequest } from "next/server";
import { USER_STATUSES, USER_TYPES, type UserStatus, type UserType } from "@/db/schema";
import { noStoreJson } from "@/lib/account/api-guard";
import { listAdminUsers } from "@/lib/admin/queries";
import { handleAdminRouteError, requireAdminApi } from "@/lib/auth/admin-guard";

export const dynamic = "force-dynamic";

export async function GET(request: NextRequest) {
  try {
    await requireAdminApi(request, "admin");

    const { searchParams } = new URL(request.url);
    const rawUserType = searchParams.get("userType")?.trim() ?? "";
    const rawStatus = searchParams.get("status")?.trim() ?? "";
    const rawQ = searchParams.get("q")?.trim() ?? "";

    const userType = (USER_TYPES as readonly string[]).includes(rawUserType)
      ? (rawUserType as UserType)
      : undefined;
    const status = (USER_STATUSES as readonly string[]).includes(rawStatus)
      ? (rawStatus as UserStatus)
      : undefined;
    const q = rawQ ? rawQ.slice(0, 120) : undefined;

    const users = await listAdminUsers({ userType, status, q });
    return noStoreJson({ users });
  } catch (err) {
    return handleAdminRouteError(err, "admin-users-get");
  }
}
