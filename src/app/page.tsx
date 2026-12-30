import { headers } from "next/headers";
import { redirect } from "next/navigation";
import { getVerifiedSession } from "@/lib/auth/mfa-gate";

export const dynamic = "force-dynamic";

export default async function HomePage() {
  const verified = await getVerifiedSession(await headers());

  switch (verified.state) {
    case "authenticated":
      redirect("/portal");
    case "needs_mfa_setup":
      redirect("/setup-mfa");
    case "needs_mfa_verify":
      redirect("/login/verify-2fa");
    case "suspended":
      redirect("/access-denied?reason=suspended");
    default:
      redirect("/login");
  }
}
