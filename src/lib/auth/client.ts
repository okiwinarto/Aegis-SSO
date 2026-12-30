"use client";

import { passkeyClient } from "@better-auth/passkey/client";
import {
  emailOTPClient,
  magicLinkClient,
  twoFactorClient,
} from "better-auth/client/plugins";
import { createAuthClient } from "better-auth/react";
import {
  PENDING_NEXT_STORAGE_KEY,
  buildTwoFactorRedirectUrl,
} from "./redirects";

export const authClient = createAuthClient({
  plugins: [
    twoFactorClient({
      onTwoFactorRedirect() {
        if (typeof window !== "undefined") {
          let storedNext: string | null = null;
          try {
            storedNext = window.sessionStorage.getItem(PENDING_NEXT_STORAGE_KEY);
          } catch {
            storedNext = null;
          }
          const destination = buildTwoFactorRedirectUrl(
            window.location.search,
            storedNext,
          );
          window.location.href = destination;
        }
      },
    }),
    magicLinkClient(),
    emailOTPClient(),
    passkeyClient(),
  ],
});
