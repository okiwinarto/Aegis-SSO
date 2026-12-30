"use client";

import { passkeyClient } from "@better-auth/passkey/client";
import {
  emailOTPClient,
  magicLinkClient,
  twoFactorClient,
} from "better-auth/client/plugins";
import { createAuthClient } from "better-auth/react";

export const authClient = createAuthClient({
  plugins: [
    twoFactorClient({
      onTwoFactorRedirect() {
        if (typeof window !== "undefined") {
          // eslint-disable-next-line @next/next/no-location-assign-relative-destination -- singleton client runs outside React router context
          window.location.href = "/login/verify-2fa";
        }
      },
    }),
    magicLinkClient(),
    emailOTPClient(),
    passkeyClient(),
  ],
});
