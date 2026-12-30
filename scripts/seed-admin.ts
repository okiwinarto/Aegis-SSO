import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";
import { hashPassword as betterAuthHashPassword } from "better-auth/crypto";
import { eq, sql } from "drizzle-orm";
import { z } from "zod";
import { db as defaultDb, pool, type Database } from "@/db";
import { account, user } from "@/db/schema";
import { writeAuditLog as defaultWriteAuditLog } from "@/lib/audit";
import {
  MAX_PASSWORD_LENGTH,
  MIN_PASSWORD_LENGTH,
  normalizeEmail,
} from "@/lib/invites/service";

const emailSchema = z.email();

export interface SeedAdminDeps {
  env?: Record<string, string | undefined>;
  db?: Database;
  hashPassword?: (password: string) => Promise<string>;
  writeAuditLog?: typeof defaultWriteAuditLog;
}

export interface SeedAdminResult {
  created: boolean;
  email?: string;
}

export async function seedInitialSuperAdmin(
  deps?: SeedAdminDeps,
): Promise<SeedAdminResult> {
  const database = deps?.db ?? defaultDb;
  const env = deps?.env ?? process.env;
  const hashPassword = deps?.hashPassword ?? betterAuthHashPassword;
  const auditLog = deps?.writeAuditLog ?? defaultWriteAuditLog;

  const existingAdmins = await database
    .select({ id: user.id })
    .from(user)
    .where(eq(user.systemRole, "super_admin"))
    .limit(1);

  if (existingAdmins.length > 0) {
    return { created: false };
  }

  const rawEmail = env.SEED_ADMIN_EMAIL ?? "";
  const normalizedEmail = normalizeEmail(rawEmail);
  if (!emailSchema.safeParse(normalizedEmail).success) {
    throw new Error(
      "SEED_ADMIN_EMAIL must be a valid email address when no super_admin exists.",
    );
  }

  const name = (env.SEED_ADMIN_NAME ?? "").trim();
  if (name.length === 0) {
    throw new Error(
      "SEED_ADMIN_NAME is required when no super_admin exists.",
    );
  }

  const password = env.SEED_ADMIN_PASSWORD ?? "";
  if (password.length < MIN_PASSWORD_LENGTH) {
    throw new Error(
      `SEED_ADMIN_PASSWORD must be at least ${MIN_PASSWORD_LENGTH} characters long.`,
    );
  }
  if (password.length > MAX_PASSWORD_LENGTH) {
    throw new Error(
      `SEED_ADMIN_PASSWORD must be at most ${MAX_PASSWORD_LENGTH} characters long.`,
    );
  }

  const outcome = await database.transaction(async (tx) => {
    const existingSuperAdminsInTx = await tx
      .select({ id: user.id })
      .from(user)
      .where(eq(user.systemRole, "super_admin"))
      .limit(1);

    if (existingSuperAdminsInTx.length > 0) {
      return { created: false as const };
    }

    const [existingUserByEmail] = await tx
      .select({ id: user.id })
      .from(user)
      .where(sql`lower(trim(${user.email})) = ${normalizedEmail}`)
      .limit(1);

    if (existingUserByEmail) {
      throw new Error(
        `Cannot seed super_admin: a user with email ${normalizedEmail} already exists.`,
      );
    }

    const passwordHash = await hashPassword(password);
    const userId = crypto.randomUUID();

    await tx.insert(user).values({
      id: userId,
      name,
      email: normalizedEmail,
      emailVerified: true,
      userType: "internal",
      systemRole: "super_admin",
      status: "active",
      twoFactorEnabled: false,
    });

    await tx.insert(account).values({
      id: crypto.randomUUID(),
      accountId: userId,
      providerId: "credential",
      userId,
      password: passwordHash,
    });

    return { created: true as const, userId, email: normalizedEmail };
  });

  if (!outcome.created) {
    return { created: false };
  }

  await auditLog({
    eventType: "admin.seeded",
    actorUserId: outcome.userId,
    targetUserId: outcome.userId,
    outcome: "success",
    metadata: {
      email: outcome.email,
      source: "cli_seed",
    },
  });

  return {
    created: true,
    email: outcome.email,
  };
}

async function main(): Promise<void> {
  if (fs.existsSync(".env")) {
    process.loadEnvFile(".env");
  }

  try {
    const result = await seedInitialSuperAdmin();
    if (result.created) {
      console.log(`Initial super_admin created: ${result.email}`);
    } else {
      console.log("A super_admin already exists. Skipping seed.");
    }
  } finally {
    await pool.end();
  }
}

const isDirectExecution =
  process.argv[1] !== undefined &&
  pathToFileURL(path.resolve(process.argv[1])).href === import.meta.url;

if (isDirectExecution) {
  main().catch((err: unknown) => {
    const message = err instanceof Error ? err.message : "Unknown error";
    console.error(`[seed-admin] Failed: ${message}`);
    process.exitCode = 1;
  });
}
