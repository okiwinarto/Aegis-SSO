import crypto from "node:crypto";
import { verifyPassword } from "better-auth/crypto";
import { PgDialect } from "drizzle-orm/pg-core";
import type { SQL } from "drizzle-orm";
import { beforeEach, describe, expect, it, vi } from "vitest";
import {
  account,
  appUserAssignments,
  groupMembers,
  groups,
  portalApps,
  user,
  userInvites,
  type GroupRow,
  type PortalAppRow,
  type UserInviteRow,
  type UserRow,
} from "@/db/schema";
import { PolicyError } from "@/lib/access/policy";
import { resetEnvCache } from "@/lib/env";
import {
  InviteError,
  acceptInvite,
  createInvite,
  hashInviteToken,
  normalizeEmail,
  verifyInviteToken,
} from "@/lib/invites/service";
import {
  sendEmailOtpEmail,
  sendInviteEmail,
  sendMagicLinkEmail,
  sendPasswordResetEmail,
  sendTransactionalEmail,
} from "@/lib/mail/mailer";
import { seedInitialSuperAdmin } from "../scripts/seed-admin";

const mockSendMail = vi.hoisted(() => vi.fn());
const mockCreateTransport = vi.hoisted(() =>
  vi.fn(() => ({ sendMail: mockSendMail })),
);

vi.mock("nodemailer", () => ({
  default: {
    createTransport: mockCreateTransport,
  },
}));

const dialect = new PgDialect();

function compileWhere(whereArg: unknown): { sql: string; params: unknown[] } {
  if (!whereArg) {
    return { sql: "", params: [] };
  }
  return dialect.sqlToQuery(whereArg as SQL);
}

interface FakeStore {
  users: UserRow[];
  accounts: Array<Record<string, unknown>>;
  invites: UserInviteRow[];
  groups: GroupRow[];
  groupMembers: Array<Record<string, unknown>>;
  apps: PortalAppRow[];
  appUserAssignments: Array<Record<string, unknown>>;
  capturedUpdates: Array<{ set: Record<string, unknown>; sql: string; params: unknown[] }>;
  capturedSelects: Array<{ table: unknown; sql: string; params: unknown[] }>;
  capturedExecutes: Array<{ sql: string; params: unknown[] }>;
  failNextUserInsertWith?: Error;
  failNextInviteInsertWith?: Error;
}

function createStore(): FakeStore {
  return {
    users: [],
    accounts: [],
    invites: [],
    groups: [],
    groupMembers: [],
    apps: [],
    appUserAssignments: [],
    capturedUpdates: [],
    capturedSelects: [],
    capturedExecutes: [],
  };
}

function cloneStoreData(store: FakeStore) {
  return {
    users: structuredClone(store.users),
    accounts: structuredClone(store.accounts),
    invites: structuredClone(store.invites),
    groups: structuredClone(store.groups),
    groupMembers: structuredClone(store.groupMembers),
    apps: structuredClone(store.apps),
    appUserAssignments: structuredClone(store.appUserAssignments),
  };
}

function extractInArrayParams(sqlText: string, params: unknown[]): string[] {
  if (sqlText.includes(" in ")) {
    return params.map(String);
  }
  return [];
}

function matchesInviteAtomicUpdate(
  row: UserInviteRow,
  sqlText: string,
  params: unknown[],
  now: Date,
): boolean {
  const tokenParam = params[0];
  if (sqlText.includes('"token_hash"') && row.tokenHash !== tokenParam) {
    return false;
  }
  if (sqlText.includes('"accepted_at" is null') && row.acceptedAt !== null) {
    return false;
  }
  if (sqlText.includes('"revoked_at" is null') && row.revokedAt !== null) {
    return false;
  }
  if (sqlText.includes('"expires_at" >')) {
    const compareRaw = params[params.length - 1];
    const compareDate =
      compareRaw instanceof Date
        ? compareRaw
        : typeof compareRaw === "string" || typeof compareRaw === "number"
          ? new Date(compareRaw)
          : now;
    if (!(row.expiresAt.getTime() > compareDate.getTime())) {
      return false;
    }
  }
  return true;
}

interface FakeExecutor {
  select: () => {
    from: (table: unknown) => {
      where: (clause: unknown) => unknown;
      limit: (n: number) => Promise<unknown[]>;
      then: <TResult1 = unknown[], TResult2 = never>(
        onFulfilled?: ((value: unknown[]) => TResult1 | PromiseLike<TResult1>) | null,
        onRejected?: ((reason: unknown) => TResult2 | PromiseLike<TResult2>) | null,
      ) => Promise<TResult1 | TResult2>;
    };
  };
  insert: (table: unknown) => {
    values: (rawValues: Record<string, unknown> | Array<Record<string, unknown>>) => {
      onConflictDoNothing: () => Promise<void>;
      then: <TResult1 = void, TResult2 = never>(
        onFulfilled?: ((value: void) => TResult1 | PromiseLike<TResult1>) | null,
        onRejected?: ((reason: unknown) => TResult2 | PromiseLike<TResult2>) | null,
      ) => Promise<TResult1 | TResult2>;
    };
  };
  update: (table: unknown) => {
    set: (values: Record<string, unknown>) => {
      where: (clause: unknown) => {
        returning: () => Promise<UserInviteRow[]>;
      };
    };
  };
  execute: (query: unknown) => Promise<void>;
  transaction: <T>(fn: (tx: FakeExecutor) => Promise<T>) => Promise<T>;
}

function createFakeDb(store: FakeStore): FakeExecutor {
  let txChain = Promise.resolve();

  function buildExecutor(): FakeExecutor {
    return {
      select() {
        return {
          from(table: unknown) {
            let whereArg: unknown;
            const resolveRows = (): unknown[] => {
              const { sql: sqlText, params } = compileWhere(whereArg);
              store.capturedSelects.push({ table, sql: sqlText, params });

              if (table === user) {
                if (sqlText.includes('"system_role" =')) {
                  return store.users.filter((u) => u.systemRole === params[0]);
                }
                if (sqlText.includes("lower(trim(") || sqlText.includes('"email" =')) {
                  const target = String(params[0] ?? "");
                  return store.users.filter(
                    (u) => normalizeEmail(u.email) === normalizeEmail(target),
                  );
                }
                return [...store.users];
              }

              if (table === userInvites) {
                return store.invites.filter((inv) => {
                  if (sqlText.includes('"token_hash" =') && inv.tokenHash !== params[0]) {
                    return false;
                  }
                  if (sqlText.includes("lower(trim(") || sqlText.includes('"email" =')) {
                    const emailParam = String(params[0] ?? "");
                    if (normalizeEmail(inv.email) !== normalizeEmail(emailParam)) {
                      return false;
                    }
                  }
                  if (sqlText.includes('"accepted_at" is null') && inv.acceptedAt !== null) {
                    return false;
                  }
                  if (sqlText.includes('"revoked_at" is null') && inv.revokedAt !== null) {
                    return false;
                  }
                  if (sqlText.includes('"expires_at" >')) {
                    const compareRaw = params[params.length - 1];
                    const compareDate =
                      compareRaw instanceof Date
                        ? compareRaw
                        : typeof compareRaw === "string" || typeof compareRaw === "number"
                          ? new Date(compareRaw)
                          : new Date();
                    if (!(inv.expiresAt.getTime() > compareDate.getTime())) {
                      return false;
                    }
                  }
                  return true;
                });
              }

              if (table === groups) {
                const ids = extractInArrayParams(sqlText, params);
                return ids.length > 0
                  ? store.groups.filter((g) => ids.includes(g.id))
                  : [...store.groups];
              }

              if (table === portalApps) {
                const ids = extractInArrayParams(sqlText, params);
                return ids.length > 0
                  ? store.apps.filter((a) => ids.includes(a.id))
                  : [...store.apps];
              }

              return [];
            };

            const query = {
              where(clause: unknown) {
                whereArg = clause;
                return query;
              },
              limit(n: number) {
                return Promise.resolve(resolveRows().slice(0, n));
              },
              then<TResult1 = unknown[], TResult2 = never>(
                onFulfilled?: ((value: unknown[]) => TResult1 | PromiseLike<TResult1>) | null,
                onRejected?: ((reason: unknown) => TResult2 | PromiseLike<TResult2>) | null,
              ) {
                return Promise.resolve(resolveRows()).then(onFulfilled, onRejected);
              },
            };

            return query;
          },
        };
      },

      insert(table: unknown) {
        return {
          values(rawValues: Record<string, unknown> | Array<Record<string, unknown>>) {
            const rows = Array.isArray(rawValues) ? rawValues : [rawValues];
            const exec = async () => {
              if (table === user) {
                if (store.failNextUserInsertWith) {
                  const err = store.failNextUserInsertWith;
                  store.failNextUserInsertWith = undefined;
                  throw err;
                }
                for (const row of rows) {
                  const email = String(row.email);
                  if (store.users.some((u) => u.email === email)) {
                    const dupErr = new Error("duplicate key value violates unique constraint") as Error & {
                      code: string;
                    };
                    dupErr.code = "23505";
                    throw dupErr;
                  }
                  const now = new Date();
                  store.users.push({
                    id: String(row.id),
                    name: String(row.name),
                    email,
                    emailVerified: Boolean(row.emailVerified ?? false),
                    image: (row.image as string | null) ?? null,
                    createdAt: now,
                    updatedAt: now,
                    twoFactorEnabled: Boolean(row.twoFactorEnabled ?? false),
                    userType: (row.userType as UserRow["userType"]) ?? "internal",
                    systemRole: (row.systemRole as UserRow["systemRole"]) ?? "user",
                    status: (row.status as UserRow["status"]) ?? "invited",
                  });
                }
              } else if (table === account) {
                store.accounts.push(...rows);
              } else if (table === userInvites) {
                if (store.failNextInviteInsertWith) {
                  const err = store.failNextInviteInsertWith;
                  store.failNextInviteInsertWith = undefined;
                  throw err;
                }
                const now = new Date();
                for (const row of rows) {
                  store.invites.push({
                    id: String(row.id),
                    email: String(row.email),
                    name: String(row.name),
                    userType: (row.userType as UserInviteRow["userType"]) ?? "internal",
                    systemRole: (row.systemRole as UserInviteRow["systemRole"]) ?? "user",
                    tokenHash: String(row.tokenHash),
                    presetGroupIds: (row.presetGroupIds as string[]) ?? [],
                    presetAppRoles:
                      (row.presetAppRoles as UserInviteRow["presetAppRoles"]) ?? [],
                    invitedBy: (row.invitedBy as string | null) ?? null,
                    expiresAt: row.expiresAt as Date,
                    acceptedAt: (row.acceptedAt as Date | null) ?? null,
                    revokedAt: (row.revokedAt as Date | null) ?? null,
                    createdAt: now,
                  });
                }
              } else if (table === groupMembers) {
                store.groupMembers.push(...rows);
              } else if (table === appUserAssignments) {
                store.appUserAssignments.push(...rows);
              }
            };

            return {
              onConflictDoNothing() {
                return exec();
              },
              then<TResult1 = void, TResult2 = never>(
                onFulfilled?: ((value: void) => TResult1 | PromiseLike<TResult1>) | null,
                onRejected?: ((reason: unknown) => TResult2 | PromiseLike<TResult2>) | null,
              ) {
                return exec().then(onFulfilled, onRejected);
              },
            };
          },
        };
      },

      update(table: unknown) {
        return {
          set(values: Record<string, unknown>) {
            return {
              where(clause: unknown) {
                return {
                  async returning() {
                    const { sql: sqlText, params } = compileWhere(clause);
                    store.capturedUpdates.push({ set: values, sql: sqlText, params });
                    if (table !== userInvites) {
                      return [];
                    }
                    const now = new Date();
                    const updated: UserInviteRow[] = [];
                    for (const row of store.invites) {
                      if (matchesInviteAtomicUpdate(row, sqlText, params, now)) {
                        if ("acceptedAt" in values) {
                          row.acceptedAt = values.acceptedAt as Date | null;
                        }
                        updated.push({ ...row });
                      }
                    }
                    return updated;
                  },
                };
              },
            };
          },
        };
      },

      async execute(query: unknown): Promise<void> {
        const compiled = compileWhere(query);
        store.capturedExecutes.push(compiled);
      },

      async transaction<T>(fn: (tx: FakeExecutor) => Promise<T>): Promise<T> {
        let release!: () => void;
        const previous = txChain;
        txChain = new Promise<void>((resolve) => {
          release = resolve;
        });
        await previous;
        const snapshot = cloneStoreData(store);
        try {
          return await fn(buildExecutor());
        } catch (err) {
          store.users = snapshot.users;
          store.accounts = snapshot.accounts;
          store.invites = snapshot.invites;
          store.groups = snapshot.groups;
          store.groupMembers = snapshot.groupMembers;
          store.apps = snapshot.apps;
          store.appUserAssignments = snapshot.appUserAssignments;
          throw err;
        } finally {
          release();
        }
      },
    };
  }

  return buildExecutor();
}

function makeGroup(overrides: Partial<GroupRow> = {}): GroupRow {
  const now = new Date();
  return {
    id: overrides.id ?? "grp-1",
    slug: overrides.slug ?? "group-1",
    name: overrides.name ?? "Group 1",
    description: overrides.description ?? null,
    groupType: overrides.groupType ?? "internal",
    createdAt: now,
    updatedAt: now,
  };
}

function makeApp(overrides: Partial<PortalAppRow> = {}): PortalAppRow {
  const now = new Date();
  return {
    id: overrides.id ?? "app-1",
    slug: overrides.slug ?? "app-1",
    name: overrides.name ?? "App 1",
    description: overrides.description ?? null,
    category: overrides.category ?? "Umum",
    stackLabel: overrides.stackLabel ?? "Next.js",
    iconText: overrides.iconText ?? "A1",
    iconUrl: overrides.iconUrl ?? null,
    accentColor: overrides.accentColor ?? "#0F5132",
    mode: overrides.mode ?? "sso",
    audience: overrides.audience ?? "internal_only",
    launchUrl: overrides.launchUrl ?? "https://app.example.com",
    oauthClientId: overrides.oauthClientId ?? "client-1",
    allowOfflineAccess: overrides.allowOfflineAccess ?? false,
    availableRoles: overrides.availableRoles ?? ["admin", "member"],
    defaultRole: overrides.defaultRole ?? "member",
    status: overrides.status ?? "active",
    sortOrder: overrides.sortOrder ?? 0,
    createdAt: now,
    updatedAt: now,
  };
}

function makeInvite(overrides: Partial<UserInviteRow> = {}): UserInviteRow {
  const now = new Date();
  return {
    id: overrides.id ?? "inv-1",
    email: overrides.email ?? "user@example.com",
    name: overrides.name ?? "User Satu",
    userType: overrides.userType ?? "internal",
    systemRole: overrides.systemRole ?? "user",
    tokenHash: overrides.tokenHash ?? hashInviteToken("valid-raw-token"),
    presetGroupIds: overrides.presetGroupIds ?? [],
    presetAppRoles: overrides.presetAppRoles ?? [],
    invitedBy: overrides.invitedBy ?? "sa-1",
    expiresAt: overrides.expiresAt ?? new Date(now.getTime() + 72 * 60 * 60 * 1000),
    acceptedAt: overrides.acceptedAt ?? null,
    revokedAt: overrides.revokedAt ?? null,
    createdAt: now,
  };
}

function makeUser(overrides: Partial<UserRow> = {}): UserRow {
  const now = new Date();
  return {
    id: overrides.id ?? "usr-1",
    name: overrides.name ?? "Existing User",
    email: overrides.email ?? "existing@example.com",
    emailVerified: overrides.emailVerified ?? true,
    image: overrides.image ?? null,
    createdAt: now,
    updatedAt: now,
    twoFactorEnabled: overrides.twoFactorEnabled ?? false,
    userType: overrides.userType ?? "internal",
    systemRole: overrides.systemRole ?? "user",
    status: overrides.status ?? "active",
  };
}

function setBaseEnv(overrides: Record<string, string | undefined> = {}) {
  resetEnvCache();
  const mutableEnv = process.env as Record<string, string | undefined>;
  mutableEnv.NODE_ENV = "test";
  mutableEnv.APP_URL = "https://sso.example.com";
  mutableEnv.DATABASE_URL = "postgresql://postgres:secret@localhost:5432/sso_oki";
  mutableEnv.BETTER_AUTH_SECRET = "a".repeat(40);
  mutableEnv.SSO_BRAND_NAME = "SSO Oki";
  mutableEnv.MAIL_TRANSPORT = "smtp";
  mutableEnv.MAIL_FROM = "SSO Oki <noreply@example.com>";
  mutableEnv.SMTP_HOST = "smtp.example.com";
  mutableEnv.SMTP_PORT = "587";
  mutableEnv.SMTP_SECURE = "false";
  delete mutableEnv.SMTP_USER;
  delete mutableEnv.SMTP_PASS;
  delete mutableEnv.RESEND_API_KEY;

  for (const [key, value] of Object.entries(overrides)) {
    if (value === undefined) {
      delete mutableEnv[key];
    } else {
      mutableEnv[key] = value;
    }
  }
}

describe("normalizeEmail and hashInviteToken", () => {
  it("Review Focus #2: normalizes mixed-case and whitespace-padded emails", () => {
    expect(normalizeEmail(" Budi@Client.CO.ID ")).toBe("budi@client.co.id");
    expect(normalizeEmail("\tAlice.Example@DOMAIN.id\n")).toBe("alice.example@domain.id");
    expect(normalizeEmail("oki@example.com")).toBe("oki@example.com");
  });

  it("produces deterministic SHA-256 hex digest distinct from raw token", () => {
    const raw = crypto.randomBytes(32).toString("base64url");
    const first = hashInviteToken(raw);
    const second = hashInviteToken(raw);
    const other = hashInviteToken(`${raw}x`);

    expect(first).toBe(second);
    expect(first).toMatch(/^[a-f0-9]{64}$/);
    expect(first).not.toBe(raw);
    expect(first).not.toBe(other);
  });
});

describe("createInvite", () => {
  beforeEach(() => {
    setBaseEnv();
  });

  it("rejects external invite with admin or super_admin systemRole (even for super_admin)", async () => {
    const store = createStore();
    const deps = {
      db: createFakeDb(store) as never,
      writeAuditLog: vi.fn().mockResolvedValue(undefined),
    };

    for (const systemRole of ["admin", "super_admin"] as const) {
      await expect(
        createInvite(
          {
            email: "ext@client.co.id",
            name: "Ext User",
            userType: "external",
            systemRole,
          },
          { userId: "sa-1", systemRole: "super_admin" },
          undefined,
          deps,
        ),
      ).rejects.toBeInstanceOf(PolicyError);
    }
    expect(store.invites).toHaveLength(0);
  });

  it("rejects regular admin inviting admin or super_admin, and rejects regular user", async () => {
    const store = createStore();
    const deps = {
      db: createFakeDb(store) as never,
      writeAuditLog: vi.fn().mockResolvedValue(undefined),
    };

    await expect(
      createInvite(
        { email: "a@example.com", name: "Admin", userType: "internal", systemRole: "admin" },
        { userId: "adm-1", systemRole: "admin" },
        undefined,
        deps,
      ),
    ).rejects.toBeInstanceOf(PolicyError);

    await expect(
      createInvite(
        { email: "u@example.com", name: "User", userType: "internal" },
        { userId: "usr-1", systemRole: "user" },
        undefined,
        deps,
      ),
    ).rejects.toBeInstanceOf(PolicyError);
  });

  it("rejects external invite with internal preset groups or internal_only preset apps", async () => {
    const store = createStore();
    store.groups.push(makeGroup({ id: "g-int", groupType: "internal" }));
    store.apps.push(makeApp({ id: "a-int", audience: "internal_only", availableRoles: ["member"] }));
    const deps = {
      db: createFakeDb(store) as never,
      writeAuditLog: vi.fn().mockResolvedValue(undefined),
    };

    await expect(
      createInvite(
        {
          email: "budi@client.co.id",
          name: "Budi",
          userType: "external",
          presetGroupIds: ["g-int"],
        },
        { userId: "sa-1", systemRole: "super_admin" },
        undefined,
        deps,
      ),
    ).rejects.toBeInstanceOf(PolicyError);

    await expect(
      createInvite(
        {
          email: "budi@client.co.id",
          name: "Budi",
          userType: "external",
          presetAppRoles: [{ appId: "a-int", role: "member" }],
        },
        { userId: "sa-1", systemRole: "super_admin" },
        undefined,
        deps,
      ),
    ).rejects.toBeInstanceOf(PolicyError);
  });

  it("rejects duplicate active user and duplicate active pending invite using normalized email", async () => {
    const store = createStore();
    store.users.push(makeUser({ email: "budi@client.co.id", status: "active" }));
    store.invites.push(makeInvite({ email: "siti@client.co.id" }));
    const deps = {
      db: createFakeDb(store) as never,
      writeAuditLog: vi.fn().mockResolvedValue(undefined),
    };

    await expect(
      createInvite(
        {
          email: " Budi@Client.CO.ID ",
          name: "Budi",
          userType: "external",
        },
        { userId: "sa-1", systemRole: "super_admin" },
        undefined,
        deps,
      ),
    ).rejects.toMatchObject({ name: "InviteError", status: 409, code: "USER_ALREADY_EXISTS" });

    await expect(
      createInvite(
        {
          email: " SITI@CLIENT.CO.ID ",
          name: "Siti",
          userType: "external",
        },
        { userId: "sa-1", systemRole: "super_admin" },
        undefined,
        deps,
      ),
    ).rejects.toMatchObject({ name: "InviteError", status: 409, code: "INVITE_ALREADY_EXISTS" });
  });

  it("validates preset group/app existence, archived apps, and role membership", async () => {
    const store = createStore();
    store.apps.push(
      makeApp({ id: "a-arch", audience: "external_allowed", status: "archived" }),
      makeApp({ id: "a-ok", audience: "external_allowed", availableRoles: ["viewer"] }),
    );
    const deps = {
      db: createFakeDb(store) as never,
      writeAuditLog: vi.fn().mockResolvedValue(undefined),
    };

    await expect(
      createInvite(
        { email: "x@client.co.id", name: "X", userType: "external", presetGroupIds: ["missing"] },
        { userId: "sa-1", systemRole: "super_admin" },
        undefined,
        deps,
      ),
    ).rejects.toMatchObject({ name: "InviteError", status: 400 });

    await expect(
      createInvite(
        {
          email: "x@client.co.id",
          name: "X",
          userType: "external",
          presetAppRoles: [{ appId: "a-arch", role: "member" }],
        },
        { userId: "sa-1", systemRole: "super_admin" },
        undefined,
        deps,
      ),
    ).rejects.toMatchObject({ name: "InviteError", status: 400 });

    await expect(
      createInvite(
        {
          email: "x@client.co.id",
          name: "X",
          userType: "external",
          presetAppRoles: [{ appId: "a-ok", role: "admin" }],
        },
        { userId: "sa-1", systemRole: "super_admin" },
        undefined,
        deps,
      ),
    ).rejects.toMatchObject({ name: "InviteError", status: 400 });
  });

  it("stores only SHA-256 hash, normalizes email, sets 72h expiry, and audits without rawToken", async () => {
    const store = createStore();
    const fixedNow = new Date("2026-12-30T03:00:00.000Z");
    store.groups.push(makeGroup({ id: "g-ext", groupType: "external" }));
    store.apps.push(makeApp({ id: "a-ext", audience: "external_allowed", availableRoles: ["viewer"] }));
    const writeAuditLog = vi.fn().mockResolvedValue(undefined);

    const result = await createInvite(
      {
        email: " Budi@Client.CO.ID ",
        name: "  Budi Santoso  ",
        userType: "external",
        presetGroupIds: ["g-ext", "g-ext"],
        presetAppRoles: [{ appId: "a-ext", role: "viewer" }],
      },
      { userId: "sa-1", systemRole: "super_admin" },
      { ipAddress: "203.0.113.10", userAgent: "TestAgent/1.0" },
      { db: createFakeDb(store) as never, writeAuditLog, now: () => fixedNow },
    );

    expect(result.inviteUrl).toBe(
      `https://sso.example.com/accept-invite?token=${encodeURIComponent(result.rawToken)}`,
    );
    expect(result.expiresAt.getTime()).toBe(fixedNow.getTime() + 72 * 60 * 60 * 1000);
    expect(store.invites).toHaveLength(1);
    const saved = store.invites[0]!;
    expect(saved.email).toBe("budi@client.co.id");
    expect(saved.name).toBe("Budi Santoso");
    expect(saved.tokenHash).toBe(hashInviteToken(result.rawToken));
    expect(saved.tokenHash).not.toBe(result.rawToken);
    expect(saved.presetGroupIds).toEqual(["g-ext"]);

    expect(writeAuditLog).toHaveBeenCalledTimes(1);
    const auditSerialized = JSON.stringify(writeAuditLog.mock.calls[0]?.[0]);
    expect(auditSerialized).not.toContain(result.rawToken);
  });

  it("serializes concurrent createInvite calls inside a transaction with advisory lock", async () => {
    const store = createStore();
    const fixedNow = new Date("2026-12-30T03:00:00.000Z");
    const writeAuditLog = vi.fn().mockResolvedValue(undefined);
    const deps = {
      db: createFakeDb(store) as never,
      writeAuditLog,
      now: () => fixedNow,
    };

    const outcomes = await Promise.allSettled([
      createInvite(
        { email: " Race@Client.CO.ID ", name: "Race User", userType: "external" },
        { userId: "sa-1", systemRole: "super_admin" },
        undefined,
        deps,
      ),
      createInvite(
        { email: "race@client.co.id", name: "Race User", userType: "external" },
        { userId: "sa-1", systemRole: "super_admin" },
        undefined,
        deps,
      ),
    ]);

    const fulfilled = outcomes.filter((o) => o.status === "fulfilled");
    const rejected = outcomes.filter((o) => o.status === "rejected");
    expect(fulfilled).toHaveLength(1);
    expect(rejected).toHaveLength(1);
    expect(rejected[0]!.reason).toMatchObject({
      name: "InviteError",
      status: 409,
      code: "INVITE_ALREADY_EXISTS",
    });
    expect(store.invites).toHaveLength(1);
    expect(store.capturedExecutes[0]!.sql.toLowerCase()).toContain(
      "pg_advisory_xact_lock(hashtext(",
    );
    expect(store.capturedExecutes[0]!.params).toEqual(["user_invite:race@client.co.id"]);
  });

  it("maps 23505 on createInvite by constraint name instead of always blaming duplicate email", async () => {
    const store = createStore();
    const deps = {
      db: createFakeDb(store) as never,
      writeAuditLog: vi.fn().mockResolvedValue(undefined),
    };

    store.failNextInviteInsertWith = Object.assign(new Error("unique violation"), {
      cause: { code: "23505", constraint: "user_invites_token_hash_unique" },
    });
    await expect(
      createInvite(
        { email: "token@example.com", name: "Token User", userType: "internal" },
        { userId: "sa-1", systemRole: "super_admin" },
        undefined,
        deps,
      ),
    ).rejects.toMatchObject({
      name: "InviteError",
      status: 409,
      code: "INVITE_TOKEN_COLLISION",
    });

    store.failNextInviteInsertWith = Object.assign(new Error("unique violation"), {
      cause: { code: "23505", constraint: "user_invites_pkey" },
    });
    await expect(
      createInvite(
        { email: "id@example.com", name: "ID User", userType: "internal" },
        { userId: "sa-1", systemRole: "super_admin" },
        undefined,
        deps,
      ),
    ).rejects.toMatchObject({
      name: "InviteError",
      status: 409,
      code: "INVITE_ID_COLLISION",
    });

    const unknownPgErr = Object.assign(new Error("unexpected unique violation"), {
      cause: { code: "23505", constraint: "other_unknown_constraint" },
    });
    store.failNextInviteInsertWith = unknownPgErr;
    await expect(
      createInvite(
        { email: "unknown@example.com", name: "Unknown User", userType: "internal" },
        { userId: "sa-1", systemRole: "super_admin" },
        undefined,
        deps,
      ),
    ).rejects.toBe(unknownPgErr);

    store.failNextInviteInsertWith = Object.assign(new Error("email unique violation"), {
      cause: { code: "23505", constraint: "user_invites_active_email_unique" },
    });
    await expect(
      createInvite(
        { email: "email@example.com", name: "Email User", userType: "internal" },
        { userId: "sa-1", systemRole: "super_admin" },
        undefined,
        deps,
      ),
    ).rejects.toMatchObject({
      name: "InviteError",
      status: 409,
      code: "INVITE_ALREADY_EXISTS",
    });
  });
});

describe("verifyInviteToken", () => {
  it("returns preview for valid token and null for blank, unknown, expired, revoked, or accepted tokens", async () => {
    const store = createStore();
    const now = new Date("2026-12-30T03:00:00.000Z");
    store.invites.push(
      makeInvite({
        id: "inv-ok",
        email: " Budi@Client.CO.ID ",
        tokenHash: hashInviteToken("tok-ok"),
        expiresAt: new Date(now.getTime() + 60_000),
      }),
      makeInvite({
        id: "inv-exp",
        tokenHash: hashInviteToken("tok-exp"),
        expiresAt: new Date(now.getTime() - 1000),
      }),
      makeInvite({
        id: "inv-rev",
        tokenHash: hashInviteToken("tok-rev"),
        revokedAt: new Date(now.getTime() - 500),
        expiresAt: new Date(now.getTime() + 60_000),
      }),
      makeInvite({
        id: "inv-acc",
        tokenHash: hashInviteToken("tok-acc"),
        acceptedAt: new Date(now.getTime() - 500),
        expiresAt: new Date(now.getTime() + 60_000),
      }),
    );
    const deps = { db: createFakeDb(store) as never, now: () => now };

    const preview = await verifyInviteToken("tok-ok", deps);
    expect(preview).toEqual({
      inviteId: "inv-ok",
      email: "budi@client.co.id",
      name: "User Satu",
      userType: "internal",
      systemRole: "user",
      expiresAt: new Date(now.getTime() + 60_000),
    });
    expect(preview).not.toHaveProperty("tokenHash");

    expect(await verifyInviteToken("", deps)).toBeNull();
    expect(await verifyInviteToken("   ", deps)).toBeNull();
    expect(await verifyInviteToken("tok-missing", deps)).toBeNull();
    expect(await verifyInviteToken("tok-exp", deps)).toBeNull();
    expect(await verifyInviteToken("tok-rev", deps)).toBeNull();
    expect(await verifyInviteToken("tok-acc", deps)).toBeNull();
  });
});

describe("acceptInvite", () => {
  it("rejects passwords shorter than 12 characters with InviteError 400", async () => {
    const store = createStore();
    const deps = {
      db: createFakeDb(store) as never,
      writeAuditLog: vi.fn().mockResolvedValue(undefined),
    };

    await expect(
      acceptInvite("any-token", { name: "Budi", password: "short-pass!" }, undefined, deps),
    ).rejects.toMatchObject({ name: "InviteError", status: 400, code: "WEAK_PASSWORD" });
    expect(store.capturedUpdates).toHaveLength(0);
  });

  it("rejects passwords longer than 128 characters with InviteError 400 PASSWORD_TOO_LONG", async () => {
    const store = createStore();
    const deps = {
      db: createFakeDb(store) as never,
      writeAuditLog: vi.fn().mockResolvedValue(undefined),
    };

    await expect(
      acceptInvite("any-token", { name: "Budi", password: "a".repeat(129) }, undefined, deps),
    ).rejects.toMatchObject({ name: "InviteError", status: 400, code: "PASSWORD_TOO_LONG" });
    expect(store.capturedUpdates).toHaveLength(0);
  });

  it("rejects unknown (404), expired (410), revoked (410), and already-accepted (409) tokens", async () => {
    const store = createStore();
    const now = new Date("2026-12-30T03:00:00.000Z");
    store.invites.push(
      makeInvite({
        id: "inv-exp",
        tokenHash: hashInviteToken("tok-exp"),
        expiresAt: new Date(now.getTime() - 1000),
      }),
      makeInvite({
        id: "inv-rev",
        tokenHash: hashInviteToken("tok-rev"),
        revokedAt: new Date(now.getTime() - 1000),
        expiresAt: new Date(now.getTime() + 60_000),
      }),
      makeInvite({
        id: "inv-acc",
        tokenHash: hashInviteToken("tok-acc"),
        acceptedAt: new Date(now.getTime() - 1000),
        expiresAt: new Date(now.getTime() + 60_000),
      }),
    );
    const deps = {
      db: createFakeDb(store) as never,
      writeAuditLog: vi.fn().mockResolvedValue(undefined),
      now: () => now,
    };
    const validInput = { name: "Budi Santoso", password: "strong-password-123" };

    await expect(acceptInvite("tok-missing", validInput, undefined, deps)).rejects.toMatchObject({
      name: "InviteError",
      status: 404,
      code: "INVITE_NOT_FOUND",
    });
    await expect(acceptInvite("tok-exp", validInput, undefined, deps)).rejects.toMatchObject({
      name: "InviteError",
      status: 410,
      code: "INVITE_EXPIRED",
    });
    await expect(acceptInvite("tok-rev", validInput, undefined, deps)).rejects.toMatchObject({
      name: "InviteError",
      status: 410,
      code: "INVITE_REVOKED",
    });
    await expect(acceptInvite("tok-acc", validInput, undefined, deps)).rejects.toMatchObject({
      name: "InviteError",
      status: 409,
      code: "INVITE_ALREADY_ACCEPTED",
    });
  });

  it("Review Focus #3: atomically consumes invite once on concurrent replay and throws 409 for the loser", async () => {
    const store = createStore();
    const now = new Date("2026-12-30T03:00:00.000Z");
    const rawToken = "concurrent-token-123";
    store.groups.push(makeGroup({ id: "g-ext", groupType: "external" }));
    store.apps.push(makeApp({ id: "a-ext", audience: "external_allowed", availableRoles: ["viewer"] }));
    store.invites.push(
      makeInvite({
        id: "inv-race",
        email: " Budi@Client.CO.ID ",
        userType: "external",
        systemRole: "user",
        tokenHash: hashInviteToken(rawToken),
        presetGroupIds: ["g-ext"],
        presetAppRoles: [{ appId: "a-ext", role: "viewer" }],
        expiresAt: new Date(now.getTime() + 60_000),
      }),
    );

    const writeAuditLog = vi.fn().mockResolvedValue(undefined);
    const deps = {
      db: createFakeDb(store) as never,
      writeAuditLog,
      now: () => now,
    };
    const input = { name: "  Budi Santoso  ", password: "very-strong-password-456" };

    const outcomes = await Promise.allSettled([
      acceptInvite(rawToken, input, { ipAddress: "198.51.100.1", userAgent: "UA/1" }, deps),
      acceptInvite(rawToken, input, { ipAddress: "198.51.100.2", userAgent: "UA/2" }, deps),
    ]);

    const fulfilled = outcomes.filter((o) => o.status === "fulfilled");
    const rejected = outcomes.filter((o) => o.status === "rejected");

    expect(fulfilled).toHaveLength(1);
    expect(rejected).toHaveLength(1);
    expect(rejected[0]!.reason).toBeInstanceOf(InviteError);
    expect((rejected[0]!.reason as InviteError).status).toBe(409);
    expect((rejected[0]!.reason as InviteError).code).toBe("INVITE_ALREADY_ACCEPTED");

    // Verify atomic conditional UPDATE SQL predicates
    expect(store.capturedUpdates[0]!.sql).toContain('"token_hash" =');
    expect(store.capturedUpdates[0]!.sql).toContain('"accepted_at" is null');
    expect(store.capturedUpdates[0]!.sql).toContain('"revoked_at" is null');
    expect(store.capturedUpdates[0]!.sql).toContain('"expires_at" >');

    // Verify created user & Better Auth credential account
    expect(store.users).toHaveLength(1);
    expect(store.accounts).toHaveLength(1);
    const createdUser = store.users[0]!;
    const createdAccount = store.accounts[0]!;

    expect(createdUser.email).toBe("budi@client.co.id");
    expect(createdUser.name).toBe("Budi Santoso");
    expect(createdUser.status).toBe("active");
    expect(createdUser.emailVerified).toBe(true);
    expect(createdUser.twoFactorEnabled).toBe(false);
    expect(createdAccount.providerId).toBe("credential");
    expect(createdAccount.accountId).toBe(createdUser.id);
    expect(createdAccount.userId).toBe(createdUser.id);
    expect(
      await verifyPassword({
        hash: String(createdAccount.password),
        password: input.password,
      }),
    ).toBe(true);

    // Presets applied
    expect(store.groupMembers).toHaveLength(1);
    expect(store.appUserAssignments).toHaveLength(1);

    // Audit never leaks raw token or password
    expect(writeAuditLog).toHaveBeenCalledTimes(1);
    const auditSerialized = JSON.stringify(writeAuditLog.mock.calls[0]?.[0]);
    expect(auditSerialized).not.toContain(rawToken);
    expect(auditSerialized).not.toContain(input.password);
  });

  it("rolls back consumed invite if email already exists or Postgres returns 23505", async () => {
    const store = createStore();
    const now = new Date("2026-12-30T03:00:00.000Z");
    const rawToken = "dup-race-token";
    store.invites.push(
      makeInvite({
        id: "inv-dup",
        email: "dup@example.com",
        tokenHash: hashInviteToken(rawToken),
        expiresAt: new Date(now.getTime() + 60_000),
      }),
    );
    const pgErr = Object.assign(new Error("unique violation"), {
      cause: { code: "23505" },
    });
    store.failNextUserInsertWith = pgErr;

    const deps = {
      db: createFakeDb(store) as never,
      writeAuditLog: vi.fn().mockResolvedValue(undefined),
      now: () => now,
    };

    await expect(
      acceptInvite(rawToken, { name: "Dup User", password: "very-strong-password-456" }, undefined, deps),
    ).rejects.toMatchObject({ name: "InviteError", status: 409, code: "USER_ALREADY_EXISTS" });
    expect(store.invites[0]!.acceptedAt).toBeNull();
    expect(store.users).toHaveLength(0);
  });

  it("enforces audience isolation defense-in-depth inside acceptInvite if group changed to internal", async () => {
    const store = createStore();
    const now = new Date("2026-12-30T03:00:00.000Z");
    store.groups.push(makeGroup({ id: "g-now-int", groupType: "internal" }));
    store.invites.push(
      makeInvite({
        id: "inv-drift",
        userType: "external",
        systemRole: "user",
        tokenHash: hashInviteToken("drift-token"),
        presetGroupIds: ["g-now-int"],
        expiresAt: new Date(now.getTime() + 60_000),
      }),
    );

    await expect(
      acceptInvite(
        "drift-token",
        { name: "Ext User", password: "very-strong-password-456" },
        undefined,
        {
          db: createFakeDb(store) as never,
          writeAuditLog: vi.fn().mockResolvedValue(undefined),
          now: () => now,
        },
      ),
    ).rejects.toBeInstanceOf(PolicyError);
    expect(store.invites[0]!.acceptedAt).toBeNull();
    expect(store.users).toHaveLength(0);
  });
});

describe("transactional mailer", () => {
  beforeEach(() => {
    setBaseEnv();
    mockSendMail.mockReset().mockResolvedValue({ messageId: "msg-1" });
    mockCreateTransport.mockClear();
  });

  it("requires SMTP_HOST when MAIL_TRANSPORT=smtp and sends sanitized SMTP email", async () => {
    setBaseEnv({ MAIL_TRANSPORT: "smtp", SMTP_HOST: undefined });
    await expect(
      sendTransactionalEmail({
        to: "budi@example.com",
        subject: "Halo",
        text: "Tes",
        html: "<p>Tes</p>",
      }),
    ).rejects.toThrow(/SMTP_HOST/);

    setBaseEnv({ MAIL_TRANSPORT: "smtp", SMTP_HOST: "smtp.example.com" });
    await sendTransactionalEmail({
      to: "budi@example.com\r\nBcc:evil@example.com",
      subject: "Halo\r\nInjected:1",
      text: "Tes",
      html: "<p>Tes</p>",
    });

    expect(mockCreateTransport).toHaveBeenCalledTimes(1);
    const mailArgs = mockSendMail.mock.calls[0]?.[0] as Record<string, string>;
    expect(mailArgs.to).not.toMatch(/[\r\n]/);
    expect(mailArgs.subject).not.toMatch(/[\r\n]/);
  });

  it("requires RESEND_API_KEY when MAIL_TRANSPORT=resend and posts safely to Resend API", async () => {
    setBaseEnv({ MAIL_TRANSPORT: "resend", RESEND_API_KEY: undefined });
    await expect(
      sendTransactionalEmail({
        to: "budi@example.com",
        subject: "Halo",
        text: "Tes",
        html: "<p>Tes</p>",
      }),
    ).rejects.toThrow(/RESEND_API_KEY/);

    setBaseEnv({ MAIL_TRANSPORT: "resend", RESEND_API_KEY: "re_secret_test_key" });
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(
      new Response(JSON.stringify({ id: "res-1" }), { status: 200 }),
    );

    await sendTransactionalEmail({
      to: "budi@example.com",
      subject: "Uji Resend",
      text: "Halo",
      html: "<p>Halo</p>",
    });

    expect(fetchSpy).toHaveBeenCalledWith(
      "https://api.resend.com/emails",
      expect.objectContaining({
        method: "POST",
        headers: expect.objectContaining({
          Authorization: "Bearer re_secret_test_key",
        }),
      }),
    );

    fetchSpy.mockResolvedValueOnce(
      new Response("internal secret leak", { status: 502 }),
    );
    await expect(
      sendTransactionalEmail({
        to: "budi@example.com",
        subject: "Uji Gagal",
        text: "Halo",
        html: "<p>Halo</p>",
      }),
    ).rejects.toThrow(/502/);
  });

  it("renders HTML-escaped Indonesian templates and rejects non-HTTP(S) URLs without logging secrets", async () => {
    const consoleSpy = vi.spyOn(console, "log").mockImplementation(() => {});
    const rawInviteToken = "super-secret-invite-token-xyz";
    const otpCode = "492817";

    await sendInviteEmail({
      to: "budi@example.com",
      name: '<script>alert("xss")</script>',
      inviteUrl: `https://sso.example.com/accept-invite?token=${rawInviteToken}`,
      expiresAt: new Date("2027-01-02T03:00:00.000Z"),
      invitedByName: 'Oki & "Tim"',
    });

    const inviteMsg = mockSendMail.mock.calls[0]?.[0] as Record<string, string>;
    expect(inviteMsg.subject).toContain("Undangan");
    expect(inviteMsg.html).toContain("&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;");
    expect(inviteMsg.html).not.toContain("<script>");
    expect(inviteMsg.html).toContain("Oki &amp; &quot;Tim&quot;");

    await sendMagicLinkEmail({
      to: "budi@example.com",
      url: "https://sso.example.com/magic?t=abc&x=1",
    });
    expect((mockSendMail.mock.calls[1]?.[0] as Record<string, string>).subject).toContain("Tautan masuk");

    await sendEmailOtpEmail({
      to: "budi@example.com",
      otp: otpCode,
      purpose: "sign-in",
    });
    expect((mockSendMail.mock.calls[2]?.[0] as Record<string, string>).html).toContain(otpCode);

    await sendPasswordResetEmail({
      to: "budi@example.com",
      url: "https://sso.example.com/reset?t=xyz",
      name: "Budi <b>Test</b>",
    });
    const resetMsg = mockSendMail.mock.calls[3]?.[0] as Record<string, string>;
    expect(resetMsg.html).toContain("Budi &lt;b&gt;Test&lt;/b&gt;");
    expect(resetMsg.html).not.toContain("<b>Test</b>");

    await expect(
      sendMagicLinkEmail({
        to: "budi@example.com",
        url: "javascript:alert(1)",
      }),
    ).rejects.toThrow(/http/i);

    const logged = JSON.stringify(consoleSpy.mock.calls);
    expect(logged).not.toContain(rawInviteToken);
    expect(logged).not.toContain(otpCode);
  });
});

describe("seedInitialSuperAdmin", () => {
  it("creates active verified super_admin with Better Auth password hash when count === 0", async () => {
    const store = createStore();
    const writeAuditLog = vi.fn().mockResolvedValue(undefined);
    const password = "SuperStrongSeedPassword123!";

    const res = await seedInitialSuperAdmin({
      env: {
        SEED_ADMIN_EMAIL: " Owner@Example.COM ",
        SEED_ADMIN_NAME: "  Oki Winarto  ",
        SEED_ADMIN_PASSWORD: password,
      },
      db: createFakeDb(store) as never,
      writeAuditLog,
    });

    expect(res).toEqual({ created: true, email: "owner@example.com" });
    expect(store.users).toHaveLength(1);
    const admin = store.users[0]!;
    expect(admin.email).toBe("owner@example.com");
    expect(admin.name).toBe("Oki Winarto");
    expect(admin.userType).toBe("internal");
    expect(admin.systemRole).toBe("super_admin");
    expect(admin.status).toBe("active");
    expect(admin.emailVerified).toBe(true);
    expect(admin.twoFactorEnabled).toBe(false);

    expect(store.accounts).toHaveLength(1);
    const cred = store.accounts[0]!;
    expect(cred.providerId).toBe("credential");
    expect(cred.accountId).toBe(admin.id);
    expect(await verifyPassword({ hash: String(cred.password), password })).toBe(true);

    const auditSerialized = JSON.stringify(writeAuditLog.mock.calls[0]?.[0]);
    expect(auditSerialized).not.toContain(password);
  });

  it("rejects password shorter than 12 characters without echoing password", async () => {
    const store = createStore();
    const weak = "shortpass!";

    await expect(
      seedInitialSuperAdmin({
        env: {
          SEED_ADMIN_EMAIL: "owner@example.com",
          SEED_ADMIN_NAME: "Oki",
          SEED_ADMIN_PASSWORD: weak,
        },
        db: createFakeDb(store) as never,
        writeAuditLog: vi.fn().mockResolvedValue(undefined),
      }),
    ).rejects.toThrow(/12/);
    expect(store.users).toHaveLength(0);
  });

  it("rejects password longer than 128 characters without echoing password", async () => {
    const store = createStore();
    const tooLong = "x".repeat(129);

    let thrownMessage = "";
    try {
      await seedInitialSuperAdmin({
        env: {
          SEED_ADMIN_EMAIL: "owner@example.com",
          SEED_ADMIN_NAME: "Oki",
          SEED_ADMIN_PASSWORD: tooLong,
        },
        db: createFakeDb(store) as never,
        writeAuditLog: vi.fn().mockResolvedValue(undefined),
      });
    } catch (err) {
      thrownMessage = err instanceof Error ? err.message : String(err);
    }

    expect(thrownMessage).toMatch(/128/);
    expect(thrownMessage).not.toContain(tooLong);
    expect(store.users).toHaveLength(0);
  });

  it("is idempotent when a super_admin already exists even without SEED_ADMIN_* env vars", async () => {
    const store = createStore();
    store.users.push(makeUser({ id: "sa-existing", systemRole: "super_admin", email: "sa@example.com" }));

    const res = await seedInitialSuperAdmin({
      env: {},
      db: createFakeDb(store) as never,
      writeAuditLog: vi.fn().mockResolvedValue(undefined),
    });

    expect(res).toEqual({ created: false });
    expect(store.users).toHaveLength(1);
  });

  it("rejects when SEED_ADMIN_EMAIL already belongs to a non-super_admin user", async () => {
    const store = createStore();
    store.users.push(makeUser({ id: "u-existing", systemRole: "user", email: "owner@example.com" }));

    await expect(
      seedInitialSuperAdmin({
        env: {
          SEED_ADMIN_EMAIL: "Owner@Example.com",
          SEED_ADMIN_NAME: "Oki",
          SEED_ADMIN_PASSWORD: "SuperStrongSeedPassword123!",
        },
        db: createFakeDb(store) as never,
        writeAuditLog: vi.fn().mockResolvedValue(undefined),
      }),
    ).rejects.toThrow(/already exists/i);
  });
});
