import { drizzle, type NodePgDatabase } from "drizzle-orm/node-postgres";
import { Pool } from "pg";
import { getEnv } from "@/lib/env";
import * as schema from "./schema";

export type Database = NodePgDatabase<typeof schema>;

declare global {
  var __ssoOkiPool: Pool | undefined;
  var __ssoOkiDb: Database | undefined;
}

function getOrCreatePool(): Pool {
  if (!globalThis.__ssoOkiPool) {
    const instance = new Pool({
      connectionString: getEnv().DATABASE_URL,
      max: 10,
      idleTimeoutMillis: 30_000,
      connectionTimeoutMillis: 5_000,
    });
    instance.on("error", (err) => {
      const code =
        "code" in err && typeof err.code === "string" ? err.code : undefined;
      console.error("[db] Unexpected idle PostgreSQL client error", {
        name: err.name,
        ...(code ? { code } : {}),
      });
    });
    globalThis.__ssoOkiPool = instance;
  }
  return globalThis.__ssoOkiPool;
}

function getOrCreateDb(): Database {
  if (!globalThis.__ssoOkiDb) {
    globalThis.__ssoOkiDb = drizzle(getOrCreatePool(), { schema });
  }
  return globalThis.__ssoOkiDb;
}

// Lazy proxies keep module imports safe during build/tests when DATABASE_URL is unset
export const pool: Pool = new Proxy({} as Pool, {
  get(_target, prop) {
    if (prop === "then") return undefined;
    const instance = getOrCreatePool();
    const value = Reflect.get(instance, prop, instance);
    return typeof value === "function" ? value.bind(instance) : value;
  },
  has(_target, prop) {
    return Reflect.has(getOrCreatePool(), prop);
  },
});

export const db: Database = new Proxy({} as Database, {
  get(_target, prop) {
    if (prop === "then") return undefined;
    const instance = getOrCreateDb();
    const value = Reflect.get(instance, prop, instance);
    return typeof value === "function" ? value.bind(instance) : value;
  },
  has(_target, prop) {
    return Reflect.has(getOrCreateDb(), prop);
  },
});

export { schema };
