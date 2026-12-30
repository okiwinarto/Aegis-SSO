import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { drizzle } from "drizzle-orm/node-postgres";
import { migrate } from "drizzle-orm/node-postgres/migrator";
import pg from "pg";

const { Pool } = pg;

if (fs.existsSync(".env")) {
  process.loadEnvFile(".env");
}

const databaseUrl = process.env.DATABASE_URL?.trim();
if (!databaseUrl) {
  console.error(
    "[migrate] DATABASE_URL is required to run PostgreSQL migrations.",
  );
  process.exit(1);
}

const scriptDir = path.dirname(fileURLToPath(import.meta.url));
const migrationsFolder = path.resolve(scriptDir, "../drizzle");

if (!fs.existsSync(path.join(migrationsFolder, "meta/_journal.json"))) {
  console.error(
    `[migrate] Migration journal not found in ${migrationsFolder}.`,
  );
  process.exit(1);
}

const pool = new Pool({
  connectionString: databaseUrl,
  max: 1,
  connectionTimeoutMillis: 10_000,
});

try {
  await migrate(drizzle(pool), { migrationsFolder });
  console.log("[migrate] Database migrations applied successfully.");
} catch (err) {
  const name = err instanceof Error ? err.name : "UnknownError";
  const code =
    err instanceof Error && "code" in err && typeof err.code === "string"
      ? ` (${err.code})`
      : "";
  const message = err instanceof Error ? err.message : "Migration failed.";
  console.error(`[migrate] Failed [${name}${code}]: ${message}`);
  process.exitCode = 1;
} finally {
  await pool.end();
}
