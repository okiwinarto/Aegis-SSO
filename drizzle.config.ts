import fs from "node:fs";
import { defineConfig } from "drizzle-kit";

if (fs.existsSync(".env")) {
  process.loadEnvFile(".env");
}

const isOfflineCommand = process.argv.some((arg) => arg === "generate" || arg === "check");
const databaseUrl = process.env.DATABASE_URL?.trim();

if (!databaseUrl && !isOfflineCommand) {
  throw new Error(
    "DATABASE_URL is required for Drizzle database commands. Set it in your environment or .env file.",
  );
}

export default defineConfig({
  schema: "./src/db/schema/index.ts",
  out: "./drizzle",
  dialect: "postgresql",
  dbCredentials: {
    url: databaseUrl ?? "",
  },
  strict: true,
  verbose: true,
});
