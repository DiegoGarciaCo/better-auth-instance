// Creates or updates the tables: Better Auth's (from the plugins in auth.ts) and ours (db.ts).
import { getMigrations } from "better-auth/db/migration";
import { createAuth } from "./auth.js";
import { createPool, extraSQL } from "./db.js";
import { loadEnv } from "./env.js";
import { LogMailer } from "./mail.js";
import { LogTexter } from "./sms.js";

export async function migrate(pool: import("pg").Pool, auth: ReturnType<typeof createAuth>) {
  const { runMigrations, toBeCreated, toBeAdded } = await getMigrations(auth.options);
  if (toBeCreated.length || toBeAdded.length) {
    console.log(`identity: creating ${toBeCreated.map((t: { table: string }) => t.table).join(", ") || "no tables"}; adding columns to ${toBeAdded.map((t: { table: string }) => t.table).join(", ") || "none"}`);
  }
  await runMigrations();
  await pool.query(extraSQL);
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const env = loadEnv();
  const pool = createPool(env.databaseUrl);
  await migrate(pool, createAuth(env, pool, new LogTexter(), new LogMailer()));
  await pool.end();
  console.log("identity: migrated");
}
