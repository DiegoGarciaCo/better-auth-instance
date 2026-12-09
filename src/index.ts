import { serve } from "@hono/node-server";
import { createApp } from "./app.js";
import { createPool } from "./db.js";
import { loadEnv } from "./env.js";
import { migrate } from "./migrate.js";
import { LogTexter, NoTexter, Twilio } from "./sms.js";

const env = loadEnv();
const pool = createPool(env.databaseUrl);
const texter = env.twilioSid
  ? new Twilio(env.twilioSid, env.twilioToken, env.twilioFrom, env.twilioApiUrl)
  : env.production
    ? new NoTexter()
    : new LogTexter();
if (!env.twilioSid) console.warn(env.production ? "identity: Twilio isn't set; sign-in codes can't be texted" : "identity: codes are logged, not texted");
const { app, auth } = createApp(env, pool, texter);

// Tables are created or updated on start (Better Auth's migration is additive).
await migrate(pool, auth);

// Old texts and expired codes.
setInterval(() => {
  pool.query(`DELETE FROM sms_log WHERE sent_at < now() - interval '2 days'`).catch(console.error);
  pool.query(`DELETE FROM verification WHERE "expiresAt" < now() - interval '1 day'`).catch(console.error);
}, 60 * 60 * 1000).unref();

process.on("unhandledRejection", (err) => console.error("unhandled rejection", err));

serve({ fetch: app.fetch, port: env.port }, (info) => {
  console.log(`identity listening on :${info.port}`);
});
