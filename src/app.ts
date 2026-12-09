import { Hono } from "hono";
import { cors } from "hono/cors";
import type { Pool } from "pg";
import { createAuth } from "./auth.js";
import type { Env } from "./env.js";
import { internalRoutes } from "./internal.js";
import { LogMailer, type Mailer } from "./mail.js";
import type { Texter } from "./sms.js";

/** The whole service: Better Auth at /api/auth/*, the apps' internal API at /internal/*. */
export function createApp(env: Env, pool: Pool, texter: Texter, mailer: Mailer = new LogMailer()) {
  const auth = createAuth(env, pool, texter, mailer);
  const app = new Hono();

  // Native apps send no Origin; browsers (the dashboard) need CORS with the token headers exposed.
  app.use(
    "/api/auth/*",
    cors({
      origin: env.trustedOrigins,
      allowHeaders: ["Content-Type", "Authorization"],
      allowMethods: ["GET", "POST", "OPTIONS"],
      exposeHeaders: ["set-auth-token", "set-auth-jwt"],
      credentials: true,
    }),
  );

  app.get("/healthz", async (c) => {
    await pool.query("SELECT 1");
    return c.json({ ok: true });
  });

  // Lets the iPhone apps use this domain's passkeys (their entitlement: webcredentials:<host>).
  app.get("/.well-known/apple-app-site-association", (c) =>
    env.appleAppIds.length ? c.json({ webcredentials: { apps: env.appleAppIds } }) : c.json({ error: "not found" }, 404),
  );

  app.on(["GET", "POST"], "/api/auth/*", (c) => auth.handler(c.req.raw));
  app.route("/internal", internalRoutes(env, pool, auth, mailer));

  app.onError((err, c) => {
    console.error(err);
    return c.json({ error: "internal error" }, 500);
  });

  return { app, auth };
}
