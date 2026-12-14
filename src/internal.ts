import { randomUUID, timingSafeEqual } from "node:crypto";
import { Hono } from "hono";
import type { Pool } from "pg";
import { placeholderDomain, placeholderEmail, teamRoles, teamsOf, type Auth } from "./auth.js";
import { cleanBrand } from "./db.js";
import type { Env } from "./env.js";
import type { Mailer } from "./mail.js";
import { e164 } from "./sms.js";

/**
 * The apps' server-to-server API (never reachable from a phone: each app's Go server holds a
 * key in SERVICE_KEYS). Apps create the people they invite, keep names and phones current,
 * unlink people they drop, and (realEstateAutomations) manage team membership.
 */

type Vars = { Variables: { app: string } };

interface UserRow {
  id: string;
  name: string;
  email: string;
  emailVerified: boolean | null;
  phoneNumber: string | null;
  phoneNumberVerified: boolean | null;
  createdAt: Date;
}

export function userJSON(u: UserRow) {
  return {
    id: u.id,
    name: u.name,
    phone: u.phoneNumber,
    phone_verified: Boolean(u.phoneNumberVerified),
    email: u.email.endsWith("@" + placeholderDomain) ? null : u.email,
    email_verified: !u.email.endsWith("@" + placeholderDomain) && Boolean(u.emailVerified),
    created_at: u.createdAt,
  };
}

const userCols = `id, name, email, "emailVerified", "phoneNumber", "phoneNumberVerified", "createdAt"`;

function sameKey(a: string, b: string): boolean {
  const x = Buffer.from(a);
  const y = Buffer.from(b);
  return x.length === y.length && timingSafeEqual(x, y);
}

function validEmail(s: string | undefined | null): s is string {
  return !!s && s.length <= 200 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(s);
}

export function internalRoutes(env: Env, pool: Pool, auth: Auth, _mailer?: Mailer) {
  const r = new Hono<Vars>();

  r.use("*", async (c, next) => {
    const h = c.req.header("authorization") ?? "";
    const key = h.startsWith("Bearer ") ? h.slice(7) : "";
    let app = "";
    for (const [k, a] of env.serviceKeys) if (key && sameKey(key, k)) app = a;
    if (!app) return c.json({ error: "unauthorized" }, 401);
    c.set("app", app);
    await next();
  });

  const findUser = async (id: string) =>
    (await pool.query<UserRow>(`SELECT ${userCols} FROM "user" WHERE id = $1`, [id])).rows[0];

  // brand: undefined leaves it, "" clears it.
  const link = (userId: string, app: string, brand?: string) =>
    brand === undefined
      ? pool.query(`INSERT INTO app_link ("userId", app) VALUES ($1, $2) ON CONFLICT DO NOTHING`, [userId, app])
      : pool.query(
          `INSERT INTO app_link ("userId", app, brand, brand_at) VALUES ($1, $2, $3, now())
           ON CONFLICT ("userId", app) DO UPDATE SET brand = EXCLUDED.brand,
             brand_at = CASE WHEN app_link.brand = EXCLUDED.brand THEN app_link.brand_at ELSE now() END`,
          [userId, app, brand],
        );
  const brandOf = (b: unknown) => (b === undefined ? undefined : cleanBrand(b));

  // Create (or find) a person by phone and link them to the calling app.
  r.post("/users", async (c) => {
    const body = await c.req.json<{ phone?: string; name?: string; email?: string; brand?: string }>().catch(() => ({}) as Record<string, string>);
    const phone = e164(body.phone ?? "");
    if (!phone) return c.json({ error: "a mobile number is required" }, 400);
    const name = (body.name ?? "").trim().slice(0, 120);
    const brand = brandOf(body.brand);
    const existing = (await pool.query<UserRow>(`SELECT ${userCols} FROM "user" WHERE "phoneNumber" = $1`, [phone])).rows[0];
    if (existing) {
      await link(existing.id, c.get("app"), brand);
      return c.json({ user: userJSON(existing), created: false });
    }
    let email = placeholderEmail(phone);
    if (validEmail(body.email)) {
      const taken = await pool.query(`SELECT 1 FROM "user" WHERE lower(email) = lower($1)`, [body.email]);
      if (!taken.rowCount) email = body.email.toLowerCase();
    }
    const ctx = await auth.$context;
    let created;
    try {
      created = await ctx.internalAdapter.createUser({
        name: name || phone,
        email,
        emailVerified: false,
        phoneNumber: phone,
        phoneNumberVerified: false,
      } as never, { method: "admin" });
    } catch (e) {
      // Two apps inviting the same phone at once: the unique index picks one; answer with it.
      const again = (await pool.query<UserRow>(`SELECT ${userCols} FROM "user" WHERE "phoneNumber" = $1`, [phone])).rows[0];
      if (!again) throw e;
      await link(again.id, c.get("app"), brand);
      return c.json({ user: userJSON(again), created: false });
    }
    const u = await findUser(created.id);
    await link(u.id, c.get("app"), brand);
    return c.json({ user: userJSON(u), created: true }, 201);
  });

  r.get("/users", async (c) => {
    const phone = e164(c.req.query("phone") ?? "");
    if (!phone) return c.json({ error: "phone is required" }, 400);
    const u = (await pool.query<UserRow>(`SELECT ${userCols} FROM "user" WHERE "phoneNumber" = $1`, [phone])).rows[0];
    if (!u) return c.json({ error: "not found" }, 404);
    return c.json({ user: userJSON(u) });
  });

  r.get("/users/:id", async (c) => {
    const u = await findUser(c.req.param("id"));
    if (!u) return c.json({ error: "not found" }, 404);
    const apps = (await pool.query<{ app: string }>(`SELECT app FROM app_link WHERE "userId" = $1 ORDER BY app`, [u.id])).rows.map((r) => r.app);
    return c.json({ user: userJSON(u), teams: await teamsOf(pool, u.id), apps });
  });

  // Keep the name, phone or email current (an app's staff edited them). A new phone has to be
  // verified again by signing in with it.
  r.patch("/users/:id", async (c) => {
    const u = await findUser(c.req.param("id"));
    if (!u) return c.json({ error: "not found" }, 404);
    const body = await c.req.json<{ phone?: string; name?: string; email?: string | null; brand?: string }>().catch(() => ({}) as Record<string, string>);
    const sets: string[] = [];
    const args: unknown[] = [];
    const set = (col: string, v: unknown) => {
      args.push(v);
      sets.push(`${col} = $${args.length}`);
    };
    if (typeof body.name === "string" && body.name.trim()) set("name", body.name.trim().slice(0, 120));
    if (typeof body.phone === "string") {
      const phone = e164(body.phone);
      if (!phone) return c.json({ error: "that phone number doesn't look right" }, 400);
      if (phone !== u.phoneNumber) {
        const taken = await pool.query(`SELECT 1 FROM "user" WHERE "phoneNumber" = $1`, [phone]);
        if (taken.rowCount) return c.json({ error: "that phone number belongs to someone else" }, 409);
        set(`"phoneNumber"`, phone);
        set(`"phoneNumberVerified"`, false);
        if (u.email.endsWith("@" + placeholderDomain)) set("email", placeholderEmail(phone));
      }
    }
    if (body.email !== undefined) {
      if (body.email === null || body.email === "") {
        set("email", placeholderEmail(u.phoneNumber ?? u.id));
      } else if (validEmail(body.email)) {
        const taken = await pool.query(`SELECT 1 FROM "user" WHERE lower(email) = lower($1) AND id <> $2`, [body.email, u.id]);
        if (taken.rowCount) return c.json({ error: "that email belongs to someone else" }, 409);
        set("email", body.email.toLowerCase());
      } else return c.json({ error: "that email doesn't look right" }, 400);
    }
    if (sets.length) {
      args.push(u.id);
      await pool.query(`UPDATE "user" SET ${sets.join(", ")}, "updatedAt" = now() WHERE id = $${args.length}`, args);
    }
    if (body.brand !== undefined) await link(u.id, c.get("app"), brandOf(body.brand));
    return c.json({ user: userJSON(await findUser(u.id)) });
  });

  // Sign the person out everywhere (disabled by an app, phone changed hands).
  r.post("/users/:id/revoke", async (c) => {
    const res = await pool.query(`DELETE FROM session WHERE "userId" = $1`, [c.req.param("id")]);
    return c.json({ sessions: res.rowCount });
  });

  // The calling app no longer uses this person. With no app left, the identity is deleted
  // (Apple's account deletion: an app's "delete my account" ends here).
  r.delete("/users/:id/link", async (c) => {
    const id = c.req.param("id");
    await pool.query(`DELETE FROM app_link WHERE "userId" = $1 AND app = $2`, [id, c.get("app")]);
    const left = await pool.query(`SELECT 1 FROM app_link WHERE "userId" = $1`, [id]);
    if (left.rowCount) return c.json({ deleted: false });
    const ctx = await auth.$context;
    if (await findUser(id)) await ctx.internalAdapter.deleteUser(id);
    await pool.query(`DELETE FROM member WHERE "userId" = $1`, [id]);
    return c.json({ deleted: true });
  });

  // ── Codes for the apps' own web pages ─────────────────────────────────────
  // A server-rendered page (Rehoboth's sign-up page) can't hold a Better Auth session in the
  // browser, so its server asks for the code and checks it here. Same rules as the phone: only
  // people an app created get a code, and the hourly limit applies.

  const codeTarget = (b: { phone?: string; email?: string }) => {
    const phone = b.phone ? e164(b.phone) : "";
    if (phone) return { phone };
    if (validEmail(b.email)) return { email: b.email.toLowerCase() };
    return null;
  };

  r.post("/codes", async (c) => {
    const b = await c.req.json<{ phone?: string; email?: string }>().catch(() => ({}) as Record<string, string>);
    const t = codeTarget(b);
    if (!t) return c.json({ error: "a mobile number or an email is required" }, 400);
    if (t.phone) await auth.api.sendPhoneNumberOTP({ body: { phoneNumber: t.phone } });
    else await auth.api.sendVerificationOTP({ body: { email: t.email!, type: "sign-in" } });
    return c.json({ sent: true }, 202);
  });

  // Checks a code; on success the person's phone/email counts as verified. No session is made.
  r.post("/codes/verify", async (c) => {
    const b = await c.req.json<{ phone?: string; email?: string; code?: string }>().catch(() => ({}) as Record<string, string>);
    const t = codeTarget(b);
    const code = String(b.code ?? "").replace(/\D/g, "");
    if (!t || code.length !== 6) return c.json({ error: "a code and a mobile number or email are required" }, 400);
    try {
      if (t.phone) {
        await auth.api.verifyPhoneNumber({ body: { phoneNumber: t.phone, code, disableSession: true } });
        const u = (await pool.query<UserRow>(`SELECT ${userCols} FROM "user" WHERE "phoneNumber" = $1`, [t.phone])).rows[0];
        if (!u) return c.json({ error: "that code didn't work" }, 400);
        await link(u.id, c.get("app"));
        return c.json({ user: userJSON(u), via: "phone" });
      }
      const res = await auth.api.signInEmailOTP({ body: { email: t.email!, otp: code } });
      const ctx = await auth.$context;
      if (res?.token) await ctx.internalAdapter.deleteSession(res.token); // the page keeps its own session
      const u = (await pool.query<UserRow>(`SELECT ${userCols} FROM "user" WHERE lower(email) = $1`, [t.email])).rows[0];
      if (!u) return c.json({ error: "that code didn't work" }, 400);
      await link(u.id, c.get("app"));
      return c.json({ user: userJSON(u), via: "email" });
    } catch {
      return c.json({ error: "that code didn't work" }, 400);
    }
  });

  // ── Teams (Better Auth organizations) ──────────────────────────────────────

  r.post("/teams", async (c) => {
    const body = await c.req.json<{ slug?: string; name?: string }>().catch(() => ({}) as Record<string, string>);
    const slug = (body.slug ?? "").trim().toLowerCase();
    const name = (body.name ?? "").trim();
    if (!/^[a-z0-9][a-z0-9-]{1,40}$/.test(slug) || !name) return c.json({ error: "a team needs a slug and a name" }, 400);
    const found = await pool.query(`SELECT id, slug, name FROM organization WHERE slug = $1`, [slug]);
    if (found.rowCount) return c.json({ team: found.rows[0], created: false });
    const id = randomUUID();
    await pool.query(`INSERT INTO organization (id, name, slug, "createdAt") VALUES ($1, $2, $3, now())`, [id, name, slug]);
    return c.json({ team: { id, slug, name }, created: true }, 201);
  });

  r.get("/teams/:id", async (c) => {
    const t = await pool.query(`SELECT id, slug, name FROM organization WHERE id = $1 OR slug = $1`, [c.req.param("id")]);
    if (!t.rowCount) return c.json({ error: "not found" }, 404);
    const members = await pool.query(
      `SELECT u.id, u.name, u."phoneNumber" AS phone, m.role
         FROM member m JOIN "user" u ON u.id = m."userId"
        WHERE m."organizationId" = $1 ORDER BY u.name`,
      [t.rows[0].id],
    );
    return c.json({ team: t.rows[0], members: members.rows });
  });

  r.put("/teams/:id/members/:userId", async (c) => {
    const { role } = await c.req.json<{ role?: string }>().catch(() => ({ role: undefined }));
    if (!role || !(teamRoles as readonly string[]).includes(role)) return c.json({ error: `role is one of ${teamRoles.join(", ")}` }, 400);
    const teamId = c.req.param("id");
    const userId = c.req.param("userId");
    if (!(await pool.query(`SELECT 1 FROM organization WHERE id = $1`, [teamId])).rowCount) return c.json({ error: "no such team" }, 404);
    if (!(await findUser(userId))) return c.json({ error: "no such person" }, 404);
    const upd = await pool.query(`UPDATE member SET role = $3 WHERE "organizationId" = $1 AND "userId" = $2`, [teamId, userId, role]);
    if (!upd.rowCount) {
      await pool.query(`INSERT INTO member (id, "organizationId", "userId", role, "createdAt") VALUES ($1, $2, $3, $4, now())`, [
        randomUUID(),
        teamId,
        userId,
        role,
      ]);
    }
    return c.json({ team_id: teamId, user_id: userId, role });
  });

  r.delete("/teams/:id/members/:userId", async (c) => {
    const res = await pool.query(`DELETE FROM member WHERE "organizationId" = $1 AND "userId" = $2`, [c.req.param("id"), c.req.param("userId")]);
    return c.json({ removed: res.rowCount === 1 });
  });

  return r;
}
