import { betterAuth } from "better-auth";
import { APIError, createAuthMiddleware } from "better-auth/api";
import { passkey } from "@better-auth/passkey";
import { bearer, emailOTP, jwt, organization, phoneNumber } from "better-auth/plugins";
import { createAccessControl } from "better-auth/plugins/access";
import { adminAc, defaultStatements, memberAc, ownerAc } from "better-auth/plugins/organization/access";
import type { Pool } from "pg";
import { brandFor } from "./db.js";
import type { Env } from "./env.js";
import { codeEmail, type Mailer } from "./mail.js";
import type { Texter } from "./sms.js";

/**
 * Along the Fox identity: who someone is, which team they're on and their role there. Each app
 * keeps its own rules (whose lead it is, a Rehoboth household, Plumbline's wholesaler role).
 *
 * - Sign-in: a 6-digit code by text or email, a passkey, or Sign in with Apple. Invite-only: an app
 *   creates the person first through the internal API (internal.ts); a phone or email nobody created
 *   gets no code and its codes never work. Passkeys and Apple are added by someone already signed in.
 * - Apps get a session token (bearer plugin) and trade it for a 15-minute JWT at /api/auth/token,
 *   which their Go servers check against /api/auth/jwks (EdDSA).
 * - A team is a Better Auth organization: owner (team lead), admin, agent.
 * - Sign in with Apple only signs in people who already have an account and linked Apple to it.
 */

// Team roles. Only the owner may see the team's numbers; nobody sees another agent's leads (that
// rule lives in realEstateAutomations, which owns the leads).
const statement = { ...defaultStatements, numbers: ["view"] } as const;
export const ac = createAccessControl(statement);
export const roles = {
  owner: ac.newRole({ ...ownerAc.statements, numbers: ["view"] }),
  admin: ac.newRole({ ...adminAc.statements }),
  agent: ac.newRole({ ...memberAc.statements }),
};
export const teamRoles = ["owner", "admin", "agent"] as const;

/** Users created by phone get a placeholder email (Better Auth requires one). */
export const placeholderDomain = "phone.alongthefox.invalid";
export function placeholderEmail(phone: string): string {
  return `p${phone.replace(/\D/g, "")}@${placeholderDomain}`;
}

export interface Teams {
  id: string;
  slug: string;
  name: string;
  role: string;
}

export async function teamsOf(pool: Pool, userId: string): Promise<Teams[]> {
  const { rows } = await pool.query<Teams>(
    `SELECT o.id, o.slug, o.name, m.role
       FROM member m JOIN organization o ON o.id = m."organizationId"
      WHERE m."userId" = $1 ORDER BY o.name`,
    [userId],
  );
  return rows;
}

/** Codes sent to one address in the last hour (texts and emails share the limit per address). */
async function overHourlyLimit(pool: Pool, target: string, max: number): Promise<boolean> {
  const sent = await pool.query<{ n: number }>(
    `SELECT count(*)::int AS n FROM sms_log WHERE phone = $1 AND sent_at > now() - interval '1 hour'`,
    [target],
  );
  if (sent.rows[0].n >= max) return true;
  await pool.query(`INSERT INTO sms_log (phone) VALUES ($1)`, [target]);
  return false;
}

export function createAuth(env: Env, pool: Pool, texter: Texter, mailer: Mailer) {
  const fixedCode = (phone: string): string => {
    if (env.reviewCode && env.reviewPhones.includes(phone)) return env.reviewCode;
    return env.devCode;
  };

  return betterAuth({
    appName: env.appName,
    baseURL: env.baseUrl,
    basePath: "/api/auth",
    secret: env.secret,
    database: pool,
    trustedOrigins: env.trustedOrigins,

    session: {
      expiresIn: 90 * 24 * 60 * 60, // apps stay signed in; the session slides
      updateAge: 24 * 60 * 60,
    },

    rateLimit: {
      enabled: true,
      window: 60,
      max: 100,
      customRules: {
        "/phone-number/send-otp": { window: 60, max: 5 },
        "/phone-number/verify": { window: 60, max: 10 },
        "/email-otp/send-verification-otp": { window: 60, max: 5 },
        "/sign-in/email-otp": { window: 60, max: 10 },
        "/passkey/verify-authentication": { window: 60, max: 20 },
        "/token": { window: 60, max: 120 },
      },
    },

    advanced: {
      // Behind Cloudflare Tunnel + Traefik.
      ipAddress: { ipAddressHeaders: ["cf-connecting-ip", "x-real-ip", "x-forwarded-for"] },
    },

    account: {
      accountLinking: { enabled: true, trustedProviders: ["apple"], allowDifferentEmails: true },
    },

    socialProviders: env.appleClientIds.length
      ? {
          apple: {
            clientId: env.appleClientIds[0],
            // Native apps send Apple's identity token; the web redirect flow (which needs a
            // client secret) isn't used.
            clientSecret: "native-only",
            audience: env.appleClientIds,
            disableSignUp: true,
          },
        }
      : {},

    databaseHooks: {
      user: {
        create: {
          // Accounts are made by the apps (internal API, which runs outside any endpoint).
          before: async (_user, ctx) => {
            if (ctx) {
              throw new APIError("FORBIDDEN", {
                code: "NO_ACCOUNT",
                message: "There's no account for you yet. Sign in with your phone number first.",
              });
            }
          },
        },
      },
    },

    hooks: {
      // A phone nobody created never signs in: answer like a wrong code (no enumeration),
      // instead of Better Auth's "failed to update user".
      before: createAuthMiddleware(async (ctx) => {
        if (ctx.path !== "/phone-number/verify") return;
        const phone = String((ctx.body as { phoneNumber?: string } | undefined)?.phoneNumber ?? "");
        const { rowCount } = await pool.query(`SELECT 1 FROM "user" WHERE "phoneNumber" = $1`, [phone]);
        if (!rowCount) throw new APIError("BAD_REQUEST", { code: "INVALID_OTP", message: "Invalid OTP" });
      }),
    },

    plugins: [
      bearer(),

      phoneNumber({
        otpLength: 6,
        expiresIn: 10 * 60,
        allowedAttempts: 3,
        phoneNumberValidator: (p) => /^\+[1-9]\d{7,14}$/.test(p),
        sendOTP: async ({ phoneNumber: phone, code }, ctx) => {
          const { rows } = await pool.query<{ id: string }>(`SELECT id FROM "user" WHERE "phoneNumber" = $1`, [phone]);
          if (!rows.length) {
            console.log(`sign-in code not sent: …${phone.slice(-4)} has no account`);
            return;
          }
          const fixed = fixedCode(phone);
          if (fixed && ctx) {
            // App Review / test server: replace the random code with the fixed one; text nothing.
            const adapter = ctx.context.internalAdapter;
            await adapter.deleteVerificationByIdentifier(phone);
            await adapter.createVerificationValue({
              identifier: phone,
              value: `${fixed}:0`,
              expiresAt: new Date(Date.now() + 10 * 60 * 1000),
            });
            return;
          }
          if (await overHourlyLimit(pool, phone, env.codesPerHour)) {
            console.log(`sign-in code not sent: …${phone.slice(-4)} hit the hourly limit`);
            return;
          }
          const brand = (await brandFor(pool, { phone })) || env.appName;
          await texter.send(phone, `${code} is your ${brand} sign-in code. Don't share it with anyone.`);
        },
      }),

      // The same code by email, for people whose app has their email (placeholder addresses never
      // get mail). No sign-up here: an unknown email gets nothing and can't sign in.
      emailOTP({
        otpLength: 6,
        expiresIn: 10 * 60,
        allowedAttempts: 3,
        disableSignUp: true,
        storeOTP: "hashed",
        generateOTP: () => env.devCode || undefined,
        sendVerificationOTP: async ({ email, otp, type }) => {
          if (type !== "sign-in" || email.endsWith("@" + placeholderDomain)) return;
          if (env.devCode) return; // test server: the fixed code, nothing sent
          if (await overHourlyLimit(pool, email.toLowerCase(), env.codesPerHour)) {
            console.log("sign-in email not sent: hourly limit");
            return;
          }
          const m = codeEmail(env.appName, otp, await brandFor(pool, { email }));
          await mailer.send(email, m.subject, m.text, m.html, m.fromName);
        },
      }),

      // Passkeys (Face ID / Touch ID, synced by iCloud Keychain): added by someone already signed in,
      // then used to sign in with nothing to type. The iPhone apps share this domain's passkeys through
      // their associated domain (webcredentials:<this host>), so the origin is this site.
      passkey({
        rpID: new URL(env.baseUrl).hostname,
        rpName: env.appName,
        origin: env.passkeyOrigins,
      }),

      organization({
        ac,
        roles,
        creatorRole: "owner",
        allowUserToCreateOrganization: false, // teams are set up by the platform owner
        membershipLimit: 200,
      }),

      // 15-minute tokens for the Go APIs. Teams ride in the token, so a removed member keeps access
      // for at most 15 minutes (apps that need it sooner revoke the sessions).
      jwt({
        jwt: {
          issuer: env.baseUrl,
          audience: env.baseUrl,
          expirationTime: "15m",
          definePayload: async ({ user }) => ({
            name: user.name,
            phone: (user as { phoneNumber?: string }).phoneNumber ?? null,
            phone_verified: Boolean((user as { phoneNumberVerified?: boolean }).phoneNumberVerified),
            email: user.email.endsWith("@" + placeholderDomain) ? null : user.email,
            email_verified: !user.email.endsWith("@" + placeholderDomain) && Boolean(user.emailVerified),
            teams: (await teamsOf(pool, user.id)).map((t) => ({ id: t.id, slug: t.slug, role: t.role })),
          }),
        },
      }),
    ],
  });
}

export type Auth = ReturnType<typeof createAuth>;
