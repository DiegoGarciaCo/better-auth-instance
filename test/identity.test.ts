import assert from "node:assert/strict";
import { createPublicKey, verify as edVerify } from "node:crypto";
import { after, before, test } from "node:test";
import pg from "pg";
import { createApp } from "../src/app.js";
import type { Env } from "../src/env.js";
import { migrate } from "../src/migrate.js";
import { MailRecorder } from "../src/mail.js";
import { Recorder } from "../src/sms.js";

// IDENTITY_TEST_ADMIN_URL is any database on a throwaway server; the tests drop and recreate
// identity_test next to it and run there.
const adminUrl = process.env.IDENTITY_TEST_ADMIN_URL ?? "postgres://postgres@localhost:5434/postgres?host=/tmp";
const dbName = "identity_test";
const testUrl = (() => {
  const u = new URL(adminUrl);
  u.pathname = `/${dbName}`;
  return u.toString();
})();
const base = "http://identity.test";
const keys = { rea: "rea-key-000000000000000000000000", rehoboth: "rehoboth-key-00000000000000000000" };

const env: Env = {
  databaseUrl: testUrl,
  secret: "x".repeat(40),
  baseUrl: base,
  port: 0,
  production: false,
  trustedOrigins: [],
  serviceKeys: new Map([
    [keys.rea, "rea"],
    [keys.rehoboth, "rehoboth"],
  ]),
  twilioSid: "",
  twilioToken: "",
  twilioFrom: "",
  twilioApiUrl: "",
  codesPerHour: 3,
  appName: "Along the Fox",
  reviewPhones: ["+18475550199"],
  reviewCode: "246810",
  devCode: "",
  appleClientIds: [],
  smtpHost: "",
  smtpPort: 587,
  smtpUser: "",
  smtpPass: "",
  mailFrom: "",
  appleAppIds: ["ABCDE12345.com.alongthefox.rehoboth"],
  passkeyOrigins: [base],
};

let ip = 0; // each request from its own address, so the per-IP limit doesn't trip the tests
let pool: pg.Pool;
let texter: Recorder;
let mail: MailRecorder;
let app: ReturnType<typeof createApp>["app"];

before(async () => {
  const admin = new pg.Client({ connectionString: adminUrl });
  await admin.connect();
  await admin.query(`DROP DATABASE IF EXISTS ${dbName} WITH (FORCE)`);
  await admin.query(`CREATE DATABASE ${dbName}`);
  await admin.end();
  pool = new pg.Pool({ connectionString: env.databaseUrl });
  texter = new Recorder();
  mail = new MailRecorder();
  const built = createApp(env, pool, texter, mail);
  app = built.app;
  await migrate(pool, built.auth);
  await migrate(pool, built.auth); // twice: idempotent
});

after(async () => {
  await pool.end();
});

async function call(method: string, path: string, body?: unknown, auth?: string) {
  const headers: Record<string, string> = { "x-real-ip": `10.0.${Math.floor(ip / 250)}.${ip++ % 250 + 1}` };
  if (body !== undefined) headers["content-type"] = "application/json";
  if (auth) headers.authorization = `Bearer ${auth}`;
  const res = await app.fetch(new Request(base + path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) }));
  const text = await res.text();
  let json: any = null;
  try {
    json = text ? JSON.parse(text) : null;
  } catch {
    json = text;
  }
  return { status: res.status, json, headers: res.headers };
}

async function signIn(phone: string): Promise<string> {
  const s = await call("POST", "/api/auth/phone-number/send-otp", { phoneNumber: phone });
  assert.equal(s.status, 200, JSON.stringify(s.json));
  const code = texter.codeFor(phone);
  assert.ok(code, "a code was texted");
  const v = await call("POST", "/api/auth/phone-number/verify", { phoneNumber: phone, code });
  assert.equal(v.status, 200, JSON.stringify(v.json));
  assert.ok(v.json.token);
  // The app keeps the signed form from the header (token.signature), as the bearer plugin expects.
  const signed = v.headers.get("set-auth-token")!;
  assert.ok(signed.startsWith(v.json.token + "."));
  return signed;
}

function decode(part: string) {
  return JSON.parse(Buffer.from(part, "base64url").toString());
}

async function verifyJWT(token: string) {
  const [h, p, s] = token.split(".");
  const header = decode(h);
  assert.equal(header.alg, "EdDSA");
  const jwks = await call("GET", "/api/auth/jwks");
  const jwk = jwks.json.keys.find((k: { kid: string }) => k.kid === header.kid);
  assert.ok(jwk, "signing key published");
  const ok = edVerify(null, Buffer.from(`${h}.${p}`), createPublicKey({ key: jwk, format: "jwk" }), Buffer.from(s, "base64url"));
  assert.ok(ok, "signature verifies");
  return decode(p);
}

const jane = "+16305550101";
const ola = "+16305550102";

test("internal API needs an app key", async () => {
  assert.equal((await call("POST", "/internal/users", { phone: jane })).status, 401);
  assert.equal((await call("POST", "/internal/users", { phone: jane }, "nope")).status, 401);
});

test("apps create people; a phone is one person across apps", async () => {
  const a = await call("POST", "/internal/users", { phone: "(630) 555-0101", name: "Jane Smith", email: "jane@example.com" }, keys.rea);
  assert.equal(a.status, 201);
  assert.equal(a.json.created, true);
  assert.equal(a.json.user.phone, jane);
  assert.equal(a.json.user.email, "jane@example.com");
  assert.equal(a.json.user.phone_verified, false);
  const b = await call("POST", "/internal/users", { phone: jane, name: "Jane S." }, keys.rehoboth);
  assert.equal(b.json.created, false);
  assert.equal(b.json.user.id, a.json.user.id);
  assert.equal(b.json.user.name, "Jane Smith", "another app doesn't rename them");
  const g = await call("GET", `/internal/users/${a.json.user.id}`, undefined, keys.rea);
  assert.deepEqual(g.json.apps, ["rea", "rehoboth"]);
  assert.equal((await call("POST", "/internal/users", { phone: "12" }, keys.rea)).status, 400);
  const c = await call("POST", "/internal/users", { phone: ola, name: "Ola Nowak" }, keys.rehoboth);
  assert.equal(c.json.user.email, null, "placeholder emails never leave the service");
});

test("unknown phones get no text and can't sign in", async () => {
  const before = texter.sent.length;
  const s = await call("POST", "/api/auth/phone-number/send-otp", { phoneNumber: "+16305550188" });
  assert.equal(s.status, 200, "same answer as a known phone");
  assert.equal(texter.sent.length, before);
  const v = await call("POST", "/api/auth/phone-number/verify", { phoneNumber: "+16305550188", code: "123456" });
  assert.equal(v.status, 400);
  assert.equal(v.json.code, "INVALID_OTP");
  assert.equal((await call("POST", "/api/auth/phone-number/send-otp", { phoneNumber: "630-555-0101" })).status, 400, "E.164 only");
});

test("sign in with a texted code, then trade the session for a JWT", async () => {
  const session = await signIn(jane);
  assert.match(texter.last(jane)!, /is your Along the Fox sign-in code/);
  const t = await call("GET", "/api/auth/token", undefined, session);
  assert.equal(t.status, 200, JSON.stringify(t.json));
  const claims = await verifyJWT(t.json.token);
  assert.equal(claims.iss, base);
  assert.equal(claims.aud, base);
  assert.equal(claims.phone, jane);
  assert.equal(claims.phone_verified, true);
  assert.equal(claims.email, "jane@example.com");
  assert.deepEqual(claims.teams, []);
  assert.ok(claims.exp - claims.iat <= 15 * 60);
  const me = await call("GET", "/api/auth/get-session", undefined, session);
  assert.equal(me.json.user.phoneNumber, jane);
  assert.equal((await call("GET", "/api/auth/token", undefined, "not-a-session")).status, 401);
});

test("wrong guesses burn the code", async () => {
  await call("POST", "/api/auth/phone-number/send-otp", { phoneNumber: ola });
  const code = texter.codeFor(ola)!;
  const wrong = code === "000000" ? "111111" : "000000";
  for (let i = 0; i < 3; i++) {
    const r = await call("POST", "/api/auth/phone-number/verify", { phoneNumber: ola, code: wrong });
    assert.ok(r.status === 400 || r.status === 403, `wrong code ${i}: ${r.status}`);
  }
  const r = await call("POST", "/api/auth/phone-number/verify", { phoneNumber: ola, code });
  assert.notEqual(r.status, 200, "the right code after 3 misses");
});

test("texts per phone per hour are capped", async () => {
  // jane: 1 code so far, ola: 1. The cap is 3 an hour.
  await call("POST", "/api/auth/phone-number/send-otp", { phoneNumber: ola });
  await call("POST", "/api/auth/phone-number/send-otp", { phoneNumber: ola });
  const n = texter.sent.filter((s) => s.to === ola).length;
  await call("POST", "/api/auth/phone-number/send-otp", { phoneNumber: ola });
  assert.equal(texter.sent.filter((s) => s.to === ola).length, n, "4th text in an hour not sent");
  assert.equal(n, 3);
});

test("the App Review phone signs in with its fixed code and is never texted", async () => {
  await call("POST", "/internal/users", { phone: "+18475550199", name: "Alex Sample" }, keys.rehoboth);
  const before = texter.sent.length;
  await call("POST", "/api/auth/phone-number/send-otp", { phoneNumber: "+18475550199" });
  assert.equal(texter.sent.length, before);
  const v = await call("POST", "/api/auth/phone-number/verify", { phoneNumber: "+18475550199", code: "246810" });
  assert.equal(v.status, 200, JSON.stringify(v.json));
});

test("teams ride in the token", async () => {
  const t = await call("POST", "/internal/teams", { slug: "along-the-fox", name: "Along the Fox" }, keys.rea);
  assert.equal(t.status, 201);
  const again = await call("POST", "/internal/teams", { slug: "along-the-fox", name: "x" }, keys.rea);
  assert.equal(again.json.team.id, t.json.team.id);
  const jane1 = (await call("GET", `/internal/users?phone=${encodeURIComponent(jane)}`, undefined, keys.rea)).json.user;
  assert.equal((await call("PUT", `/internal/teams/${t.json.team.id}/members/${jane1.id}`, { role: "boss" }, keys.rea)).status, 400);
  assert.equal((await call("PUT", `/internal/teams/${t.json.team.id}/members/${jane1.id}`, { role: "owner" }, keys.rea)).status, 200);
  const session = await signIn(jane);
  const claims = await verifyJWT((await call("GET", "/api/auth/token", undefined, session)).json.token);
  assert.deepEqual(claims.teams, [{ id: t.json.team.id, slug: "along-the-fox", role: "owner" }]);
  await call("PUT", `/internal/teams/${t.json.team.id}/members/${jane1.id}`, { role: "agent" }, keys.rea);
  const claims2 = await verifyJWT((await call("GET", "/api/auth/token", undefined, session)).json.token);
  assert.equal(claims2.teams[0].role, "agent");
  const list = await call("GET", "/internal/teams/along-the-fox", undefined, keys.rea);
  assert.equal(list.json.members.length, 1);
  assert.equal((await call("DELETE", `/internal/teams/${t.json.team.id}/members/${jane1.id}`, undefined, keys.rea)).json.removed, true);
});

test("phone changes are unique and must be verified again", async () => {
  const jane1 = (await call("GET", `/internal/users?phone=${encodeURIComponent(jane)}`, undefined, keys.rea)).json.user;
  assert.equal((await call("PATCH", `/internal/users/${jane1.id}`, { phone: ola }, keys.rea)).status, 409);
  const p = await call("PATCH", `/internal/users/${jane1.id}`, { phone: "+16305550111", name: "Jane Q. Smith" }, keys.rea);
  assert.equal(p.status, 200);
  assert.equal(p.json.user.phone, "+16305550111");
  assert.equal(p.json.user.phone_verified, false);
  assert.equal(p.json.user.name, "Jane Q. Smith");
});

test("revoke signs someone out; unlinking the last app deletes them", async () => {
  const session = await signIn("+16305550111");
  const id = (await call("GET", `/internal/users?phone=${encodeURIComponent("+16305550111")}`, undefined, keys.rea)).json.user.id;
  assert.equal((await call("POST", `/internal/users/${id}/revoke`, undefined, keys.rea)).status, 200);
  assert.equal((await call("GET", "/api/auth/token", undefined, session)).status, 401);
  assert.equal((await call("DELETE", `/internal/users/${id}/link`, undefined, keys.rea)).json.deleted, false);
  assert.equal((await call("DELETE", `/internal/users/${id}/link`, undefined, keys.rehoboth)).json.deleted, true);
  assert.equal((await call("GET", `/internal/users/${id}`, undefined, keys.rea)).status, 404);
});

test("people can't create accounts or teams themselves", async () => {
  const s = await call("POST", "/api/auth/sign-up/email", { email: "x@example.com", password: "password1234", name: "X" });
  assert.ok(s.status >= 400, `email sign-up: ${s.status}`);
  await call("POST", "/internal/users", { phone: "+16305550120", name: "Sam" }, keys.rea);
  const session = await signIn("+16305550120");
  const o = await call("POST", "/api/auth/organization/create", { name: "Mine", slug: "mine" }, session);
  assert.ok(o.status >= 400, `create team: ${o.status}`);
});

test("sign in with an emailed code; unknown and placeholder emails get nothing", async () => {
  const u = await call("POST", "/internal/users", { phone: "+16305550130", name: "Maya Ortiz", email: "Maya@Example.com" }, keys.rehoboth);
  assert.equal(u.json.user.email, "maya@example.com");
  assert.equal(u.json.user.email_verified, false);
  assert.equal((await call("POST", "/api/auth/email-otp/send-verification-otp", { email: "maya@example.com", type: "sign-in" })).status, 200);
  const code = mail.codeFor("maya@example.com");
  assert.ok(code, "a code was emailed");
  assert.match(mail.sent.at(-1)!.subject, /is your Along the Fox sign-in code/);
  const v = await call("POST", "/api/auth/sign-in/email-otp", { email: "maya@example.com", otp: code });
  assert.equal(v.status, 200, JSON.stringify(v.json));
  const session = v.headers.get("set-auth-token")!;
  const claims = await verifyJWT((await call("GET", "/api/auth/token", undefined, session)).json.token);
  assert.equal(claims.email, "maya@example.com");
  assert.equal(claims.email_verified, true);
  assert.equal(claims.phone, "+16305550130");

  const before = mail.sent.length;
  const s = await call("POST", "/api/auth/email-otp/send-verification-otp", { email: "nobody@example.com", type: "sign-in" });
  assert.equal(s.status, 200, "same answer as a known email");
  assert.equal(mail.sent.length, before, "nothing sent to an unknown email");
  const nv = await call("POST", "/api/auth/sign-in/email-otp", { email: "nobody@example.com", otp: "123456" });
  assert.ok(nv.status >= 400, "no sign-up by email");
  await call("POST", "/api/auth/email-otp/send-verification-otp", { email: "p16305550101@phone.alongthefox.invalid", type: "sign-in" });
  assert.equal(mail.sent.length, before, "placeholder addresses never get mail");
});

test("an app's brand names the sign-in email and text (newest brand wins, '' clears it)", async () => {
  const phone = "+16305550150";
  const u = await call("POST", "/internal/users", { phone, name: "Rosa Diaz", email: "rosa@example.com", brand: "Lopez <b>Home</b>\nGroup" }, keys.rehoboth);
  assert.equal(u.status, 201);
  await call("POST", "/api/auth/email-otp/send-verification-otp", { email: "rosa@example.com", type: "sign-in" });
  const m = mail.sent.at(-1)!;
  assert.match(m.subject, /^\d{6} is your Lopez b Home \/b Group sign-in code$/);
  assert.ok(!m.subject.includes("<") && !m.subject.includes("\n"), "brand cleaned: " + m.subject);
  assert.equal(m.fromName, m.subject.replace(/^\d{6} is your (.*) sign-in code$/, "$1"));
  assert.match(m.text, /Sent for Lopez .* by Along the Fox\./);
  assert.ok(!m.html.includes("<b>"), "no markup from the brand");

  // A plain brand, set later with PATCH; texts use it too.
  await call("PATCH", `/internal/users/${u.json.user.id}`, { brand: "Lopez Home Group" }, keys.rehoboth);
  await call("POST", "/api/auth/phone-number/send-otp", { phoneNumber: phone });
  assert.match(texter.sent.at(-1)!.body, /is your Lopez Home Group sign-in code/);

  // Another app's newer brand wins; clearing it falls back to the first app's.
  await call("POST", "/internal/users", { phone, brand: "Fox Team" }, keys.rea);
  await call("POST", "/api/auth/email-otp/send-verification-otp", { email: "rosa@example.com", type: "sign-in" });
  assert.match(mail.sent.at(-1)!.subject, /is your Fox Team sign-in code/);
  await call("PATCH", `/internal/users/${u.json.user.id}`, { brand: "" }, keys.rea);
  await call("POST", "/api/auth/email-otp/send-verification-otp", { email: "rosa@example.com", type: "sign-in" });
  assert.match(mail.sent.at(-1)!.subject, /is your Lopez Home Group sign-in code/);

  // Leaving brand out keeps it.
  await call("PATCH", `/internal/users/${u.json.user.id}`, { name: "Rosa M. Diaz" }, keys.rehoboth);
  await call("POST", "/api/auth/email-otp/send-verification-otp", { email: "rosa@example.com", type: "sign-in" });
  assert.match(mail.sent.at(-1)!.subject, /is your Lopez Home Group sign-in code/);
  assert.equal(mail.sent.at(-1)!.fromName, "Lopez Home Group");
});

test("an app's own web page sends and checks codes through the internal API", async () => {
  const u = await call("POST", "/internal/users", { phone: "+16305550140", name: "Web Person", email: "web@example.com" }, keys.rehoboth);
  assert.equal((await call("POST", "/internal/codes", { phone: "+16305550140" })).status, 401, "needs an app key");
  assert.equal((await call("POST", "/internal/codes", {}, keys.rehoboth)).status, 400);
  assert.equal((await call("POST", "/internal/codes", { phone: "+16305550140" }, keys.rehoboth)).status, 202);
  const code = texter.codeFor("+16305550140")!;
  const bad = await call("POST", "/internal/codes/verify", { phone: "+16305550140", code: code === "000000" ? "111111" : "000000" }, keys.rehoboth);
  assert.equal(bad.status, 400);
  const ok = await call("POST", "/internal/codes/verify", { phone: "+16305550140", code }, keys.rehoboth);
  assert.equal(ok.status, 200, JSON.stringify(ok.json));
  assert.equal(ok.json.user.id, u.json.user.id);
  assert.equal(ok.json.user.phone_verified, true);
  const sessions = await pool.query(`SELECT 1 FROM session WHERE "userId" = $1`, [u.json.user.id]);
  assert.equal(sessions.rowCount, 0, "no identity session is left behind");

  assert.equal((await call("POST", "/internal/codes", { email: "web@example.com" }, keys.rehoboth)).status, 202);
  const ecode = mail.codeFor("web@example.com")!;
  const eok = await call("POST", "/internal/codes/verify", { email: "WEB@example.com", code: ecode }, keys.rehoboth);
  assert.equal(eok.status, 200, JSON.stringify(eok.json));
  assert.equal(eok.json.user.email_verified, true);
  assert.equal((await pool.query(`SELECT 1 FROM session WHERE "userId" = $1`, [u.json.user.id])).rowCount, 0);

  // Unknown people: accepted, nothing sent, nothing verifies.
  const n = texter.sent.length;
  assert.equal((await call("POST", "/internal/codes", { phone: "+16305550149" }, keys.rehoboth)).status, 202);
  assert.equal(texter.sent.length, n);
  assert.equal((await call("POST", "/internal/codes/verify", { phone: "+16305550149", code: "123456" }, keys.rehoboth)).status, 400);
});

test("passkeys: the iPhone apps' domain file, options for signed-in people, sign-in options for anyone", async () => {
  const aasa = await call("GET", "/.well-known/apple-app-site-association");
  assert.equal(aasa.status, 200);
  assert.deepEqual(aasa.json, { webcredentials: { apps: ["ABCDE12345.com.alongthefox.rehoboth"] } });

  assert.equal((await call("GET", "/api/auth/passkey/generate-register-options")).status, 401, "adding a passkey needs a session");
  const session = await signIn("+16305550140");
  const reg = await call("GET", "/api/auth/passkey/generate-register-options", undefined, session);
  assert.equal(reg.status, 200, JSON.stringify(reg.json));
  assert.equal(reg.json.rp.id, "identity.test");
  assert.equal(reg.json.rp.name, "Along the Fox");
  assert.ok(reg.json.challenge);
  assert.ok(reg.headers.get("set-cookie")?.includes("passkey"), "the challenge rides in a signed cookie");

  const auth = await call("GET", "/api/auth/passkey/generate-authenticate-options");
  assert.equal(auth.status, 200, JSON.stringify(auth.json));
  assert.equal(auth.json.rpId, "identity.test");
  const v = await call("POST", "/api/auth/passkey/verify-authentication", {
    response: { id: "nope", rawId: "nope", type: "public-key", response: { clientDataJSON: "", authenticatorData: "", signature: "" }, clientExtensionResults: {} },
  });
  assert.ok(v.status >= 400, "a made-up passkey doesn't sign in");
});
