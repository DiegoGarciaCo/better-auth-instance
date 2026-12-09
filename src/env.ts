// Configuration from the environment (.env is loaded by `npm start`; real env vars win).

function required(name: string): string {
  const v = process.env[name];
  if (!v) throw new Error(`Missing required environment variable ${name}`);
  return v;
}

function list(name: string): string[] {
  return (process.env[name] ?? "").split(",").map((s) => s.trim()).filter(Boolean);
}

/** SERVICE_KEYS=rea:xxxx,rehoboth:yyyy,plumbline:zzzz — one key per app for the internal API. */
function serviceKeys(): Map<string, string> {
  const m = new Map<string, string>();
  for (const pair of list("SERVICE_KEYS")) {
    const i = pair.indexOf(":");
    if (i <= 0) throw new Error("SERVICE_KEYS entries look like app:key");
    const app = pair.slice(0, i);
    const key = pair.slice(i + 1);
    if (!/^[a-z][a-z0-9_-]{1,30}$/.test(app)) throw new Error(`SERVICE_KEYS: bad app name ${app}`);
    if (key.length < 24) throw new Error(`SERVICE_KEYS: the key for ${app} is shorter than 24 characters`);
    m.set(key, app);
  }
  return m;
}

export interface Env {
  databaseUrl: string;
  secret: string;
  /** Public address of this service, e.g. https://id.alongthefox.com (JWT issuer and audience). */
  baseUrl: string;
  port: number;
  production: boolean;
  trustedOrigins: string[];
  serviceKeys: Map<string, string>; // key → app
  // Texting the sign-in code (Twilio Messages API). Unset = codes are logged (refused in production).
  twilioSid: string;
  twilioToken: string;
  twilioFrom: string;
  twilioApiUrl: string;
  codesPerHour: number;
  appName: string;
  // App Review: this phone signs in with this fixed code and is never texted.
  reviewPhones: string[];
  reviewCode: string;
  // Test servers only: every phone's code is this (refused in production).
  devCode: string;
  // Sign in with Apple: the apps' bundle ids (the audience of Apple's identity tokens).
  appleClientIds: string[];
}

export function loadEnv(): Env {
  const production = process.env.NODE_ENV === "production" || process.env.APP_ENV === "production";
  const e: Env = {
    databaseUrl: required("IDENTITY_DATABASE_URL"),
    secret: required("BETTER_AUTH_SECRET"),
    baseUrl: required("BETTER_AUTH_URL").replace(/\/$/, ""),
    port: Number(process.env.IDENTITY_PORT ?? 3010),
    production,
    trustedOrigins: list("TRUSTED_ORIGINS"),
    serviceKeys: serviceKeys(),
    twilioSid: process.env.TWILIO_ACCOUNT_SID ?? "",
    twilioToken: process.env.TWILIO_AUTH_TOKEN ?? "",
    twilioFrom: process.env.TWILIO_FROM ?? "",
    twilioApiUrl: (process.env.TWILIO_API_URL ?? "https://api.twilio.com").replace(/\/$/, ""),
    codesPerHour: Number(process.env.CODES_PER_HOUR ?? 5),
    appName: process.env.APP_NAME ?? "Along the Fox",
    reviewPhones: list("REVIEW_PHONES"),
    reviewCode: process.env.REVIEW_CODE ?? "",
    devCode: process.env.DEV_SIGNIN_CODE ?? "",
    appleClientIds: list("APPLE_CLIENT_IDS"),
  };
  if (e.secret.length < 32) throw new Error("BETTER_AUTH_SECRET must be at least 32 characters");
  if (e.production && e.devCode) throw new Error("DEV_SIGNIN_CODE is refused in production");
  if ((e.reviewPhones.length > 0) !== (e.reviewCode !== "")) throw new Error("set REVIEW_PHONES and REVIEW_CODE together");
  if (e.reviewCode && !/^\d{6}$/.test(e.reviewCode)) throw new Error("REVIEW_CODE is 6 digits");
  if (e.devCode && !/^\d{6}$/.test(e.devCode)) throw new Error("DEV_SIGNIN_CODE is 6 digits");
  return e;
}
