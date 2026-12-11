import pg from "pg";

/** One pool for Better Auth and the internal API. Its own database: nothing else connects to it. */
export function createPool(url: string): pg.Pool {
  return new pg.Pool({ connectionString: url, max: 10 });
}

/** Tables Better Auth doesn't make. Idempotent; runs after Better Auth's own migration. */
export const extraSQL = `
CREATE TABLE IF NOT EXISTS sms_log (
  id BIGSERIAL PRIMARY KEY,
  phone TEXT NOT NULL,
  sent_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS sms_log_phone ON sms_log (phone, sent_at);

-- Which apps use each person. An app that drops someone (account deletion, client removed)
-- unlinks; the identity is deleted when no app is left.
CREATE TABLE IF NOT EXISTS app_link (
  "userId" TEXT NOT NULL REFERENCES "user" (id) ON DELETE CASCADE,
  app TEXT NOT NULL,
  linked_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY ("userId", app)
);

-- The name an app shows this person (an agent's brand in Rehoboth): sign-in emails and texts use
-- the newest one, else APP_NAME.
ALTER TABLE app_link ADD COLUMN IF NOT EXISTS brand TEXT NOT NULL DEFAULT '';
ALTER TABLE app_link ADD COLUMN IF NOT EXISTS brand_at TIMESTAMPTZ;

-- A phone number belongs to one person.
CREATE UNIQUE INDEX IF NOT EXISTS user_phone_unique ON "user" ("phoneNumber") WHERE "phoneNumber" IS NOT NULL;
`;

/** Cleans an app's brand name: one line, no markup-looking characters, ≤ 60 characters. */
export function cleanBrand(s: unknown): string {
  if (typeof s !== "string") return "";
  return s.replace(/[\u0000-\u001f\u007f<>]/g, " ").replace(/\s+/g, " ").trim().slice(0, 60);
}

/** The brand for codes sent to a phone or an email (newest app brand), else "". */
export async function brandFor(pool: pg.Pool, by: { phone?: string; email?: string }): Promise<string> {
  const where = by.phone ? `u."phoneNumber" = $1` : `lower(u.email) = lower($1)`;
  const { rows } = await pool.query<{ brand: string }>(
    `SELECT l.brand FROM app_link l JOIN "user" u ON u.id = l."userId"
     WHERE ${where} AND l.brand <> '' ORDER BY l.brand_at DESC NULLS LAST LIMIT 1`,
    [by.phone ?? by.email],
  );
  return rows[0]?.brand ?? "";
}
