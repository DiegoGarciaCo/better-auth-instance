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

-- A phone number belongs to one person.
CREATE UNIQUE INDEX IF NOT EXISTS user_phone_unique ON "user" ("phoneNumber") WHERE "phoneNumber" IS NOT NULL;
`;
