# Identity: one sign-in for the real estate apps

Better Auth (Node, Hono) with its own Postgres. Used by realEstateAutomations (team), the agent
app (RealorApp), Rehoboth (realtorTeamApp) and Plumbline (investorApp). Selah and Amgi keep their
own sign-in on purpose (different people, different apps).

**What it knows:** who someone is (phone, name, email), which team they're on and their role
(owner, admin, agent). **What it doesn't:** each app's rules (whose lead it is, households,
Plumbline roles). Those stay in each app's database.

## How sign-in works

1. An app's server creates the person first (`POST /internal/users`, invite-only). A phone nobody
   created gets no text and can never sign in (same answer as a real one, so numbers can't be probed).
2. The phone app calls `POST /api/auth/phone-number/send-otp {phoneNumber}` and
   `POST /api/auth/phone-number/verify {phoneNumber, code}`; the `set-auth-token` response header
   is the session token (keep it in the Keychain; sessions slide for 90 days).
3. `GET /api/auth/token` with `Authorization: Bearer <session>` returns a 15-minute JWT (EdDSA).
   The app sends that to its own API, which checks it with the public keys at `/api/auth/jwks`.
   Claims: `sub` (identity id), `name`, `phone`, `phone_verified`, `email`, `email_verified`,
   `teams: [{id, slug, role}]`.
4. Or by email: `POST /api/auth/email-otp/send-verification-otp {email, type:"sign-in"}` and
   `POST /api/auth/sign-in/email-otp {email, otp}` (only emails an app stored; `MAIL_FROM` + SES SMTP).
5. Passkeys (Face ID): someone signed in adds one (`GET /api/auth/passkey/generate-register-options`,
   `POST /api/auth/passkey/verify-registration`), then signs in with nothing to type
   (`generate-authenticate-options` → `verify-authentication`). The challenge rides in a signed cookie.
   The passkey domain is ID_DOMAIN; iPhone apps listed in `APPLE_APP_IDS` (TEAMID.bundle) are published at
   `/.well-known/apple-app-site-association` and need `webcredentials:ID_DOMAIN` in their entitlements.
6. Sign in with Apple: only for people who linked Apple after a code sign-in (`/api/auth/link-social`).

Most secure first: passkeys and Apple (can't be phished), emailed code, texted code.

Limits: 3 tries per code, 10-minute codes, `CODES_PER_HOUR` texts per phone (5), per-IP limits on
send/verify. App Review: `REVIEW_PHONES` + `REVIEW_CODE` (fixed code, nothing texted). Test servers:
`DEV_SIGNIN_CODE` (refused in production).

## Internal API (app servers only, `Authorization: Bearer <app key>`)

| Route | What |
|---|---|
| `POST /internal/users {phone, name, email?}` | create or find by phone; links the calling app |
| `GET /internal/users?phone=` / `GET /internal/users/{id}` | look up (with teams and linked apps) |
| `PATCH /internal/users/{id} {name?, phone?, email?}` | keep current; a new phone must be verified again |
| `POST /internal/users/{id}/revoke` | sign out everywhere |
| `DELETE /internal/users/{id}/link` | this app drops the person; deleted when no app is left |
| `POST /internal/codes {phone or email}` | text/email a code to someone an app created (an app's own web page) |
| `POST /internal/codes/verify {phone or email, code}` | check it: returns the person (now verified), no session |
| `POST /internal/teams {slug, name}`, `GET /internal/teams/{id or slug}` | teams |
| `PUT/DELETE /internal/teams/{id}/members/{userId} {role}` | membership |

Keys: `SERVICE_KEYS=rea:…,agent:…,rehoboth:…,plumbline:…` (deploy.sh generates `IDENTITY_KEY_*`).
Inside Docker the apps reach the service at `http://identity:3010` (network `apps-edge` / `rea-web`);
only `/api/auth/*`, `/healthz` and the passkey domain file are routed publicly (ID_DOMAIN).

## Shared code for the apps

- `go/identity` (Verifier + Client) and `go/identitytest` (in-memory fake that mints tokens): copy
  both folders into the app as `internal/identity` and `internal/identity/identitytest`. Stdlib only.
- `swift/IdentityAuth.swift`: the native client (texted or emailed code, JWT cache, Apple, passkey
  calls) and `swift/IdentityPasskeys.swift` (the Face ID sheet). Copy both into the app. There's no official Better Auth Swift library; these are its plain HTTP endpoints.

Moving an app over: accept both its old session tokens and identity JWTs (a JWT starts with `eyJ`
and has two dots), link the local user to the identity id on first use (by `sub`, else by the
verified phone), and create identities when the app invites someone.

## Run

```bash
npm ci
IDENTITY_DATABASE_URL=postgres://… BETTER_AUTH_SECRET=$(openssl rand -hex 24) \
  BETTER_AUTH_URL=http://localhost:3010 SERVICE_KEYS=rea:$(openssl rand -hex 24) npm start
IDENTITY_TEST_ADMIN_URL=postgres://postgres@localhost/postgres npm test   # throwaway DB identity_test
```

Tables are created on start (Better Auth's additive migration + `src/db.ts`).
