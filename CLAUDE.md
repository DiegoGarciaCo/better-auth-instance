# Agent notes

Identity service: Better Auth 1.7.14 (pinned, with `@better-auth/core` and `@better-auth/passkey` at the same
version) on Node 22 + Hono, its own Postgres. One sign-in for realEstateAutomations (team), RealorApp (agent app),
Rehoboth (realtorTeamApp) and Plumbline (investorApp). Split out of realEstateAutomations' `identity/` on
2026-12-10 with `git subtree split` (history kept). README.md is the reference for routes and flows.

## Layout

- `src/env.ts` all settings (validated at start), `src/auth.ts` Better Auth config + plugins (bearer, phoneNumber,
  emailOTP, passkey, organization = teams, jwt), `src/app.ts` Hono routes (`/api/auth/*`, `/healthz`, AASA file,
  `/internal/*` via `src/internal.ts` with per-app keys), `src/db.ts` our own tables (`sms_log`), `src/migrate.ts`,
  `src/mail.ts` (SMTP / log / refuse / recorder), `src/sms.ts` (Twilio / log / refuse / recorder).
- `go/` (module `github.com/DiegoGarciaCo/identitygo`, stdlib only): `identity` (Verifier, Client) and
  `identitytest` (fake). Apps COPY these into `internal/identity`; when you change them, the copies in
  realEstateAutomations, realtorTeamApp, investorApp and RealorApp need the same change.
- `swift/`: `IdentityAuth.swift`, `IdentityPasskeys.swift`, copied into the iPhone apps.

## Rules

- Unknown phones and emails never get a code or an account: apps create people through `/internal/users`.
- Texts and emails share `sms_log`'s hourly cap per address (`CODES_PER_HOUR`).
- Code emails and texts carry the newest `app_link.brand` an app set for the person (else `APP_NAME`).
- Production (`APP_ENV` or `NODE_ENV` = production) refuses logged codes and `DEV_SIGNIN_CODE`.
- Only `/api/auth/*`, `/healthz` and `/.well-known/apple-app-site-association` are public (Traefik rule lives in
  realEstateAutomations' docker-compose.yml). `/internal/*` must never be routed publicly.
- Email: Amazon SES SMTP from `auth.alongthefox.com` (its own domain identity, not marketing's `mail.`):
  docs/EMAIL.md.

## Verify

```bash
npm ci && npm run typecheck
IDENTITY_TEST_ADMIN_URL=postgres://postgres@127.0.0.1:5432/postgres npm test   # drops/creates identity_test
(cd go && gofmt -l . && go vet ./... && go test ./...)
```

CI (`.github/workflows/ci.yml`) runs the same plus `docker build`. Passkey ceremonies need a real device and were
never run here.

## Deploy

realEstateAutomations' docker-compose.yml builds `${IDENTITY_DIR:-../better-auth-instance}`; its deploy.sh clones
this repo next to it. Settings come from that repo's `.env` (`IDENTITY_*`, `ID_DOMAIN`, `BETTER_AUTH_SECRET`).
