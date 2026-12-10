# Emailed sign-in codes: Amazon SES

The service emails codes over plain SMTP (`src/mail.ts`, nodemailer), so any SMTP provider works by
changing five settings. We use Amazon SES: realEstateAutomations already sends its newsletters through
it (listmonk, `MARKETING_SMTP_*`, from `mail.alongthefox.com`, region us-east-2), so it's one AWS
account and one bill, and at this volume it costs cents a month.

**Sign-in mail goes out from its own subdomain, `auth.alongthefox.com`, never `mail.`** Marketing email
collects unsubscribes and spam complaints; a separate domain identity keeps that reputation away from
the codes. A code that lands in spam is a person who can't sign in.

Everything below is done once, in the AWS console (region **US East (Ohio) us-east-2**, the same as
listmonk's) and the Cloudflare DNS for alongthefox.com.

## 1. Verify the sending domain (DKIM)

1. SES → **Identities** → **Create identity** → Domain → `auth.alongthefox.com`.
2. Leave **Easy DKIM** on, RSA 2048-bit. Turn on **Use a custom MAIL FROM domain** with
   `bounce.auth.alongthefox.com`, behavior on MX failure: *Use default MAIL FROM*.
3. SES shows three DKIM CNAME records. Add each in Cloudflare (DNS → Add record → CNAME, **Proxy off /
   DNS only**): name `xxxx._domainkey.auth`, target `xxxx.dkim.amazonses.com`.
4. Add the custom MAIL FROM records it shows (also DNS only):
   - MX `bounce.auth` → `feedback-smtp.us-east-2.amazonses.com`, priority 10
   - TXT `bounce.auth` → `v=spf1 include:amazonses.com ~all`
5. Add a DMARC record: TXT `_dmarc.auth` → `v=DMARC1; p=quarantine; rua=mailto:diego@alongthefox.com`
   (use your real inbox; `p=none` first if you'd like a week of reports before enforcing).
6. Wait until the identity shows **Verified** and DKIM **Successful** (minutes to a few hours).

## 2. Leave the sandbox

A new SES account can only send to addresses you verified, 200 a day. Request production access:
SES → **Account dashboard** → **Request production access**:

- Mail type: **Transactional**
- Website URL: `https://alongthefox.com`
- Use case (paste and adjust): *One-time sign-in codes for our real estate apps (Along the Fox,
  Rehoboth). Codes are sent only to people who already have an account and ask for a code in the app;
  unknown addresses get nothing. At most 5 codes per address per hour. No marketing from this domain.
  Bounces and complaints are handled by SES suppression.*

AWS answers within about a day. Until then you can still test by verifying your own address
(Identities → Create identity → Email address).

The account-level suppression list (Account dashboard → Suppression list: bounces and complaints) should
be on; it is by default.

## 3. SMTP credentials

SES → **SMTP settings** → **Create SMTP credentials**. It creates an IAM user allowed only
`ses:SendRawEmail` and shows a username and password **once**. These are not your AWS keys.

If listmonk already has SMTP credentials, make a second set for this service so either can be rotated
alone.

## 4. Settings

On the server these live in realEstateAutomations' `.env` (its compose passes them to the service):

| Setting there | Value |
|---|---|
| `IDENTITY_SMTP_HOST` | `email-smtp.us-east-2.amazonaws.com` |
| `IDENTITY_SMTP_PORT` | `587` |
| `IDENTITY_SMTP_USERNAME` / `IDENTITY_SMTP_PASSWORD` | the credentials from step 3 |
| `IDENTITY_MAIL_FROM` | `Along the Fox <signin@auth.alongthefox.com>` |

Unset `IDENTITY_SMTP_*` falls back to the `MARKETING_SMTP_*` credentials. Running the service alone
(`.env.example` here), the same values are `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASS`, `MAIL_FROM`.

Then `docker compose up -d identity` and sign in with an emailed code from an app. The service logs
`identity: MAIL_FROM isn't set` at start when emailed codes are off.

## Check it

- SES → **Account dashboard**: sends, bounces and complaints. Keep bounces under 5% and complaints
  under 0.1% (codes only go to known addresses, so they should stay near zero).
- Gmail → the message → ⋮ → **Show original**: SPF, DKIM and DMARC should all say PASS.

## If we ever switch

Postmark is the usual choice for mail that must arrive and nothing else (it doesn't allow marketing
mail, which is the point); about $15/month for 10,000 emails. Resend's free plan (3,000 a month, 100 a
day) is enough for codes alone. Either is a change to the five settings above, no code.
