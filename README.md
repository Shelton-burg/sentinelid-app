# SentinelID App — customer portal, owner CRM, newsletter

Backend for the SentinelID security-assessment business. This is the *application* layer
(the static marketing site stays on `shelton-burg.github.io/sentinelid-site/`; this app runs
on Render and provides logins, report delivery, an owner CRM and the newsletter).

## What it does (Phase A + B)
- **Customer accounts** — sign up, log in (email + password, bcrypt-hashed), profile.
- **Report delivery** — reports stored per-customer, listed + downloadable from the portal.
- **Owner CRM** — see every signup (name, business, plan, date, status), each customer's reports.
- **Newsletter** — subscriber list with double opt-in, compose + send via Resend, one-click unsubscribe.

## Run locally
```bash
pnpm install
cp .env.example .env    # then fill DATABASE_URL? no — SQLite, no DB needed; set JWT_SECRET + RESEND_API_KEY
pnpm dev                # http://localhost:4000
```

## Honesty rules (carried from the brand)
- Authorization-only scanning; never claim a score = guarantee.
- Compliance observations are signals, not legal advice.
- Newsletter is opt-in (double opt-in) with an unsubscribe in every send (Spam Act 2003).
- A security company protects its own customer data: bcrypt password hashing, login rate-limits,
  sessions with expiry, database file never committed.
