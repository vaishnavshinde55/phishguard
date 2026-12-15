# PhishGuard

[![CI](https://github.com/vaishnavshinde55/phishguard/actions/workflows/ci.yml/badge.svg)](https://github.com/vaishnavshinde55/phishguard/actions/workflows/ci.yml)

A phishing-awareness simulator for running **authorized, consented** phishing
tests, in the spirit of GoPhish and KnowBe4. A trainer creates a campaign and
sends a tracking link. Participants who fall for the fake login page are shown
an instant debrief that explains what gave the phish away. The trainer sees
open, click and submit counts and a fail rate on a dashboard.

It never stores what a participant types: the password is discarded, the
schema has no column for a credential, and the tests check both.

Built by Vaishnav Shinde during his Cyber Security internship at Threat Prism
(Sep to Nov 2025), for the problem statement "phishing awareness simulations".
Published to GitHub in December 2026.

## Live demo

- **Try the phishing simulation (no login needed):**
  https://phishguard-drl0.onrender.com/s/demo

  Type any made-up email and password and sign in twice (the first attempt is
  a deliberate fake "wrong password"). You then land on the debrief. Nothing
  you type is stored.

- **Trainer dashboard:** https://phishguard-drl0.onrender.com

  This is the private trainer console, protected by a password and TOTP MFA.
  You can open its sign-in page, but visitors can't sign in. The dashboard is
  shown in the screenshots below.

The demo runs on Render's free tier, so the first load after a quiet spell can
take up to a minute while the server wakes up.

## Screenshots

| Fake MailHub sign-in page | Instant debrief |
|---|---|
| ![MailHub landing page](docs/screenshots/landing.png) | ![Teachable moment](docs/screenshots/teachable-moment.png) |

![Trainer dashboard](docs/screenshots/dashboard.png)

## Features

- **Campaigns with unique tracking links.** Each campaign gets a random token
  for its lure link (`/s/<token>`) and an open-tracking pixel.
- **Realistic but fictional lure.** "MailHub" is an invented brand with its own
  logo, a sign-in page, an SSO page and a password-reset flow.
- **Attacker tricks, taught.** The sign-in page uses the classic fake
  "incorrect password, try again" trick, and the debrief explains it.
- **Instant debrief** for every participant who submits a form.
- **Trainer dashboard** with distinct-visitor counts and a funnel chart drawn
  on a plain `<canvas>`.
- **Secured trainer console:** hashed password, TOTP MFA with QR enrollment,
  and a lockout after 5 failed attempts.

## How it works

```
 Lure email (open pixel) ──▶ /pixel/<token>.png  → records "opened"
 Lure link               ──▶ /s/<token>          → records "clicked", shows MailHub sign-in
 MailHub form submit     ──▶ /capture/<token>    → discards the values, records "submitted"
                         ──▶ /learn/<token>      → debrief
 Trainer                 ──▶ /campaigns/<token>  → counts and fail-rate chart
```

An event row holds only the campaign id, a random per-browser visitor id, a
timestamp and the event type.

## Safety by design

- **No real brand.** Cloning a real company's login page has no legitimate
  use and is illegal in most places (in India it can fall under the IT Act,
  sections 66C and 66D). MailHub shows the same skills without that risk.
- **No credentials stored.** `/capture/<token>` in [`app.py`](app.py) looks at
  field names only and never saves a value. The one value it reads is the
  reset page's "passwords match" check, done in memory and thrown away.
  [`schema.sql`](schema.sql) has nowhere to put a credential.
- **No email sending.** The reset flow stays inside the app. A tool that sends
  convincing reset emails to any inbox would be a real phishing weapon, so
  that feature is left out on purpose.
- **Consent first.** A sample [Rules of Engagement](docs/rules-of-engagement.md)
  covers consent, scope and sign-off before any campaign goes out.

> Run simulations only on people who have agreed to take part, within an
> authorized scope. Don't use this, or a modified version, to collect real
> credentials or to impersonate a real organization.

## Run it locally

Requires Python 3.9 or newer.

```bash
git clone https://github.com/vaishnavshinde55/phishguard.git
cd phishguard
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python app.py
```

Open <http://127.0.0.1:5000>. The server listens on your machine only, with
Flask's debugger off. Set `FLASK_DEBUG=1` to turn the debugger on while
developing.

**Trainer sign-in:** username `admin`, password `phishguard` (change them with
the `PHISHGUARD_ADMIN_USER` and `PHISHGUARD_ADMIN_PASSWORD` environment
variables before the first run). On first sign-in, scan the QR code with an
authenticator app, then enter the 6-digit code.

**Try a campaign:** create one, open its tracking link in a private window to
play the participant, then refresh the dashboard. A ready-made "Public demo"
campaign is always at `/s/demo` (set `PHISHGUARD_DEMO=0` to turn it off).

**Send a test email:** copy `emails/mailhub_password_expiry.html`, replace
`{{TRACKING_LINK}}` and `{{PIXEL_LINK}}` with your campaign's links, and send
it only to people who have consented.

### Tests

```bash
pip install pytest
pytest
```

The tests cover the login and MFA flow, the lockout, the fake-rejection trick,
the reset flow, the dashboard numbers, and a check that a typed password and
email never appear in the database file or the logs. GitHub Actions runs them
on every push.

## Deploy to Render

The repo includes a `render.yaml` blueprint. In Render choose **New →
Blueprint** and point it at the repo. It runs `gunicorn app:app`, generates
`SECRET_KEY`, and asks you for `PHISHGUARD_ADMIN_PASSWORD`. On Render the app
trusts Render's proxy headers, so links are built as `https://` and the session
cookie is marked Secure.

## Known limitations

- Render's free tier wipes the SQLite database on every restart, so campaigns
  and the trainer's MFA enrollment reset. A real deployment would use Postgres
  or a persistent disk.
- One trainer account.
- The login lockout is kept in memory for each worker process.
- Forms rely on `SameSite=Lax` session cookies rather than CSRF tokens.

## Tech stack

Python, Flask, SQLite, pyotp (TOTP), qrcode, gunicorn, vanilla JavaScript and
CSS, pytest, GitHub Actions, Render.

## License

[MIT](LICENSE). Provided for education and authorized security-awareness
training only.
