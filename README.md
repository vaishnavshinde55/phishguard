# PhishGuard

A phishing-awareness simulation platform for running *authorized, consented*
phishing tests, in the spirit of [GoPhish](https://getgophish.com/) and
KnowBe4. It measures how people respond to a realistic lure and teaches them to
spot the real thing, with an instant "this was a simulation" debrief for every
participant.

The design goal was to build the useful half of a phishing tool — a convincing
lure and an end-to-end metrics pipeline — without the half that makes a
phishing kit dangerous:

- **No real-brand impersonation.** The login page is a fictional brand,
  MailHub, with an original wordmark and styling.
- **No password capture.** The capture endpoint discards any password field and
  stores only anonymous events (open / click / submit). The schema has no column
  for a credential, and nothing in the code sends one anywhere. See
  [the ethical crux](#the-ethical-crux) below.
- **Immediate teaching.** Submitting the fake form takes the user straight to a
  debrief covering what gave the phish away and how to stay safe.
- **Authorization first.** Ships with a sample
  [Rules of Engagement](docs/rules-of-engagement.md) for consent and sign-off.

> **Use responsibly.** Run simulations only against people who have consented,
> within an authorized scope (see the Rules of Engagement). Don't use this, or
> any modified version, to collect real credentials or to impersonate a real
> organization.

---

## What's inside

| Piece | Where |
|-------|-------|
| Flask + SQLite backend | `app.py`, `schema.sql` |
| Campaign manager (unique tracking link per campaign) | `/` and `/campaigns/new` |
| Fictional **MailHub** landing page | `templates/landing.html`, `static/css/mailhub.css` |
| Password-discarding capture endpoint | `/capture/<token>` in `app.py` |
| Instant teachable-moment debrief | `templates/teachable_moment.html` |
| Trainer dashboard (counts + fail-rate funnel chart) | `templates/dashboard.html`, `static/js/dashboard.js` |
| Trainer login with password + TOTP MFA | `/login`, `/mfa` in `app.py` |
| Sample lure email template | `emails/mailhub_password_expiry.html` |
| Sample Rules of Engagement | `docs/rules-of-engagement.md` |

## How it works

```
 Simulated lure email ──▶ /s/<token>          → records "clicked", shows MailHub login
   (open pixel)      ──▶ /pixel/<token>.png   → records "opened"
 MailHub login submit ──▶ /capture/<token>    → DISCARDS password, records "submitted"
                      ──▶ /learn/<token>       → teachable-moment debrief
 Trainer             ──▶ /campaigns/<token>    → dashboard: counts + fail-rate chart
```

Each event row is only: `campaign_id`, a random `visitor_id` (anonymous,
per-browser, not PII), a timestamp, and the `event_type`.

## The ethical crux

The `/capture/<token>` handler in [`app.py`](app.py) is where a real phishing kit
would steal the password. PhishGuard does the opposite, and makes it auditable:

- On the login and SSO pages the password is **never read** — it is held in
  memory for the request and dropped when the request ends, never assigned,
  logged, or stored.
- The only value it reads at all is the reset page's "new password == confirm
  password" check, an in-memory comparison whose values are likewise never
  stored or logged.
- It records the submitted field **names** only, drops every credential-like
  field (`password`, `otp`, `pin`, …), and `assert`s that none survive before
  writing the event.
- The database schema (`schema.sql`) has **nowhere to store a credential**.

## Design & ethics

A few deliberate design decisions sit at the heart of this project:

- **A fictional brand ("MailHub"), not a clone of a real app.** Cloning a real
  company's login to capture live credentials has no legitimate use and is
  unlawful in most jurisdictions — in India, for example, it can implicate the
  IT Act (§66C identity theft, §66D impersonation, §43/§66 unauthorized
  access) alongside trademark infringement. Using an invented brand
  demonstrates the transferable work — a convincing lure and an end-to-end
  metrics pipeline — without the legal and ethical liability. *(Not legal
  advice.)*

- **No credentials are ever stored.** The capture endpoint records only event
  metadata — campaign id, a random visitor id, a timestamp, and the event type
  — and explicitly discards password and email fields. This is the defensible
  alternative to a phishing kit: you can measure behavior without ever holding
  a secret.

- **The reset flow is a self-contained simulation; it cannot email arbitrary
  addresses.** A tool that emails convincing reset links to any inbox on demand
  is a functional phishing weapon even if it never stores a password, so that
  capability is deliberately omitted. The simulated reset link lives only
  inside the app, and the lure email is a static template meant for a
  consented, in-scope participant list.

- **Authorization and consent come first.** Simulations must only run against
  people who have consented, within an approved scope. See the sample
  [Rules of Engagement](docs/rules-of-engagement.md) for the consent, scope,
  and sign-off this tool expects before a campaign goes out.

## Run it locally

Requires Python 3.9+.

```bash
# 1. clone and enter
git clone https://github.com/vaishnavshinde55/phishguard.git
cd phishguard

# 2. (optional) virtual environment
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate

# 3. install and run
pip install -r requirements.txt
python app.py
```

### Trainer sign in (password + MFA)

The trainer console (dashboard and campaign management) is protected by a
password **and** TOTP two-factor auth. The lure/capture side stays open —
simulated recipients never sign in.

- **Demo credentials:** username `admin`, password `phishguard`. Override them
  with the `PHISHGUARD_ADMIN_USER` / `PHISHGUARD_ADMIN_PASSWORD` environment
  variables before first run (the password is stored hashed, never plaintext).
- **First login:** after the password step you'll see a QR code — scan it with
  any authenticator app (Google Authenticator, Authy, 1Password, …), or enter
  the shown secret manually, then type the 6-digit code to finish enrollment.
- **Later logins:** password, then the current 6-digit code.

> The demo credentials are for local evaluation only. Set your own via the env
> vars for any real use.

### Using it

Open <http://127.0.0.1:5000> (you'll be sent to the trainer login first):

1. Create a campaign → you get a unique tracking link.
2. Open the link (`/s/<token>`) to play the role of a trainee — you'll see the
   MailHub page, then the debrief.
3. Watch the counts and fail-rate chart update on the campaign dashboard.

To send a real simulated email, copy `emails/mailhub_password_expiry.html`,
replace `{{TRACKING_LINK}}` and `{{PIXEL_LINK}}` with your campaign's URLs, and
send it only to consenting participants.

## Deploy to Render

The repo includes a `render.yaml` blueprint and a `Procfile`, and the app runs
under gunicorn in production.

1. Push the repo to GitHub.
2. In the [Render](https://render.com) dashboard, choose **New → Blueprint**
   and point it at the repo (Render reads `render.yaml`), or create a **Web
   Service** manually with:
   - **Runtime:** Python
   - **Build command:** `pip install -r requirements.txt`
   - **Start command:** `gunicorn app:app --bind 0.0.0.0:$PORT`
3. Set environment variables:
   - `SECRET_KEY` — Render generates this automatically via the blueprint;
     set a random value yourself if you configure the service manually.
   - `PHISHGUARD_ADMIN_PASSWORD` — your trainer password (don't commit it).
   - `PHISHGUARD_ADMIN_USER` — optional, defaults to `admin`.
   - `FLASK_DEBUG` — leave at `0` in production.
4. Deploy. Render builds, starts gunicorn, and gives you a public URL.

> **Free-tier limitation — ephemeral storage.** Render's free tier has an
> ephemeral filesystem, so the SQLite database (campaigns, events, and the
> admin's MFA enrollment) is wiped on every redeploy or restart. That's fine
> for a demo — you just re-enroll MFA and recreate a campaign after a restart.
> For persistence you'd move the data to a managed Postgres instance or a
> mounted disk; the app keeps SQLite deliberately, to stay simple.

## Screenshots

Add screenshots of the MailHub landing page, the teachable-moment debrief, and
the trainer dashboard to `docs/screenshots/`, then embed them here, for
example:

```markdown
![MailHub landing page](docs/screenshots/landing.png)
![Teachable moment](docs/screenshots/teachable-moment.png)
![Trainer dashboard](docs/screenshots/dashboard.png)
```

## Tech notes

- No external frontend dependencies — the funnel chart is plain `<canvas>`.
- SQLite file lives in `instance/phishguard.db` (git-ignored); created on first run.
- Single-file Flask app kept intentionally readable for a portfolio reader.

## Author

Built by **Vaishnav Shinde** ([@vaishnavshinde55](https://github.com/vaishnavshinde55)).

## License

[MIT](LICENSE). Provided for education and authorized security-awareness
training. The author is not responsible for misuse.
