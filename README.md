# 🛡️ PhishGuard

**A phishing-awareness simulation platform — the ethical kind.**

PhishGuard lets a security team run *authorized, consented* simulated phishing
campaigns (in the spirit of [GoPhish](https://getgophish.com/) and KnowBe4) to
measure how people respond and to teach them to recognize real attacks. Every
participant gets an instant "this was a simulation" teachable moment.

It is built to be the **safe, defensible alternative** to a phishing kit:

- ✅ **Never impersonates a real company.** The login page is a *fictional*
  brand, **MailHub**, with an original wordmark and styling.
- ✅ **Never captures passwords.** The capture endpoint explicitly **discards**
  any password field. It stores only anonymous events — open / click / submit.
  There is no column in the database for a credential, and no code path that
  can send one anywhere. See [the ethical crux](#the-ethical-crux) below.
- ✅ **Teaches, immediately.** Submitting the fake form takes the user straight
  to a debrief explaining what gave the phish away and how to stay safe.
- ✅ **Authorization-first.** Ships with a sample
  [Rules of Engagement](docs/rules-of-engagement.md) for consent and sign-off.

> ⚠️ **Use responsibly.** Run simulations only against people who have consented,
> within an authorized scope. See the Rules of Engagement document. Do not use
> this (or any modification of it) to collect real credentials or to impersonate
> a real organization.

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
would steal the password. PhishGuard does the opposite and makes it auditable:

- It **never** reads `request.form["password"]` — the value is never assigned,
  logged, or stored. It dies with the HTTP request.
- It copies only the submitted field **names**, drops any credential-like field
  (`password`, `otp`, `pin`, …), and `assert`s that none survive before
  recording the event.
- The database schema (`schema.sql`) has **nowhere to store a credential**.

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

Open <http://127.0.0.1:5000>:

1. Create a campaign → you get a unique tracking link.
2. Open the link (`/s/<token>`) to play the role of a trainee — you'll see the
   MailHub page, then the debrief.
3. Watch the counts and fail-rate chart update on the campaign dashboard.

To send a real simulated email, copy `emails/mailhub_password_expiry.html`,
replace `{{TRACKING_LINK}}` and `{{PIXEL_LINK}}` with your campaign's URLs, and
send it only to consenting participants.

## Screenshots

_Placeholders — add images to `docs/screenshots/` and link them here._

| MailHub landing page | Teachable moment | Trainer dashboard |
|----------------------|------------------|-------------------|
| ![MailHub landing page](docs/screenshots/landing.png) | ![Teachable moment](docs/screenshots/teachable-moment.png) | ![Dashboard](docs/screenshots/dashboard.png) |

## Tech notes

- No external frontend dependencies — the funnel chart is plain `<canvas>`.
- SQLite file lives in `instance/phishguard.db` (git-ignored); created on first run.
- Single-file Flask app kept intentionally readable for a portfolio reader.

## Author

Built by **Vaishnav Shinde** ([@vaishnavshinde55](https://github.com/vaishnavshinde55)).

## License

[MIT](LICENSE). Provided for education and authorized security-awareness
training. The author is not responsible for misuse.
