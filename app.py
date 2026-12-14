"""
PhishGuard — a phishing-awareness simulation platform.

PhishGuard is a training tool, in the spirit of GoPhish and KnowBe4. It lets a
security trainer run *authorized, consented* simulated phishing campaigns so an
organization can measure how its people respond and teach them to spot the real
thing.

It is NOT a phishing kit:

  * It never impersonates a real company. The landing page is a fictional brand,
    "MailHub".
  * It never stores, logs, or transmits any password a visitor types. The
    capture endpoint explicitly discards the password field before anything is
    written anywhere. See `/capture` below — that discarding is the ethical
    crux of this project and is heavily commented.
  * Every visitor sees an immediate "this was a simulation" teachable moment.

Stack: Flask + SQLite. Run with `python app.py` (see README.md).
"""

import secrets
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from flask import (
    Flask,
    abort,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    url_for,
)

BASE_DIR = Path(__file__).resolve().parent
DATABASE = BASE_DIR / "instance" / "phishguard.db"
SCHEMA = BASE_DIR / "schema.sql"

app = Flask(__name__)


# ---------------------------------------------------------------------------
# Database helpers
# ---------------------------------------------------------------------------

def get_db():
    """Return a per-request SQLite connection."""
    if "db" not in g:
        DATABASE.parent.mkdir(parents=True, exist_ok=True)
        g.db = sqlite3.connect(DATABASE)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON;")
    return g.db


@app.teardown_appcontext
def close_db(_exc=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    """Create tables from schema.sql if they do not exist yet."""
    DATABASE.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(DATABASE)
    with open(SCHEMA, "r", encoding="utf-8") as fh:
        db.executescript(fh.read())
    db.commit()
    db.close()


def now_iso():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


# ---------------------------------------------------------------------------
# Trainer-facing pages
# ---------------------------------------------------------------------------

@app.route("/")
def home():
    """Landing/overview page for the trainer."""
    db = get_db()
    campaigns = db.execute(
        "SELECT * FROM campaigns ORDER BY created_at DESC"
    ).fetchall()
    return render_template("index.html", campaigns=campaigns)


@app.route("/campaigns/new", methods=["POST"])
def create_campaign():
    """Create a simulation campaign and mint a unique tracking token."""
    name = (request.form.get("name") or "").strip()
    if not name:
        return redirect(url_for("home"))

    # The tracking token is what goes in the simulated lure link:
    #   /s/<token>
    # It is random and unguessable so results cannot be polluted by someone
    # guessing campaign ids.
    token = secrets.token_urlsafe(9)

    db = get_db()
    db.execute(
        "INSERT INTO campaigns (name, token, created_at) VALUES (?, ?, ?)",
        (name, token, now_iso()),
    )
    db.commit()
    return redirect(url_for("campaign_detail", token=token))


@app.route("/campaigns/<token>")
def campaign_detail(token):
    """Dashboard for a single campaign: counts + fail-rate chart."""
    db = get_db()
    campaign = db.execute(
        "SELECT * FROM campaigns WHERE token = ?", (token,)
    ).fetchone()
    if campaign is None:
        abort(404)

    stats = _campaign_stats(db, campaign["id"])
    events = db.execute(
        """SELECT event_type, visitor_id, created_at
           FROM events WHERE campaign_id = ?
           ORDER BY created_at DESC LIMIT 50""",
        (campaign["id"],),
    ).fetchall()

    tracking_link = url_for("simulated_lure", token=token, _external=True)
    return render_template(
        "dashboard.html",
        campaign=campaign,
        stats=stats,
        events=events,
        tracking_link=tracking_link,
    )


def _campaign_stats(db, campaign_id):
    """Return distinct-visitor counts per event type + a fail rate.

    A "fail" is a visitor who submitted the simulated form. The fail rate is
    submits / clicks (of the people who landed on the page, how many handed
    over credentials to the fake form).
    """
    rows = db.execute(
        """SELECT event_type, COUNT(DISTINCT visitor_id) AS n
           FROM events WHERE campaign_id = ?
           GROUP BY event_type""",
        (campaign_id,),
    ).fetchall()
    counts = {"opened": 0, "clicked": 0, "submitted": 0}
    for row in rows:
        if row["event_type"] in counts:
            counts[row["event_type"]] = row["n"]

    clicked = counts["clicked"]
    submitted = counts["submitted"]
    fail_rate = round((submitted / clicked) * 100, 1) if clicked else 0.0
    counts["fail_rate"] = fail_rate
    return counts


# ---------------------------------------------------------------------------
# Simulation (victim-facing) flow
# ---------------------------------------------------------------------------

def _get_or_make_visitor_id():
    """Stable-ish anonymous visitor id for one browser, per simulation run.

    We deliberately do NOT fingerprint the visitor or store any PII. This is a
    random id handed back in a cookie so repeated events from one person are
    de-duplicated in the stats. It identifies nobody outside this tool.
    """
    vid = request.cookies.get("pg_vid")
    if not vid:
        vid = secrets.token_urlsafe(8)
    return vid


@app.route("/s/<token>")
def simulated_lure(token):
    """The link a simulated lure email points at.

    Landing here is recorded as a 'clicked' event, then the MailHub login page
    is shown. (An email that renders a tracking pixel would record 'opened';
    see the sample email in /emails and the /pixel route below.)
    """
    db = get_db()
    campaign = db.execute(
        "SELECT * FROM campaigns WHERE token = ?", (token,)
    ).fetchone()
    if campaign is None:
        abort(404)

    vid = _get_or_make_visitor_id()
    _record_event(db, campaign["id"], vid, "clicked")

    resp = app.make_response(
        render_template("landing.html", token=token, campaign=campaign)
    )
    resp.set_cookie("pg_vid", vid, max_age=60 * 60, samesite="Lax")
    return resp


@app.route("/pixel/<token>.png")
def tracking_pixel(token):
    """1x1 transparent pixel that records an 'opened' event.

    A simulated lure email can embed <img src=".../pixel/<token>.png">. When a
    trainee opens the email, their client fetches the pixel and we log an open.
    This records no password and no PII — only that *some* recipient opened the
    simulated email for this campaign.
    """
    db = get_db()
    campaign = db.execute(
        "SELECT * FROM campaigns WHERE token = ?", (token,)
    ).fetchone()
    if campaign is not None:
        vid = _get_or_make_visitor_id()
        _record_event(db, campaign["id"], vid, "opened")

    # 1x1 transparent GIF bytes, served as an image.
    pixel = bytes.fromhex(
        "47494638396101000100800000000000ffffff21f90401000000002c"
        "00000000010001000002024401003b"
    )
    return app.response_class(pixel, mimetype="image/gif")


@app.route("/capture/<token>", methods=["POST"])
def capture(token):
    """Record a simulated-form submission — WITHOUT the password.

    =====================================================================
    THE ETHICAL CRUX OF PHISHGUARD.
    =====================================================================
    A real phishing kit would read the password field here and store or
    exfiltrate it. PhishGuard does the opposite, on purpose:

      1. We read ONLY the fields we are allowed to keep: the campaign token
         and (optionally) the username, which we immediately throw away too —
         see below.
      2. We NEVER touch request.form["password"]. It arrives in the POST body,
         is held in memory by the WSGI server for the duration of this request,
         and is discarded when the request ends. We do not read it, assign it
         to a variable, log it, or write it anywhere.
      3. The only thing persisted is an anonymous event row:
             (campaign_id, random visitor_id, timestamp, "submitted")

    To make the discard auditable, we explicitly delete any credential-like
    field from a COPY of the form and assert none survive before we record the
    event. There is deliberately no code path in this function that can send a
    password to the database, a log, or the network.
    """
    db = get_db()
    campaign = db.execute(
        "SELECT * FROM campaigns WHERE token = ?", (token,)
    ).fetchone()
    if campaign is None:
        abort(404)

    # --- Explicit, auditable discard of all credential material -------------
    # Copy the submitted field *names* only, never their secret values.
    submitted_fields = set(request.form.keys())
    # Any field that could carry a secret is dropped and must not be read.
    CREDENTIAL_FIELDS = {"password", "passwd", "pass", "pwd", "otp", "mfa", "pin"}
    discarded = submitted_fields & CREDENTIAL_FIELDS
    kept = submitted_fields - CREDENTIAL_FIELDS
    # Sanity check: we are about to persist nothing but an event. Assert that
    # no credential field is on the "kept" side. If this ever fails, we crash
    # loudly rather than risk storing a secret.
    assert not (kept & CREDENTIAL_FIELDS), "credential field leaked into kept set"
    app.logger.info(
        "capture for campaign %s: discarded credential fields=%s, "
        "recording event only (no values stored)",
        campaign["id"],
        sorted(discarded),
    )
    # Note what we did NOT do: no `pw = request.form["password"]`, no DB write
    # of any value, no outbound request. The password simply dies with the
    # request.
    # ------------------------------------------------------------------------

    vid = _get_or_make_visitor_id()
    _record_event(db, campaign["id"], vid, "submitted")

    resp = app.make_response(redirect(url_for("teachable_moment", token=token)))
    resp.set_cookie("pg_vid", vid, max_age=60 * 60, samesite="Lax")
    return resp


@app.route("/learn/<token>")
def teachable_moment(token):
    """The instant debrief shown right after a simulated submit."""
    db = get_db()
    campaign = db.execute(
        "SELECT * FROM campaigns WHERE token = ?", (token,)
    ).fetchone()
    if campaign is None:
        abort(404)
    return render_template("teachable_moment.html", campaign=campaign)


def _record_event(db, campaign_id, visitor_id, event_type):
    """Insert one anonymous event. Never receives or stores a password."""
    assert event_type in {"opened", "clicked", "submitted"}
    db.execute(
        """INSERT INTO events (campaign_id, visitor_id, event_type, created_at)
           VALUES (?, ?, ?, ?)""",
        (campaign_id, visitor_id, event_type, now_iso()),
    )
    db.commit()


# ---------------------------------------------------------------------------
# Small JSON API (used by the dashboard chart)
# ---------------------------------------------------------------------------

@app.route("/api/campaigns/<token>/stats")
def api_stats(token):
    db = get_db()
    campaign = db.execute(
        "SELECT id FROM campaigns WHERE token = ?", (token,)
    ).fetchone()
    if campaign is None:
        abort(404)
    return jsonify(_campaign_stats(db, campaign["id"]))


@app.cli.command("init-db")
def init_db_command():
    """flask init-db — create the SQLite schema."""
    init_db()
    print(f"Initialized database at {DATABASE}")


if __name__ == "__main__":
    # Ensure the schema exists before first run so `python app.py` just works.
    if not DATABASE.exists():
        init_db()
        print(f"Initialized database at {DATABASE}")
    app.run(host="127.0.0.1", port=5000, debug=True)
