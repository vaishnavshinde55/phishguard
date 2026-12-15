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

import io
import os
import secrets
import sqlite3
import time
from datetime import datetime, timezone
from functools import wraps
from pathlib import Path

import pyotp
import qrcode
import qrcode.image.svg
from flask import (
    Flask,
    abort,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.security import check_password_hash, generate_password_hash

BASE_DIR = Path(__file__).resolve().parent
DATABASE = BASE_DIR / "instance" / "phishguard.db"
SCHEMA = BASE_DIR / "schema.sql"

app = Flask(__name__)
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
)

# On Render the app runs behind one HTTPS proxy. Trusting that proxy's
# X-Forwarded-For / X-Forwarded-Proto headers makes tracking links come out as
# https:// and gives the login throttle the real client IP; the session cookie
# is then marked Secure. Render sets RENDER in every service's environment.
if os.environ.get("RENDER") or os.environ.get("BEHIND_PROXY") == "1":
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1)
    app.config["SESSION_COOKIE_SECURE"] = True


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
# Trainer authentication: password + TOTP MFA
# ---------------------------------------------------------------------------
# Only the TRAINER side (dashboard, campaign management) is protected. The
# lure/capture side is intentionally open — simulated victims never log in.

# Default demo credentials, overridable by environment variables so a real
# deployment never ships with these. Documented in the README.
DEFAULT_ADMIN_USER = os.environ.get("PHISHGUARD_ADMIN_USER", "admin")
DEFAULT_ADMIN_PASSWORD = os.environ.get("PHISHGUARD_ADMIN_PASSWORD", "phishguard")


def _ensure_admin():
    """Create the single admin row on first run and return it.

    Uses its own short-lived connection so it also works outside a request
    (startup, CLI, a fresh container). The password is hashed; the TOTP secret
    and a fallback session key are generated once and persisted.
    """
    DATABASE.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(DATABASE)
    db.row_factory = sqlite3.Row
    with open(SCHEMA, "r", encoding="utf-8") as fh:
        db.executescript(fh.read())  # all tables use IF NOT EXISTS
    row = db.execute("SELECT * FROM admin WHERE id = 1").fetchone()
    if row is None:
        try:
            db.execute(
                """INSERT INTO admin
                   (id, username, password_hash, totp_secret, mfa_confirmed, secret_key)
                   VALUES (1, ?, ?, ?, 0, ?)""",
                (
                    DEFAULT_ADMIN_USER,
                    generate_password_hash(DEFAULT_ADMIN_PASSWORD),
                    pyotp.random_base32(),
                    secrets.token_hex(32),
                ),
            )
            db.commit()
        except sqlite3.IntegrityError:
            # Another worker inserted it first (multi-worker cold start).
            pass
        row = db.execute("SELECT * FROM admin WHERE id = 1").fetchone()
    db.close()
    return row


# A fixed, public demo campaign so anyone can try the trainee side at /s/demo
# without a trainer login. Render's free tier wipes the database on restart,
# so it is re-created on startup. Set PHISHGUARD_DEMO=0 to turn it off.
DEMO_TOKEN = "demo"


def _ensure_demo_campaign():
    if os.environ.get("PHISHGUARD_DEMO", "1") in ("0", "false", "False"):
        return
    db = sqlite3.connect(DATABASE)
    db.execute(
        "INSERT OR IGNORE INTO campaigns (name, token, created_at) VALUES (?, ?, ?)",
        ("Public demo", DEMO_TOKEN, now_iso()),
    )
    db.commit()
    db.close()


def _init_app():
    """Create the schema, admin row and demo campaign, and load the session key.

    Runs once when the module is imported (each gunicorn worker imports it),
    so the session key is already set when the very first request arrives.
    The key prefers an environment variable (SECRET_KEY) so sessions stay
    valid across restarts and workers in production; locally it falls back to
    the value persisted in the database.
    """
    admin = _ensure_admin()
    _ensure_demo_campaign()
    app.secret_key = (
        os.environ.get("SECRET_KEY")
        or os.environ.get("PHISHGUARD_SECRET_KEY")
        or admin["secret_key"]
    )


_init_app()


def login_required(view):
    """Gate a trainer view behind a completed password + MFA login."""
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not session.get("authed"):
            return redirect(url_for("login", next=request.path))
        return view(*args, **kwargs)
    return wrapped


# Brute-force throttle for the trainer login and MFA steps: after
# MAX_FAILED_ATTEMPTS wrong passwords or codes from one IP within
# LOCKOUT_SECONDS, further attempts are refused until the window passes. Kept
# in memory (per worker process) to stay dependency-free; a larger deployment
# would keep these counters in Redis or the database.
MAX_FAILED_ATTEMPTS = 5
LOCKOUT_SECONDS = 10 * 60
_failed_attempts = {}  # client IP -> timestamps of recent failures


def _recent_failures(ip):
    cutoff = time.monotonic() - LOCKOUT_SECONDS
    recent = [t for t in _failed_attempts.get(ip, []) if t > cutoff]
    if recent:
        _failed_attempts[ip] = recent
    else:
        _failed_attempts.pop(ip, None)
    return len(recent)


def _is_locked_out():
    return _recent_failures(request.remote_addr) >= MAX_FAILED_ATTEMPTS


def _note_failure():
    _failed_attempts.setdefault(request.remote_addr, []).append(time.monotonic())


TOO_MANY_ATTEMPTS = "Too many failed attempts. Please wait 10 minutes and try again."


def _qr_svg(data):
    """Render an otpauth URI to an inline SVG QR code (no Pillow needed)."""
    img = qrcode.make(data, image_factory=qrcode.image.svg.SvgPathImage, box_size=9)
    buf = io.BytesIO()
    img.save(buf)
    return buf.getvalue().decode("utf-8")


@app.route("/login", methods=["GET", "POST"])
def login():
    """Step 1 of trainer login: username + password."""
    db = get_db()
    admin = db.execute("SELECT * FROM admin WHERE id = 1").fetchone()
    error = None
    if request.method == "POST":
        if _is_locked_out():
            return render_template("login.html", error=TOO_MANY_ATTEMPTS), 429
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        if (
            admin is not None
            and username == admin["username"]
            and check_password_hash(admin["password_hash"], password)
        ):
            session.clear()
            session["pw_user"] = username
            return redirect(url_for("mfa"))
        _note_failure()
        error = "Invalid username or password."
    return render_template("login.html", error=error)


@app.route("/mfa", methods=["GET", "POST"])
def mfa():
    """Step 2 of trainer login: TOTP 6-digit code (with first-time enrollment)."""
    if not session.get("pw_user"):
        return redirect(url_for("login"))
    db = get_db()
    admin = db.execute("SELECT * FROM admin WHERE id = 1").fetchone()
    totp = pyotp.TOTP(admin["totp_secret"])
    enrolling = not admin["mfa_confirmed"]
    error = None
    if request.method == "POST":
        code = request.form.get("code", "").strip().replace(" ", "")
        if _is_locked_out():
            error = TOO_MANY_ATTEMPTS
        elif totp.verify(code, valid_window=1):
            if enrolling:
                db.execute("UPDATE admin SET mfa_confirmed = 1 WHERE id = 1")
                db.commit()
            _failed_attempts.pop(request.remote_addr, None)
            session["authed"] = True
            session.pop("pw_user", None)
            return redirect(url_for("home"))
        else:
            _note_failure()
            error = "Invalid code. Please try again."

    qr_svg = uri = secret = None
    if enrolling:
        uri = totp.provisioning_uri(name=admin["username"], issuer_name="PhishGuard")
        secret = admin["totp_secret"]
        qr_svg = _qr_svg(uri)
    return render_template(
        "mfa.html", enrolling=enrolling, error=error, qr_svg=qr_svg, uri=uri, secret=secret
    )


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


# ---------------------------------------------------------------------------
# Trainer-facing pages
# ---------------------------------------------------------------------------

@app.route("/")
@login_required
def home():
    """Landing/overview page for the trainer."""
    db = get_db()
    campaigns = db.execute(
        "SELECT * FROM campaigns ORDER BY created_at DESC"
    ).fetchall()
    return render_template("index.html", campaigns=campaigns)


@app.route("/campaigns/new", methods=["POST"])
@login_required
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
@login_required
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

    # Fail rate: of the people who clicked through to the lure, how many
    # submitted the fake form. In the normal flow every submitter clicked
    # first (same visitor cookie), so submitted <= clicked; the min() guards
    # the edge case of a visitor who reached a form page directly.
    clicked = counts["clicked"]
    submitted = counts["submitted"]
    fail_rate = round(min(submitted, clicked) / clicked * 100, 1) if clicked else 0.0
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

      1. The only thing persisted is an anonymous event row:
             (campaign_id, random visitor_id, timestamp, "submitted")
         No password, email, or other field value is ever written to the
         database, a log, or the network.
      2. We never persist request.form["password"]. On the login and SSO
         pages it is not read at all; it is held in memory by the server for
         the duration of the request and dropped when the request ends.
      3. The one place a password value is read is the reset flow's equality
         check (New password == Confirm new password). That comparison is
         ephemeral: the two values are compared in memory and never stored,
         logged, or transmitted.

    To keep the discard auditable, we look at the submitted field *names*
    only and log which credential-like fields were thrown away. The event
    row itself takes no form value at all (see _record_event).
    """
    db = get_db()
    campaign = db.execute(
        "SELECT * FROM campaigns WHERE token = ?", (token,)
    ).fetchone()
    if campaign is None:
        abort(404)

    # --- Explicit, auditable discard of all credential material -------------
    # Look at the submitted field *names* only, never their values. Any field
    # that could carry a secret is listed here so the log line below can name
    # what was thrown away; none of their values is ever read for storage.
    credential_fields = {
        "username", "email",
        "password", "passwd", "pass", "pwd", "otp", "mfa", "pin",
        "new_password", "confirm_password", "password1", "password2",
    }
    discarded = sorted(set(request.form.keys()) & credential_fields)
    app.logger.info(
        "capture for campaign %s: discarded fields=%s, "
        "recording event only (no values stored)",
        campaign["id"],
        discarded,
    )
    # Note what we did NOT do: no `pw = request.form["password"]`, no DB write
    # of any value, no outbound request. The password simply dies with the
    # request.
    # ------------------------------------------------------------------------

    vid = _get_or_make_visitor_id()
    src = request.form.get("src", "")

    # --- Reset flow: the two new-password fields must match -----------------
    # A real "set a new password" page rejects mismatched entries. We compare
    # the submitted values EPHEMERALLY, in memory, only to check equality —
    # the values are never stored, logged, or sent anywhere, and they are
    # dropped as soon as this request ends. (The audit above logs field names
    # only, never values.)
    if src == "reset":
        if request.form.get("password", "") != request.form.get("confirm_password", ""):
            resp = app.make_response(
                render_template(
                    "reset_new.html",
                    token=token,
                    campaign=campaign,
                    rid=request.form.get("rid", ""),
                    error="Passwords don't match.",
                )
            )
            resp.set_cookie("pg_vid", vid, max_age=60 * 60, samesite="Lax")
            return resp
    # ------------------------------------------------------------------------

    # --- "Fake rejection" phishing technique, as a SIMULATION ---------------
    # A classic attacker trick: on the first submit, claim the password was
    # wrong ("try again") and re-show the login form. The page never actually
    # checked anything — the point is to make a victim who mistyped re-enter
    # the *correct* password. We reproduce the trick purely to teach it; we
    # still validate nothing and store nothing. Only the login and SSO pages
    # do this; the reset-password flow proceeds straight through.
    first_attempt = request.cookies.get("pg_attempt") != "1"
    if src in ("login", "sso") and first_attempt:
        template = "landing.html" if src == "login" else "sso.html"
        resp = app.make_response(
            render_template(template, token=token, campaign=campaign, error=True)
        )
        resp.set_cookie("pg_vid", vid, max_age=60 * 60, samesite="Lax")
        resp.set_cookie("pg_attempt", "1", max_age=60 * 60, samesite="Lax")
        return resp
    # ------------------------------------------------------------------------

    # Second attempt (or a flow without the fake rejection): record the fail.
    _record_event(db, campaign["id"], vid, "submitted")

    # Pass retry=1 only when the trainee went through the fake rejection, so
    # the teachable moment can explain it.
    extra = {"retry": "1"} if src in ("login", "sso") else {}
    resp = app.make_response(
        redirect(url_for("teachable_moment", token=token, **extra))
    )
    resp.set_cookie("pg_vid", vid, max_age=60 * 60, samesite="Lax")
    resp.set_cookie("pg_attempt", "", expires=0)  # reset for the next run
    return resp


@app.route("/sso/<token>")
def sso_login(token):
    """MailHub SSO sign-in page.

    The intermediate screen the 'Continue with MailHub SSO' button opens. Its
    form posts to /capture, so a trainee who signs in via the fake SSO portal
    lands on the teachable moment and counts as a fail. Stores no credentials.
    """
    db = get_db()
    campaign = db.execute(
        "SELECT * FROM campaigns WHERE token = ?", (token,)
    ).fetchone()
    if campaign is None:
        abort(404)
    return render_template("sso.html", token=token, campaign=campaign)


def _require_campaign(db, token):
    campaign = db.execute(
        "SELECT * FROM campaigns WHERE token = ?", (token,)
    ).fetchone()
    if campaign is None:
        abort(404)
    return campaign


@app.route("/reset/<token>")
def reset_password(token):
    """Step 1 of the simulated reset flow: the 'forgot password' email form."""
    db = get_db()
    campaign = _require_campaign(db, token)
    return render_template("reset.html", token=token, campaign=campaign)


@app.route("/reset/<token>/sent", methods=["POST"])
def reset_sent(token):
    """Step 2: the 'we've emailed you a reset link' confirmation.

    No real email is ever sent. We deliberately do NOT read or store the email
    address the trainee typed — the POST body is ignored entirely. We mint a
    random, throwaway reset id purely so the simulated link looks realistic,
    and surface that link ON THIS PAGE instead of in anyone's inbox.
    """
    db = get_db()
    campaign = _require_campaign(db, token)
    # Note: request.form (which holds the typed email) is intentionally not
    # read here. Nothing about the email is persisted.
    rid = secrets.token_urlsafe(6)
    return render_template("reset_sent.html", token=token, rid=rid, campaign=campaign)


@app.route("/reset/<token>/new")
def reset_new(token):
    """Step 3: the 'set a new password' page the simulated link opens.

    Submitting it posts to /capture, which discards the password and records a
    'submitted' fail before the teachable moment.
    """
    db = get_db()
    campaign = _require_campaign(db, token)
    rid = request.args.get("rid", "")
    return render_template("reset_new.html", token=token, rid=rid, campaign=campaign)


@app.route("/learn/<token>")
def teachable_moment(token):
    """The instant debrief shown right after a simulated submit."""
    db = get_db()
    campaign = _require_campaign(db, token)
    fake_rejection = request.args.get("retry") == "1"
    return render_template(
        "teachable_moment.html", campaign=campaign, fake_rejection=fake_rejection
    )


EVENT_TYPES = {"opened", "clicked", "submitted"}


def _record_event(db, campaign_id, visitor_id, event_type):
    """Insert one anonymous event. Never receives or stores a password."""
    if event_type not in EVENT_TYPES:
        raise ValueError(f"unknown event type: {event_type!r}")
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
@login_required
def api_stats(token):
    db = get_db()
    campaign = db.execute(
        "SELECT id FROM campaigns WHERE token = ?", (token,)
    ).fetchone()
    if campaign is None:
        abort(404)
    return jsonify(_campaign_stats(db, campaign["id"]))


@app.route("/favicon.ico")
def favicon():
    return redirect(url_for("static", filename="img/phishguard.svg"))


@app.cli.command("init-db")
def init_db_command():
    """flask init-db — create the SQLite schema."""
    init_db()
    print(f"Initialized database at {DATABASE}")


if __name__ == "__main__":
    # Local development entrypoint. In production (e.g. Render) gunicorn imports
    # the `app` object directly — `gunicorn app:app` — and this block never runs,
    # so there is no Flask debug server and no reloader in production.
    # Local runs listen on this machine only, with the debugger OFF by default:
    # Werkzeug's interactive debugger can run arbitrary Python, so it must
    # never be reachable from the network. Opt in with FLASK_DEBUG=1, and set
    # HOST=0.0.0.0 only if you really need other devices to reach it.
    port = int(os.environ.get("PORT", "5000"))
    host = os.environ.get("HOST", "127.0.0.1")
    debug = os.environ.get("FLASK_DEBUG", "0") in ("1", "true", "True")
    app.run(host=host, port=port, debug=debug)
