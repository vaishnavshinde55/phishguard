"""Tests for PhishGuard's core promises: trainer pages are locked behind
password + MFA, the simulation flow works, and nothing a trainee types is
ever stored or logged."""

import logging

import pyotp
import pytest

import app as phishguard

SECRET_PASSWORD = "Correct-Horse-Battery-9!"
SECRET_EMAIL = "trainee.secret@company.example"


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(phishguard, "DATABASE", tmp_path / "test.db")
    monkeypatch.setattr(phishguard.app, "secret_key", None)
    phishguard._init_app()
    phishguard._failed_attempts.clear()
    phishguard.app.config["TESTING"] = True
    with phishguard.app.test_client() as c:
        yield c


def admin_row():
    import sqlite3
    db = sqlite3.connect(phishguard.DATABASE)
    db.row_factory = sqlite3.Row
    row = db.execute("SELECT * FROM admin WHERE id = 1").fetchone()
    db.close()
    return row


def sign_in(client):
    r = client.post("/login", data={"username": "admin", "password": "phishguard"})
    assert r.status_code == 302 and r.headers["Location"].endswith("/mfa")
    code = pyotp.TOTP(admin_row()["totp_secret"]).now()
    r = client.post("/mfa", data={"code": code})
    assert r.status_code == 302 and r.headers["Location"].endswith("/")


def submit_login_form(client, token="demo"):
    return client.post(
        f"/capture/{token}",
        data={"src": "login", "username": SECRET_EMAIL, "password": SECRET_PASSWORD},
    )


def test_trainer_pages_need_login(client):
    for path in ("/", "/campaigns/demo", "/api/campaigns/demo/stats"):
        r = client.get(path)
        assert r.status_code == 302 and "/login" in r.headers["Location"]


def test_wrong_password_and_wrong_mfa_code_are_rejected(client):
    r = client.post("/login", data={"username": "admin", "password": "nope"})
    assert b"Invalid username or password" in r.data
    client.post("/login", data={"username": "admin", "password": "phishguard"})
    r = client.post("/mfa", data={"code": "000000"})
    assert b"Invalid code" in r.data
    assert client.get("/").status_code == 302


def test_password_then_mfa_signs_in(client):
    sign_in(client)
    assert client.get("/").status_code == 200


def test_repeated_failures_lock_out_login(client):
    for _ in range(phishguard.MAX_FAILED_ATTEMPTS):
        client.post("/login", data={"username": "admin", "password": "nope"})
    r = client.post("/login", data={"username": "admin", "password": "phishguard"})
    assert r.status_code == 429


def test_public_demo_campaign_shows_mailhub_page(client):
    r = client.get("/s/demo")
    assert r.status_code == 200 and b"MailHub" in r.data


def test_unknown_token_is_404(client):
    assert client.get("/s/not-a-real-token").status_code == 404
    assert submit_login_form(client, "not-a-real-token").status_code == 404


def test_fake_rejection_then_teachable_moment(client):
    client.get("/s/demo")
    first = submit_login_form(client)
    assert first.status_code == 200  # the "wrong password" trick
    second = submit_login_form(client)
    assert second.status_code == 302
    assert second.headers["Location"].endswith("/learn/demo?retry=1")
    assert client.get("/learn/demo?retry=1").status_code == 200


def test_reset_flow_rejects_mismatched_passwords(client):
    r = client.post(
        "/capture/demo",
        data={"src": "reset", "password": "abc", "confirm_password": "abd"},
    )
    assert b"match" in r.data


def test_typed_credentials_are_never_stored_or_logged(client, caplog):
    caplog.set_level(logging.DEBUG)
    client.get("/s/demo")
    submit_login_form(client)
    submit_login_form(client)
    client.post("/reset/demo/sent", data={"username": SECRET_EMAIL})
    client.post(
        "/capture/demo",
        data={"src": "reset", "password": SECRET_PASSWORD,
              "confirm_password": SECRET_PASSWORD},
    )
    raw = phishguard.DATABASE.read_bytes()
    for secret in (SECRET_PASSWORD, SECRET_EMAIL):
        assert secret.encode() not in raw
        assert secret not in caplog.text


def test_dashboard_counts_and_fail_rate(client):
    client.get("/pixel/demo.png")
    client.get("/s/demo")
    submit_login_form(client)
    submit_login_form(client)
    sign_in(client)
    stats = client.get("/api/campaigns/demo/stats").get_json()
    assert stats == {"opened": 1, "clicked": 1, "submitted": 1, "fail_rate": 100.0}

