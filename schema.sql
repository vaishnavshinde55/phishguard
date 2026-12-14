-- PhishGuard database schema (SQLite).
--
-- Two tables only. Note what is deliberately absent: there is NO column
-- anywhere for a password, a credential, or personally identifying data.
-- The platform physically cannot store a captured password because there is
-- nowhere to put one.

CREATE TABLE IF NOT EXISTS campaigns (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    name        TEXT    NOT NULL,
    token       TEXT    NOT NULL UNIQUE,  -- random tracking token used in /s/<token>
    created_at  TEXT    NOT NULL          -- ISO-8601 UTC
);

CREATE TABLE IF NOT EXISTS events (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    campaign_id INTEGER NOT NULL,
    visitor_id  TEXT    NOT NULL,         -- random anonymous per-browser id, not PII
    event_type  TEXT    NOT NULL CHECK (event_type IN ('opened','clicked','submitted')),
    created_at  TEXT    NOT NULL,         -- ISO-8601 UTC
    FOREIGN KEY (campaign_id) REFERENCES campaigns (id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_events_campaign ON events (campaign_id);

-- Trainer/admin account for the dashboard side (one row). Victims of the
-- simulation never authenticate — only the trainer does. The password is
-- stored HASHED (werkzeug). The TOTP secret seeds RFC-6238 MFA. secret_key
-- persists the Flask session-signing key across restarts.
CREATE TABLE IF NOT EXISTS admin (
    id            INTEGER PRIMARY KEY CHECK (id = 1),
    username      TEXT    NOT NULL,
    password_hash TEXT    NOT NULL,   -- never plaintext
    totp_secret   TEXT    NOT NULL,   -- base32 TOTP seed
    mfa_confirmed INTEGER NOT NULL DEFAULT 0,
    secret_key    TEXT    NOT NULL
);
