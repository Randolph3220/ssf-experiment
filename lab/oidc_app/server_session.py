"""Standalone OIDC app with authenticated sessions stored in SQLite."""

import secrets
import sqlite3
import time
from contextlib import closing

from flask import session

from ssf_receiver import Inbox
from ssf_receiver.verify import SESSION_REVOKED

from .baseline import create_app, run
from .integrated import mount_receiver, session_identity


class BrowserSessions:
    def __init__(self, database, *, enforce_revocation):
        self.database = database
        self.enforce_revocation = enforce_revocation
        database.parent.mkdir(parents=True, exist_ok=True)
        with closing(self.connect()) as db, db:
            db.execute("""
                CREATE TABLE IF NOT EXISTS browser_sessions (
                    local_id TEXT PRIMARY KEY,
                    issuer TEXT NOT NULL,
                    sub TEXT NOT NULL,
                    sid TEXT NOT NULL,
                    expires_at INTEGER NOT NULL
                )
            """)
            db.execute("""
                CREATE INDEX IF NOT EXISTS browser_sessions_sid
                ON browser_sessions (issuer, sid)
            """)

    def connect(self):
        return sqlite3.connect(self.database, timeout=2)

    def create(self, identity, previous_id=None):
        local_id = secrets.token_urlsafe(32)
        now = int(time.time())
        with closing(self.connect()) as db, db:
            # Serialize the revocation check and session creation against SET intake.
            db.execute("BEGIN IMMEDIATE")
            if self.enforce_revocation and db.execute("""
                SELECT 1 FROM received_events
                WHERE event_type=? AND subject_issuer=? AND subject_id=?
                LIMIT 1
            """, (SESSION_REVOKED, identity["iss"], identity["sid"])).fetchone():
                raise ValueError("OIDC session was revoked")
            db.execute("DELETE FROM browser_sessions WHERE local_id=? OR expires_at<=?", (previous_id, now))
            db.execute("""
                INSERT INTO browser_sessions (local_id, issuer, sub, sid, expires_at)
                VALUES (?, ?, ?, ?, ?)
            """, (local_id, identity["iss"], identity["sub"], identity["sid"], now + 1800))
        return local_id

    def read(self, local_id):
        if local_id is None:
            return None
        with closing(self.connect()) as db:
            row = db.execute("""
                SELECT issuer, sub, sid FROM browser_sessions
                WHERE local_id=? AND expires_at>?
            """, (local_id, int(time.time()))).fetchone()
        if row:
            return dict(zip(("iss", "sub", "sid"), row))
        return None

    @staticmethod
    def revoke(db, issuer, sid):
        db.execute("DELETE FROM browser_sessions WHERE issuer=? AND sid=?", (issuer, sid))


def create_server_app(settings, relative):
    database = relative / settings.get("session_database", "app-server.sqlite3")
    inbox = Inbox(database) if settings.get("ssf") else None
    sessions = BrowserSessions(database, enforce_revocation=inbox is not None)

    def remember(identity):
        local_id = sessions.create(identity, session.get("local_session"))
        session.clear()
        session["local_session"] = local_id

    def current_identity():
        return sessions.read(session.get("local_session"))

    app = create_app(settings, identity_for_session=session_identity,
                     store_identity=remember, read_identity=current_identity)
    app.config["SESSION_COOKIE_NAME"] = "ssf_server_app"
    if inbox is not None:
        mount_receiver(app, settings, relative, inbox, on_insert=sessions.revoke)
    return app


if __name__ == "__main__":
    run(create_server_app)
