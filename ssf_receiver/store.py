"""Persist accepted events and deduplicate across processes and restarts."""

import hashlib
import json
import sqlite3
from contextlib import closing
from pathlib import Path

from .verify import CREDENTIAL_CHANGE, SESSION_REVOKED


class Inbox:
    def __init__(self, path):
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("""
                CREATE TABLE IF NOT EXISTS received_events (
                    issuer TEXT NOT NULL,
                    audience TEXT NOT NULL,
                    jti TEXT NOT NULL,
                    issued_at INTEGER NOT NULL,
                    event_type TEXT NOT NULL,
                    subject_issuer TEXT NOT NULL,
                    subject_id TEXT NOT NULL,
                    details TEXT NOT NULL,
                    token_digest TEXT NOT NULL,
                    received_at INTEGER NOT NULL DEFAULT (CAST(strftime('%s', 'now') AS INTEGER)),
                    PRIMARY KEY (issuer, jti)
                )
            """)
            db.execute("""
                CREATE INDEX IF NOT EXISTS received_events_subject
                ON received_events (event_type, subject_issuer, subject_id)
            """)

    def save(self, token, event, *, on_insert=None):
        """Record the SET and apply any local database action in the same transaction."""
        issuer, audience, jti, issued_at, event_type, subject_issuer, subject_id, details = event
        digest = hashlib.sha256(token).hexdigest()
        body = json.dumps(details, allow_nan=False)
        with closing(sqlite3.connect(self.path, timeout=2)) as db, db:
            inserted = db.execute("""
                INSERT INTO received_events (
                    issuer, audience, jti, issued_at, event_type, subject_issuer, subject_id, details, token_digest
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(issuer, jti) DO NOTHING
            """, (issuer, audience, jti, issued_at, event_type, subject_issuer, subject_id, body, digest))
            if inserted.rowcount:
                if on_insert is not None:
                    on_insert(db, subject_issuer, subject_id)
                return "stored"
            existing, = db.execute("SELECT token_digest FROM received_events WHERE issuer=? AND jti=?",
                                   (issuer, jti)).fetchone()
            return "duplicate" if existing == digest else "conflict"


class AccessEvents:
    """Read the committed events that apply to a gateway identity."""

    def __init__(self, path):
        self.uri = Path(path).resolve().as_uri() + "?mode=ro"

    def for_identity(self, issuer, sub, sid):
        with closing(sqlite3.connect(self.uri, uri=True, timeout=2)) as db:
            return db.execute("""
                SELECT EXISTS (
                    SELECT 1 FROM received_events
                    WHERE event_type = ? AND subject_issuer = ? AND subject_id = ?
                ), (
                    SELECT MAX(COALESCE(MIN(json_extract(details, '$.event_timestamp'), received_at), received_at))
                    FROM received_events
                    WHERE event_type = ? AND subject_issuer = ? AND subject_id = ?
                )
            """, (SESSION_REVOKED, issuer, sid, CREDENTIAL_CHANGE, issuer, sub)).fetchone()
