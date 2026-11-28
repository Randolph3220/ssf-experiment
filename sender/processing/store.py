"""Durably accept records, advance polling checkpoints and retain delivery work."""
import hashlib
import json
import sqlite3
from contextlib import contextmanager
from pathlib import Path

from .events import map_event

SCHEMA = """
CREATE TABLE IF NOT EXISTS records (
    source TEXT NOT NULL, record_key TEXT NOT NULL, body TEXT NOT NULL, status TEXT NOT NULL,
    PRIMARY KEY (source, record_key)
);
CREATE TABLE IF NOT EXISTS conflicts (
    source TEXT NOT NULL, record_key TEXT NOT NULL, body TEXT NOT NULL,
    UNIQUE(source, record_key, body)
);
CREATE TABLE IF NOT EXISTS outbox (
    id INTEGER PRIMARY KEY, body TEXT NOT NULL, scheduled INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS cursors (
    source TEXT NOT NULL, feed TEXT NOT NULL, end_ms INTEGER NOT NULL, PRIMARY KEY(source, feed)
);
CREATE TABLE IF NOT EXISTS deliveries (
    id INTEGER PRIMARY KEY, event_id INTEGER NOT NULL, stream_id TEXT NOT NULL, url TEXT NOT NULL,
    token TEXT NOT NULL, state TEXT NOT NULL DEFAULT 'pending',
    attempts INTEGER NOT NULL DEFAULT 0, next_attempt REAL NOT NULL DEFAULT 0, last_result TEXT,
    UNIQUE(event_id, stream_id)
);
"""


class Store:
    def __init__(self, path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.connect() as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.executescript(SCHEMA)

    @contextmanager
    def connect(self):
        db = sqlite3.connect(self.path, timeout=10)
        db.row_factory = sqlite3.Row
        try:
            with db:
                yield db
        finally:
            db.close()

    def cursor(self, source, feed):
        with self.connect() as db:
            row = db.execute("SELECT end_ms FROM cursors WHERE source=? AND feed=?", (source, feed)).fetchone()
        return row["end_ms"] if row else None

    def ingest(self, events, checkpoint=None):
        outcomes = []
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            for event in events:
                source = event["source"]
                body = json.dumps(event, sort_keys=True, separators=(",", ":"))
                key = event["record_key"] or "!missing:" + hashlib.sha256(body.encode()).hexdigest()
                existing = db.execute("SELECT body FROM records WHERE source=? AND record_key=?",
                                      (source, key)).fetchone()
                if existing:
                    status = "duplicate"
                    if existing["body"] != body:
                        db.execute("INSERT OR IGNORE INTO conflicts VALUES (?, ?, ?)", (source, key, body))
                        status = "conflict"
                else:
                    status, message = map_event(event)
                    db.execute("INSERT INTO records VALUES (?, ?, ?, ?)", (source, key, body, status))
                    if message:
                        db.execute("INSERT INTO outbox (body) VALUES (?)", (json.dumps(message),))
                outcomes.append(status)
            if checkpoint:
                db.execute("INSERT INTO cursors VALUES (?, ?, ?) ON CONFLICT(source, feed) "
                           "DO UPDATE SET end_ms=max(cursors.end_ms, excluded.end_ms)", checkpoint)
        return outcomes
