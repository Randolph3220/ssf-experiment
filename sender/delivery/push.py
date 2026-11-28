"""Sign each delivery once and retry the same SET after transient failures."""
import json
import time
from uuid import uuid4

import jwt
import requests


class Push:
    def __init__(self, store, *, issuer, streams, private_key, key_id, http=None, receiver_ca_file=None,
                 require_https=False):
        self.store = store
        self.issuer = issuer
        self.streams = streams
        self.private_key = private_key
        self.key_id = key_id
        self.require_https = require_https
        self.http = http or requests.Session()
        if http is None:
            self.http.trust_env = False
        if receiver_ca_file:
            self.http.verify = receiver_ca_file

    def schedule(self):
        with self.store.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            for row in db.execute("SELECT id, body FROM outbox WHERE scheduled=0 LIMIT 100").fetchall():
                event = json.loads(row["body"])
                event_type = next(iter(event["events"]))
                matched = False
                for stream in self.streams:
                    if event["subject_issuer"] != stream["subject_issuer"] or event_type not in stream["events"]:
                        continue
                    claims = {"iss": self.issuer, "aud": stream["audience"], "iat": int(time.time()),
                              "jti": str(uuid4()), "sub_id": event["sub_id"], "events": event["events"]}
                    token = jwt.encode(claims, self.private_key, algorithm="RS256",
                                       headers={"typ": "secevent+jwt", "kid": self.key_id})
                    db.execute("INSERT INTO deliveries(event_id,stream_id,url,token) VALUES (?,?,?,?)",
                               (row["id"], stream["id"], stream["url"], token))
                    matched = True
                db.execute("UPDATE outbox SET scheduled=? WHERE id=?", (1 if matched else 2, row["id"]))

    def send_due(self):
        with self.store.connect() as db:
            pending = db.execute("SELECT * FROM deliveries WHERE state='pending' AND next_attempt<=? "
                                 "ORDER BY next_attempt,id LIMIT 20", (time.time(),)).fetchall()
        for row in pending:
            attempts = row["attempts"] + 1
            if self.require_https:
                stream = next((stream for stream in self.streams if stream["id"] == row["stream_id"]), None)
                claims = jwt.decode(row["token"], options={"verify_signature": False})
                if (not stream or not row["url"].startswith("https://") or row["url"] != stream["url"]
                        or claims.get("iss") != self.issuer or claims.get("aud") != stream["audience"]):
                    with self.store.connect() as db:
                        db.execute("UPDATE deliveries SET state='failed',last_result=? WHERE id=?",
                                   ("stale_stream_config", row["id"]))
                    continue
            try:
                response = self.http.post(row["url"], data=row["token"],
                    headers={"Content-Type": "application/secevent+jwt"},
                    timeout=5, allow_redirects=False)
                code = response.status_code
            except requests.RequestException:
                code = None
            if code == 202:
                state = "delivered"
            elif attempts < 8 and (code is None or code in (408, 425, 429) or 500 <= code < 600):
                state = "pending"
            else:
                state = "failed"
            with self.store.connect() as db:
                db.execute("UPDATE deliveries SET state=?,attempts=?,next_attempt=?,last_result=? WHERE id=?",
                           (state, attempts, time.time() + min(2 ** attempts, 300),
                            str(code) if code is not None else "network_error", row["id"]))
