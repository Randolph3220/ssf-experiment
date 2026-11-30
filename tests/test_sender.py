import copy
import hashlib
import hmac
import json
import sqlite3
import tempfile
import time
import unittest
from contextlib import closing, contextmanager
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from ipaddress import IPv4Address
from pathlib import Path
from threading import Thread
from unittest.mock import Mock

import jwt
import requests
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from receiver.main import server_for
from sender.adapters import keycloak, zitadel
from sender.delivery.push import Push
from sender.main import handler_factory, https_settings
from sender.processing.store import Store

SAMPLES = Path(__file__).resolve().parents[1] / "lab" / "samples"


@contextmanager
def serve_https(server, context=None):
    if context:
        server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield
    finally:
        server.shutdown()
        thread.join()


def records():
    kc = json.loads((SAMPLES / "keycloak-event-samples.json").read_text())
    zi = json.loads((SAMPLES / "zitadel-event-samples.json").read_text())
    return [
        *[keycloak.normalize(row, source="kc", issuer=kc["issuer"], feed=feed)
          for feed, rows in (("events", kc["credential_change"]["observed_user_events"]),
                             ("admin-events", kc["targeted_session_revocation"]["observed_admin_events"]))
          for row in rows],
        *[zitadel.normalize(row, source="zi", issuer=zi["issuer"], expected_instance=None)
          for row in zi["verified_webhooks"]],
    ]


def write_test_certificate(folder):
    tls_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "localhost")])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(tls_key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=1)).not_valid_after(now + timedelta(hours=1))
            .add_extension(x509.SubjectAlternativeName([x509.IPAddress(IPv4Address("127.0.0.1"))]),
                           critical=False)
            .sign(tls_key, hashes.SHA256()))
    (folder / "tls.crt").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (folder / "tls.key").write_bytes(tls_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return {"cert_file": "tls.crt", "key_file": "tls.key"}


class SenderTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.path = Path(temporary.name) / "events.db"
        self.store = Store(self.path)

    def test_same_pipeline_for_four_real_records(self):
        events = [row for row in records() if row]
        self.assertEqual(len(events), 4)
        self.assertEqual(self.store.ingest(events), ["queued"] * 4)
        with self.store.connect() as db:
            outbox = [json.loads(row["body"]) for row in db.execute("SELECT * FROM outbox ORDER BY id")]
        self.assertEqual([sample["sub_id"]["format"] for sample in outbox],
                         ["iss_sub", "opaque", "iss_sub", "opaque"])
        self.assertEqual(outbox[0]["events"], outbox[2]["events"])
        self.assertEqual(outbox[1]["events"], outbox[3]["events"])

    def test_restart_duplicate_conflict_and_missing_sid(self):
        event = next(row for row in records() if row and row["operation"] == "session_revoked")
        self.assertEqual(self.store.ingest([event], (event["source"], "admin-events", 50)), ["queued"])
        restarted = Store(self.path)
        self.assertEqual(restarted.cursor(event["source"], "admin-events"), 50)
        altered = copy.deepcopy(event)
        altered["subject"]["id"] = "different"
        missing = copy.deepcopy(event)
        missing["record_key"] += "-missing-test"
        missing["subject"]["id"] = None
        self.assertEqual(restarted.ingest([event, altered, missing]),
                         ["duplicate", "conflict", "unresolved_subject"])
        with restarted.connect() as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM outbox").fetchone()[0], 1)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM conflicts").fetchone()[0], 1)

    def test_late_distinct_events_are_preserved(self):
        event = records()[0]
        late = dict(event, record_key="late", source_time="2020-01-01T00:00:00Z")
        self.assertEqual(self.store.ingest([event, late]), ["queued", "queued"])

    def test_signature_and_staleness(self):
        body, key, timestamp = b'{"test":1}', "unit-test-key", int(time.time())
        digest = hmac.new(key.encode(), f"{timestamp}.".encode() + body, hashlib.sha256).hexdigest()
        header = f"t={timestamp},v1={digest}"
        self.assertTrue(zitadel.verify(body, header, key, now=timestamp))
        self.assertFalse(zitadel.verify(body + b" ", header, key, now=timestamp))
        self.assertFalse(zitadel.verify(body, header, key, now=timestamp + 301))

    def test_keycloak_feed_failure_does_not_block_the_other_feed(self):
        password = records()[0]
        revocation = next(row for row in records()
                          if row and row["source"] == "kc" and row["operation"] == "session_revoked")
        reader = keycloak.AuditReader({"issuer": password["subject"]["issuer"], "source": "kc"}, "test")
        self.addCleanup(reader.http.close)
        self.store.ingest([], checkpoint=("kc", "events", 50))
        self.store.ingest([], checkpoint=("kc", "admin-events", 50))

        def read(feed, _start, _end):
            if feed == "events":
                yield password
                raise requests.HTTPError("Simulated failure after the first page")
            yield revocation

        reader.read = Mock(side_effect=read)
        with self.assertLogs(keycloak.__name__, level="WARNING") as logs:
            reader.poll(self.store)
        self.assertIn("failed for events: HTTPError", logs.output[0])
        self.assertEqual(self.store.cursor("kc", "events"), 50)
        self.assertGreater(self.store.cursor("kc", "admin-events"), 50)
        with self.store.connect() as db:
            saved = db.execute("SELECT record_key FROM records").fetchall()
        self.assertEqual([row["record_key"] for row in saved], [revocation["record_key"]])

    def test_https_discovery_and_signed_push(self):
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        folder = self.path.parent
        tls = write_test_certificate(folder)
        ca = folder / "tls.crt"
        jwk = jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key(), as_dict=True)
        jwk.update(kid="lab-key", alg="RS256", use="sig")
        received = []

        class Receiver(BaseHTTPRequestHandler):
            def log_message(self, *_args):
                pass

            def do_POST(self):
                token = self.rfile.read(int(self.headers["Content-Length"]))
                received.append((self.path, self.headers.get_content_type(), token))
                self.send_response(202)
                self.send_header("Content-Length", "0")
                self.end_headers()

        event_formats = {
            "https://schemas.openid.net/secevent/caep/event-type/credential-change": "iss_sub",
            "https://schemas.openid.net/secevent/caep/event-type/session-revoked": "opaque",
        }
        samples = [row for row in records() if row]
        self.store.ingest(samples)
        with (ThreadingHTTPServer(("127.0.0.1", 0), Receiver) as receiver,
              ThreadingHTTPServer(("127.0.0.1", 0), BaseHTTPRequestHandler) as sender,
              requests.Session() as client):
            origin = f"https://127.0.0.1:{sender.server_port}"
            issuer = origin + "/signals"
            context, routes = https_settings({"sender_issuer": issuer, "tls": tls}, folder)
            sender.RequestHandlerClass = handler_factory(self.store, None, None, jwk, routes)
            streams = [
                {"id": source, "audience": f"urn:test:{source}",
                 "url": f"https://127.0.0.1:{receiver.server_port}/{source}",
                 "subject_issuer": source_issuer, "events": list(event_formats)}
                for source, source_issuer in {row["source"]: row["subject"]["issuer"] for row in samples}.items()
            ]
            client.trust_env = False
            client.verify = str(ca)
            with serve_https(sender, context), serve_https(receiver, context):
                discovery = client.get(origin + "/.well-known/ssf-configuration/signals", timeout=5)
                self.assertEqual(discovery.status_code, 200)
                self.assertEqual(discovery.headers["Content-Type"], "application/json")
                self.assertEqual(discovery.json(), {
                    "issuer": issuer, "spec_version": "1_0", "jwks_uri": issuer + "/jwks",
                    "delivery_methods_supported": ["urn:ietf:rfc:8935"],
                })
                keys = client.get(discovery.json()["jwks_uri"], timeout=5)
                keys.raise_for_status()
                public_key = jwt.PyJWK.from_dict(keys.json()["keys"][0])
                push = Push(self.store, issuer=issuer, streams=streams, private_key=key, key_id="lab-key",
                            http=client, require_https=True)
                push.schedule()
                push.send_due()

        self.assertEqual(len(received), 4)
        identifiers = set()
        actual_subjects = set()
        for path, media_type, token in received:
            self.assertEqual(media_type, "application/secevent+jwt")
            header = jwt.get_unverified_header(token)
            self.assertEqual(header["typ"], "secevent+jwt")
            self.assertEqual(header["kid"], public_key.key_id)
            source = path.removeprefix("/")
            claims = jwt.decode(token, public_key.key, algorithms=["RS256"], issuer=issuer,
                                audience=f"urn:test:{source}",
                                options={"require": ["iat", "jti", "sub_id", "events"]})
            self.assertNotIn("sub", claims)
            self.assertNotIn("exp", claims)
            self.assertEqual(len(claims["events"]), 1)
            event_type = next(iter(claims["events"]))
            subject = claims["sub_id"]
            self.assertEqual(subject["format"], event_formats[event_type])
            if subject["format"] == "iss_sub":
                self.assertEqual(claims["events"][event_type], {"credential_type": "password",
                                                                "change_type": "update"})
                self.assertEqual(subject["iss"], next(s["subject_issuer"] for s in streams if s["id"] == source))
            actual_subjects.add((source, subject["format"], subject.get("sub", subject.get("id"))))
            identifiers.add(claims["jti"])
        self.assertEqual(len(identifiers), 4)
        self.assertEqual(actual_subjects, {(row["source"],
                                           "iss_sub" if row["subject"]["kind"] == "account" else "opaque",
                                           row["subject"]["id"]) for row in samples})
        with self.store.connect() as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM deliveries WHERE state='delivered' "
                                        "AND last_result='202'").fetchone()[0], 4)

    def test_one_receiver_retry_does_not_affect_the_other(self):
        event = records()[0]
        self.store.ingest([event])
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        http = Mock()
        http.post.side_effect = [Mock(status_code=202), Mock(status_code=503), Mock(status_code=202)]
        streams = [{"id": name, "audience": name, "url": f"https://example.test/{name}",
                    "subject_issuer": event["subject"]["issuer"],
                    "events": ["https://schemas.openid.net/secevent/caep/event-type/credential-change"]}
                   for name in ("a", "b")]
        push = Push(self.store, issuer="https://sender.test", streams=streams,
                    private_key=key, key_id="test", http=http)
        push.schedule()
        push.send_due()
        with self.store.connect() as db:
            db.execute("UPDATE deliveries SET next_attempt=0")
        push.store = Store(self.path)
        push.schedule()
        push.send_due()
        calls = http.post.call_args_list
        self.assertEqual(len(calls), 3)
        self.assertEqual(calls[1].kwargs["data"], calls[2].kwargs["data"])
        token = jwt.decode(calls[2].kwargs["data"], key.public_key(), algorithms=["RS256"],
                           issuer="https://sender.test", audience="b")
        self.assertIn("jti", token)
        with self.store.connect() as db:
            self.assertEqual([r["state"] for r in db.execute("SELECT state FROM deliveries ORDER BY id")],
                             ["delivered", "delivered"])


class ReceiverIntegrationTest(unittest.TestCase):
    def test_https_push_persistence_rejection_and_replay(self):
        samples = [event for event in records() if event]
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        other_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        jwk = jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key(), as_dict=True)
        jwk.update(kid="lab-key", alg="RS256", use="sig")
        event_types = [
            "https://schemas.openid.net/secevent/caep/event-type/credential-change",
            "https://schemas.openid.net/secevent/caep/event-type/session-revoked",
        ]
        with (tempfile.TemporaryDirectory() as directory,
              ThreadingHTTPServer(("127.0.0.1", 0), BaseHTTPRequestHandler) as sender,
              requests.Session() as http):
            folder = Path(directory)
            tls = write_test_certificate(folder)
            issuer = f"https://127.0.0.1:{sender.server_port}/signals"
            context, routes = https_settings({"sender_issuer": issuer, "tls": tls}, folder)
            store = Store(folder / "sender.sqlite3")
            store.ingest(samples)
            sender.RequestHandlerClass = handler_factory(store, None, None, jwk, routes)
            streams = [
                {"id": source, "issuer": issuer, "audience": f"urn:test:{source}",
                 "subject_issuer": subject_issuer, "events": event_types}
                for source, subject_issuer in {row["source"]: row["subject"]["issuer"] for row in samples}.items()
            ]
            config = folder / "receiver.json"
            database = folder / "receiver.sqlite3"
            config.write_text(json.dumps({"port": 0, "database": database.name, "tls": tls,
                                          "sender_ca_file": tls["cert_file"], "streams": streams}), encoding="utf-8")
            http.trust_env = False
            http.verify = str(folder / tls["cert_file"])

            def post(receiver, token):
                url = f"https://127.0.0.1:{receiver.server_port}/events"
                return http.post(url, data=token, headers={"Content-Type": "application/secevent+jwt"}, timeout=5)

            with serve_https(sender, context):
                with server_for(config) as receiver, serve_https(receiver):
                    url = f"https://127.0.0.1:{receiver.server_port}/events"
                    push = Push(store, issuer=issuer, streams=[dict(stream, url=url) for stream in streams],
                                private_key=key, key_id=jwk["kid"], http=http, require_https=True)
                    push.schedule()
                    push.send_due()
                    with store.connect() as db:
                        deliveries = db.execute("SELECT * FROM deliveries ORDER BY id").fetchall()
                    self.assertEqual([(row["state"], row["last_result"]) for row in deliveries],
                                     [("delivered", "202")] * 4)
                    token = deliveries[0]["token"]
                    claims = jwt.decode(token, options={"verify_signature": False})
                    header = jwt.get_unverified_header(token)
                    for invalid in (
                        jwt.encode(claims, other_key, algorithm="RS256", headers=header),
                        jwt.encode(dict(claims, iss="https://unconfigured.example"), key,
                                   algorithm="RS256", headers=header),
                        jwt.encode(dict(claims, aud="urn:test:unknown"), key, algorithm="RS256", headers=header),
                        jwt.encode(dict(claims, sub_id={"format": "opaque"}), key, algorithm="RS256", headers=header),
                        jwt.encode(dict(claims, events={"urn:test:unsupported": {}}), key,
                                   algorithm="RS256", headers=header),
                        jwt.encode(dict(claims, iat=claims["iat"] - 1), key, algorithm="RS256", headers=header),
                    ):
                        response = post(receiver, invalid)
                        self.assertEqual(response.status_code, 400)
                        self.assertEqual(response.json()["err"], "invalid_request")

                    with closing(sqlite3.connect(database)) as db, db:
                        db.execute("BEGIN IMMEDIATE")
                        self.assertEqual(post(receiver, token).status_code, 503)

                with server_for(config) as restarted, serve_https(restarted):
                    replay = post(restarted, token)
                    self.assertEqual((replay.status_code, replay.content), (202, b""))

            with closing(sqlite3.connect(database)) as db:
                stored = db.execute("""
                    SELECT audience, subject_issuer, subject_id, event_type FROM received_events
                """).fetchall()
            self.assertCountEqual(stored, [
                (f"urn:test:{row['source']}", row["subject"]["issuer"], row["subject"]["id"],
                 event_types[row["operation"] == "session_revoked"])
                for row in samples
            ])


if __name__ == "__main__":
    unittest.main()
