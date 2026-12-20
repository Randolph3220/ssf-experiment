import os
import sqlite3
import time
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa

from lab.oidc_app.server_session import BrowserSessions, create_server_app
from receiver.main import MEDIA_TYPE
from receiver.verify import SESSION_REVOKED, SigningKeys
from ssf_receiver.store import AccessEvents


class ServerSessionTest(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.folder = Path(temporary.name)
        self.issuer = "http://localhost:18080/realms/test"
        sender = "https://localhost:19100"
        audience = "urn:test:app"
        self.settings = {
            "issuer": self.issuer,
            "client_id": "app",
            "client_secret_env": "TEST_APP_SECRET",
            "session_secret_env": "TEST_COOKIE_SECRET",
            "redirect_uri": "https://localhost/callback",
            "ssf": {"sender_issuer": sender, "audience": audience},
        }
        with patch.dict(os.environ, TEST_APP_SECRET="test", TEST_COOKIE_SECRET="test-cookie-secret"):
            self.app = create_server_app(self.settings, self.folder)
        self.store = BrowserSessions(self.folder / "app-server.sqlite3", enforce_revocation=True)
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        claims = {"iss": sender, "aud": audience, "iat": int(time.time()), "jti": "test",
                  "sub_id": {"format": "opaque", "id": "target"}, "events": {SESSION_REVOKED: {}}}
        self.token = jwt.encode(claims, self.key, algorithm="RS256",
                                headers={"typ": "secevent+jwt", "kid": "test"})

    def deliver(self):
        with patch.object(SigningKeys, "get", return_value=self.key.public_key()):
            return self.app.test_client().post("/events", base_url="https://localhost",
                                               data=self.token, content_type=MEDIA_TYPE)

    def browser_for(self, issuer, sid):
        identity = {"iss": issuer, "sub": "same-account", "sid": sid}
        local_id = self.store.create(identity)
        browser = self.app.test_client()
        with browser.session_transaction(base_url="https://localhost") as session:
            session["local_session"] = local_id
        return browser, local_id

    def test_event_deletes_matching_session_and_prevents_late_creation(self):
        target, target_id = self.browser_for(self.issuer, "target")
        other, other_id = self.browser_for(self.issuer, "other")
        _, foreign_id = self.browser_for("https://other.example", "target")
        self.assertEqual(target.get("/me", base_url="https://localhost").status_code, 200)
        self.assertEqual(self.deliver().status_code, 202)
        self.assertEqual(self.deliver().status_code, 202)
        self.assertIsNone(self.store.read(target_id))
        self.assertIsNotNone(self.store.read(other_id))
        self.assertIsNotNone(self.store.read(foreign_id))
        response = target.get("/me", base_url="https://localhost")
        self.assertEqual((response.status_code, response.headers["Location"]), (302, "/login"))
        self.assertEqual(other.get("/me", base_url="https://localhost").status_code, 200)
        with self.assertRaises(ValueError):
            self.store.create({"iss": self.issuer, "sub": "same-account", "sid": "target"})

    def test_session_deletion_and_event_acceptance_roll_back_together(self):
        _, local_id = self.browser_for(self.issuer, "target")
        revoke = BrowserSessions.revoke

        def fail_after_delete(db, issuer, sid):
            revoke(db, issuer, sid)
            raise sqlite3.OperationalError("Simulated failure before commit")

        with (patch.object(BrowserSessions, "revoke", side_effect=fail_after_delete),
              patch.dict(os.environ, TEST_APP_SECRET="test", TEST_COOKIE_SECRET="test-cookie-secret")):
            self.app = create_server_app(self.settings, self.folder)
        self.assertEqual(self.deliver().status_code, 503)
        self.assertIsNotNone(self.store.read(local_id))
        access = AccessEvents(self.folder / "app-server.sqlite3")
        self.assertFalse(access.for_identity(self.issuer, "same-account", "target")[0])
        with patch.dict(os.environ, TEST_APP_SECRET="test", TEST_COOKIE_SECRET="test-cookie-secret"):
            self.app = create_server_app(self.settings, self.folder)
        self.assertEqual(self.deliver().status_code, 202)
        self.assertIsNone(self.store.read(local_id))
