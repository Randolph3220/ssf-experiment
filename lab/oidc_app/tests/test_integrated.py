import os
import time
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa

from lab.oidc_app.integrated import create_integrated_app
from receiver.main import MEDIA_TYPE
from receiver.verify import SESSION_REVOKED, SigningKeys


class StandaloneRevocationTest(unittest.TestCase):
    def test_valid_set_blocks_only_original_target_cookie(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        issuer = "http://localhost:18080/realms/test"
        sender = "https://localhost:19100"
        audience = "urn:test:app"
        settings = {
            "issuer": issuer,
            "client_id": "app",
            "client_secret_env": "TEST_APP_SECRET",
            "session_secret_env": "TEST_COOKIE_SECRET",
            "redirect_uri": "https://localhost/callback",
            "ssf": {"sender_issuer": sender, "audience": audience, "database": "app.sqlite3"},
        }
        with patch.dict(os.environ, TEST_APP_SECRET="test", TEST_COOKIE_SECRET="test-cookie-secret"):
            app = create_integrated_app(settings, Path(temporary.name))
        target, other, transmitter = app.test_client(), app.test_client(), app.test_client()
        for browser, sid in ((target, "target"), (other, "other")):
            with browser.session_transaction(base_url="https://localhost") as session:
                session["identity"] = {"iss": issuer, "sub": "same-account", "sid": sid}

        def access(browser):
            return browser.get("/me", base_url="https://localhost").status_code

        def deliver(token):
            return transmitter.post("/events", base_url="https://localhost", data=token, content_type=MEDIA_TYPE)

        self.assertEqual((access(target), access(other)), (200, 200))
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        claims = {"iss": sender, "aud": audience, "iat": int(time.time()), "jti": "test",
                  "sub_id": {"format": "opaque", "id": "target"}, "events": {SESSION_REVOKED: {}}}
        headers = {"typ": "secevent+jwt", "kid": "test"}
        with patch.object(SigningKeys, "get", return_value=key.public_key()):
            wrong_audience = jwt.encode(dict(claims, aud="urn:other"), key, algorithm="RS256", headers=headers)
            self.assertEqual(deliver(wrong_audience).status_code, 400)
            self.assertEqual((access(target), access(other)), (200, 200))

            token = jwt.encode(claims, key, algorithm="RS256", headers=headers)
            self.assertEqual(deliver(token).status_code, 202)
            self.assertEqual(deliver(token).status_code, 202)
            self.assertEqual((access(target), access(other)), (403, 200))
