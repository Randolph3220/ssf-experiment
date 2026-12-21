import base64
import hashlib
import json
import os
import socket
import time
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from urllib.parse import parse_qs, urlencode, urlsplit

import jwt
import requests
from cryptography.hazmat.primitives.asymmetric import rsa

from gateway.main import APP_CALLBACK, APP_HOME, GATEWAY_CALLBACK, GATEWAY_SESSION, running, servers
from gateway.oidc import Provider
from receiver.store import Inbox
from receiver.verify import CREDENTIAL_CHANGE, SESSION_REVOKED


class GatewayTest(unittest.TestCase):
    def test_independent_oidc_sessions_and_access_events(self):
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        origin = f"http://127.0.0.1:{port}"
        issuer = "http://127.0.0.1:18080/realms/test"
        config = {
            "origin": origin, "issuer": issuer, "allow_http_lab": True,
            "receiver_database": "events.sqlite3",
            "gateway_client": {"client_id": "gateway", "secret_env": "TEST_GATEWAY_SECRET"},
            "app_client": {"client_id": "app", "secret_env": "TEST_APP_SECRET"},
        }
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key()))
        jwk["kid"] = "test"
        metadata = {"issuer": issuer, "authorization_endpoint": issuer + "/auth",
                    "token_endpoint": issuer + "/token", "jwks_uri": issuer + "/jwks"}
        authorizations = {}

        def provider_request(method, url, **kwargs):
            if url == issuer + "/.well-known/openid-configuration":
                return metadata
            if url == metadata["jwks_uri"]:
                return {"keys": [jwk]}
            self.assertEqual((method, url), ("POST", metadata["token_endpoint"]))
            data = kwargs["data"]
            fields = authorizations.pop(data["code"])
            challenge = base64.urlsafe_b64encode(
                hashlib.sha256(data["code_verifier"].encode()).digest()).decode().rstrip("=")
            self.assertEqual(challenge, fields["code_challenge"])
            self.assertEqual(data["redirect_uri"], fields["redirect_uri"])
            self.assertEqual(kwargs["auth"], (fields["client_id"], fields["client_id"] + "-secret"))
            now = int(time.time())
            token = jwt.encode({"iss": issuer, "aud": fields["client_id"], "sub": fields.get("sub", "user-1"),
                                "sid": fields["sid"], "nonce": fields["nonce"],
                                "auth_time": fields.get("auth_time", now), "iat": now, "exp": now + 60},
                               key, algorithm="RS256", headers={"kid": "test"})
            return {"id_token": token}

        def authorize(client, client_id, callback, sid):
            redirect = client.get(origin + APP_HOME, allow_redirects=False, timeout=5)
            self.assertEqual(redirect.status_code, 302)
            destination = urlsplit(redirect.headers["Location"])
            self.assertEqual(destination.path, urlsplit(metadata["authorization_endpoint"]).path)
            fields = {name: values[0] for name, values in parse_qs(destination.query).items()}
            self.assertEqual(fields["client_id"], client_id)
            self.assertEqual(fields["redirect_uri"], origin + callback)
            self.assertEqual(fields["code_challenge_method"], "S256")
            fields["sid"] = sid
            authorizations[client_id] = fields
            return fields

        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        folder = Path(temporary.name)
        database = folder / config["receiver_database"]
        inbox = Inbox(database)
        with (patch.object(Provider, "request_json", side_effect=provider_request),
              patch.dict(os.environ, TEST_GATEWAY_SECRET="gateway-secret", TEST_APP_SECRET="app-secret"),
              servers(config, folder) as (gateway, app), running(app), running(gateway),
              requests.Session() as client, requests.Session() as unrelated):
            client.trust_env = unrelated.trust_env = False
            fields = authorize(client, "gateway", GATEWAY_CALLBACK, "session-1")
            callback = origin + GATEWAY_CALLBACK + "?" + urlencode({"code": "gateway", "state": fields["state"]})
            self.assertEqual(unrelated.get(callback, timeout=5).status_code, 400)
            reply = client.get(callback, allow_redirects=False, timeout=5)
            self.assertEqual(reply.status_code, 303)
            self.assertEqual(client.get(callback, timeout=5).status_code, 400)
            identity = client.get(origin + GATEWAY_SESSION, timeout=5).json()
            self.assertEqual((identity["iss"], identity["sub"], identity["sid"]), (issuer, "user-1", "session-1"))
            self.assertNotIn("app_session", client.cookies)

            fields = authorize(client, "app", APP_CALLBACK, "session-1")
            reply = client.get(origin + APP_CALLBACK, params={"code": "app", "state": fields["state"]}, timeout=5)
            self.assertEqual(reply.json(), {"application": "A", "iss": issuer, "sub": "user-1"})
            self.assertNotEqual(client.cookies["app_session"], client.cookies["gateway_session"])
            direct = client.get(f"http://127.0.0.1:{app.server_port}/app/", timeout=5)
            self.assertEqual(direct.status_code, 403)

            for client_id, route in (("gateway", GATEWAY_CALLBACK), ("app", APP_CALLBACK)):
                fields = authorize(unrelated, client_id, route, "session-2")
                reply = unrelated.get(origin + route, params={"code": client_id, "state": fields["state"]},
                                      allow_redirects=False, timeout=5)
                self.assertEqual(reply.status_code, 303)

            def save(jti, event_type, subject_issuer, subject_id, **details):
                return inbox.save(jti.encode(), ("https://sender.test", "urn:test:gateway", jti, int(time.time()),
                                                 event_type, subject_issuer, subject_id, details))

            def access(browser):
                return browser.get(origin + APP_HOME, allow_redirects=False, timeout=5)

            save("another-issuer", SESSION_REVOKED, issuer + "-other", "session-1")
            save("another-event", CREDENTIAL_CHANGE, issuer, "session-1")
            self.assertEqual(access(client).status_code, 200)
            save("target", SESSION_REVOKED, issuer, "session-1")
            with self.assertLogs("gateway", "INFO") as logs:
                blocked = client.get(origin + APP_HOME, params={"trace": "not-for-logs"},
                                     allow_redirects=False, timeout=5)
                self.assertEqual(blocked.status_code, 403)
                self.assertEqual(access(unrelated).status_code, 200)
            record, = logs.records
            prefix, decision = record.getMessage().split(" ", 1)
            self.assertEqual(prefix, "access_decision")
            self.assertEqual(json.loads(decision), {
                "path": APP_HOME, "decision": "deny", "reason": "session_revoked", "status": 403,
                "set_issuer": "https://sender.test", "jti": "target",
            })

            old = unrelated.get(origin + GATEWAY_SESSION, timeout=5).json()
            save("password", CREDENTIAL_CHANGE, issuer, "user-1")
            forced_callback = origin + GATEWAY_CALLBACK
            for auth_time in (old["auth_time"], None):
                step = authorize(unrelated, "gateway", GATEWAY_CALLBACK, "session-3")
                self.assertEqual((step.get("prompt"), step.get("max_age")), ("login", "0"))
                step["auth_time"] = auth_time
                response = unrelated.get(forced_callback, params={"code": "gateway", "state": step["state"]}, timeout=5)
                self.assertEqual(response.status_code, 403)
            self.assertEqual(unrelated.get(origin + GATEWAY_SESSION, timeout=5).json(), old)

            time.sleep(1.05)
            step = authorize(unrelated, "gateway", GATEWAY_CALLBACK, "session-3")
            step["sub"] = "different-account"
            response = unrelated.get(forced_callback, params={"code": "gateway", "state": step["state"]}, timeout=5)
            self.assertEqual(response.status_code, 403)

            step = authorize(unrelated, "gateway", GATEWAY_CALLBACK, "session-3")
            response = unrelated.get(forced_callback, params={"code": "gateway", "state": step["state"]}, timeout=5)
            self.assertEqual(response.status_code, 200)
            fresh = unrelated.get(origin + GATEWAY_SESSION, timeout=5).json()
            self.assertGreater(fresh["auth_time"], old["auth_time"])
            self.assertEqual(save("password", CREDENTIAL_CHANGE, issuer, "user-1"), "duplicate")
            save("late", CREDENTIAL_CHANGE, issuer, "user-1", event_timestamp=old["auth_time"] - 1)
            self.assertEqual(access(unrelated).status_code, 200)

            database.rename(folder / "unavailable.sqlite3")
            self.assertEqual(access(unrelated).status_code, 503)
