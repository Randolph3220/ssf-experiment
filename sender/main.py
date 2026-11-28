"""Run the SSF sender with a local SQLite store and configured Push streams."""
import argparse
import json
import logging
import os
import sqlite3
import ssl
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from .adapters.keycloak import AuditReader
from .adapters import zitadel
from .delivery.push import Push
from .processing.store import Store

LOG = logging.getLogger("sender")


def keygen(path):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    with path.open("xb") as output:
        output.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                       serialization.NoEncryption()))


def validate_streams(streams, allow_http):
    audiences = {}
    identifiers = set()
    for stream in streams:
        url = urlsplit(stream["url"])
        if (url.scheme not in ({"https", "http"} if allow_http else {"https"})
                or not url.hostname or url.username is not None or url.fragment):
            raise ValueError("Invalid Push endpoint (HTTPS required outside the lab)")
        if stream["id"] in identifiers:
            raise ValueError("Stream IDs must be unique")
        identifiers.add(stream["id"])
        audience, issuer = stream["audience"], stream["subject_issuer"]
        if audiences.setdefault(audience, issuer) != issuer:
            raise ValueError("One audience cannot represent two OIDC issuers")
        if not stream["events"]:
            raise ValueError("Every stream must select at least one event type")


def https_settings(config, relative):
    issuer = config["sender_issuer"]
    url = urlsplit(issuer)
    if url.scheme != "https" or not url.hostname or url.username is not None or "?" in issuer or "#" in issuer:
        raise ValueError("sender_issuer must be an HTTPS URL without credentials, query or fragment")
    tls = config.get("tls")
    if not tls:
        raise ValueError("Configure tls.cert_file and tls.key_file for HTTPS mode")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(relative / tls["cert_file"], relative / tls["key_file"])
    prefix = url.path.rstrip("/")
    return context, {
        prefix + "/jwks": None,
        "/.well-known/ssf-configuration" + prefix: {
            "spec_version": "1_0",
            "issuer": issuer,
            "jwks_uri": issuer.rstrip("/") + "/jwks",
            "delivery_methods_supported": ["urn:ietf:rfc:8935"],
        },
    }


def handler_factory(store, webhook, secret, jwk, public_routes=None):
    routes = {"/jwks": None} if public_routes is None else public_routes

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def reply(self, code, body=None):
            data = b"" if body is None else json.dumps(body).encode()
            self.send_response(code)
            self.send_header("Content-Length", str(len(data)))
            if data:
                self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            if self.path in routes:
                return self.reply(200, routes[self.path] or {"keys": [jwk]})
            if self.path == "/health":
                return self.reply(200, {"status": "ready"})
            self.reply(404)

        def do_POST(self):
            if self.path != "/ingest/zitadel" or webhook is None:
                return self.reply(404)
            if self.headers.get_content_type() != "application/json":
                return self.reply(415)
            try:
                size = int(self.headers.get("Content-Length", "0"))
                if not 0 < size <= 65536:
                    return self.reply(400)
                self.connection.settimeout(5)
                body = self.rfile.read(size)
                if len(body) != size:
                    return self.reply(400)
                if not zitadel.verify(body, self.headers.get("ZITADEL-Signature", ""), secret):
                    return self.reply(401)
                row = json.loads(body)
                if not isinstance(row, dict):
                    return self.reply(400)
                event = zitadel.normalize(row, source=webhook["source"], issuer=webhook["issuer"],
                                          expected_instance=webhook.get("instance_id"))
            except (ValueError, TypeError, TimeoutError):
                return self.reply(400)
            if event is None:
                return self.reply(204)
            try:
                status = store.ingest([event])[0]
            except sqlite3.Error:
                LOG.exception("Could not commit webhook")
                return self.reply(503)
            LOG.info("Webhook intake: %s", status)
            self.reply(204)

    return Handler


def run(config_file):
    config = json.loads(config_file.read_text(encoding="utf-8"))
    relative = config_file.parent
    signing_key = serialization.load_pem_private_key((relative / config["key_file"]).read_bytes(), None)
    if not isinstance(signing_key, rsa.RSAPrivateKey) or signing_key.key_size < 2048:
        raise ValueError("An RSA signing key of at least 2048 bits is required")
    key_id = config.get("key_id", "sender-rsa")
    jwk = jwt.algorithms.RSAAlgorithm.to_jwk(signing_key.public_key(), as_dict=True)
    jwk.update({"kid": key_id, "alg": "RS256", "use": "sig"})
    streams = config.get("streams", [])
    allow_http = config.get("allow_http_lab", False)
    validate_streams(streams, allow_http)
    context, routes = (None, None) if allow_http else https_settings(config, relative)
    keycloak, webhook = config.get("keycloak"), config.get("zitadel")
    sources = [item["source"] for item in (keycloak, webhook) if item]
    if len(sources) != len(set(sources)):
        raise ValueError("Use a distinct source name for each adapter")
    reader = AuditReader(keycloak, os.environ[keycloak["secret_env"]]) if keycloak else None
    webhook_secret = os.environ[webhook["secret_env"]] if webhook else None
    if (reader and not reader.secret) or (webhook is not None and not webhook_secret):
        raise ValueError("Configured source secrets must not be empty")
    store = Store(relative / config["database"])
    ca_file = config.get("receiver_ca_file")
    push = Push(store, issuer=config["sender_issuer"], streams=streams, private_key=signing_key,
                key_id=key_id, receiver_ca_file=str(relative / ca_file) if ca_file else None,
                require_https=not allow_http)
    stop = threading.Event()

    def poll():
        while not stop.is_set():
            reader.poll(store)
            stop.wait(keycloak.get("poll_seconds", 3))

    if reader:
        threading.Thread(target=poll, daemon=True).start()
    handler = handler_factory(store, webhook, webhook_secret, jwk, routes)
    with ThreadingHTTPServer((config.get("host", "127.0.0.1"), config.get("port", 19100)), handler) as server:
        if context:
            server.socket = context.wrap_socket(server.socket, server_side=True)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        LOG.info("Sender listening on %s:%s", *server.server_address)
        try:
            while not stop.is_set():
                push.schedule()
                push.send_due()
                stop.wait(config.get("delivery_poll_seconds", 1))
        except KeyboardInterrupt:
            pass
        finally:
            stop.set()
            server.shutdown()


def main():
    parser = argparse.ArgumentParser()
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--generate-key", type=Path)
    group.add_argument("--config", type=Path)
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    if args.generate_key:
        keygen(args.generate_key)
    else:
        run(args.config.resolve())


if __name__ == "__main__":
    main()
