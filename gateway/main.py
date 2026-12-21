"""Run the OIDC access baseline and its private test application."""

import argparse
import json
import logging
import os
import re
import secrets
import sqlite3
import ssl
from contextlib import contextmanager
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread
from urllib.parse import parse_qs

import jwt
import requests

from receiver.store import AccessEvents

from .oidc import Login, LoginRejected, Provider, ReauthenticationRejected, endpoint

APP_HOME = "/app/"
APP_CALLBACK = "/app/callback"
GATEWAY_CALLBACK = "/__gateway/callback"
GATEWAY_SESSION = "/__gateway/session"
PROXY_HEADER = "X-SSF-Lab-Proxy"
COOKIE_TOKEN = re.compile(r"[A-Za-z0-9_-]{43}")
LOG = logging.getLogger("gateway")


class Handler(BaseHTTPRequestHandler):
    timeout = 5

    def log_message(self, *_args):
        # The callback query contains a one-time authorization code.
        pass

    def reply(self, status, body=b"", headers=()):
        self.send_response(status)
        self.send_header("Cache-Control", "no-store")
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def json(self, body):
        self.reply(200, json.dumps(body).encode(), [("Content-Type", "application/json")])

    def cookie(self, name):
        jar = SimpleCookie()
        try:
            jar.load(self.headers.get("Cookie", ""))
        except CookieError:
            return None
        value = jar[name].value if name in jar else ""
        return value if COOKIE_TOKEN.fullmatch(value) else None

    def cookie_header(self, login, name, value, seconds):
        header = f"{name}={value}; Path={login.cookie_path}; Max-Age={seconds}; HttpOnly; SameSite=Lax"
        return "Set-Cookie", header + ("; Secure" if login.origin.startswith("https://") else "")

    def start_login(self, login, reauthenticate=None):
        flow, authorize = login.begin(self.cookie(login.pending_cookie), reauthenticate)
        return self.reply(302, headers=[
            ("Location", authorize), self.cookie_header(login, login.pending_cookie, flow, 300),
        ])

    def with_login(self, login, callback, authenticated):
        path, _, query = self.path.partition("?")
        session = self.cookie(login.session_cookie)
        try:
            if path == callback:
                args = parse_qs(query, keep_blank_values=True, max_num_fields=20)
                new_session = login.finish(self.cookie(login.pending_cookie), args, session)
                return self.reply(303, headers=[
                    ("Location", login.home),
                    self.cookie_header(login, login.session_cookie, new_session, login.session_seconds),
                    self.cookie_header(login, login.pending_cookie, "", 0),
                ])
            identity = login.identify(session)
            if identity is None:
                return self.start_login(login)
        except ReauthenticationRejected:
            return self.reply(403, b"Fresh authentication required. Revisit /app/ to try again.\n",
                              [("Content-Type", "text/plain; charset=utf-8")])
        except (LoginRejected, jwt.InvalidTokenError):
            return self.reply(400)
        except (requests.RequestException, jwt.PyJWTError, ValueError, KeyError, TypeError, AttributeError):
            return self.reply(502)
        return authenticated(path, identity)


def application_handler(login, proxy_key):
    class Application(Handler):
        def do_GET(self):
            presented = self.headers.get(PROXY_HEADER, "").encode("latin-1")
            if not secrets.compare_digest(presented, proxy_key.encode("ascii")):
                return self.reply(403)
            if self.path.partition("?")[0] not in {APP_HOME, APP_CALLBACK}:
                return self.reply(404)
            return self.with_login(login, APP_CALLBACK, lambda _path, identity: self.json({
                "application": "A", "iss": identity["iss"], "sub": identity["sub"],
            }))

    return Application


def gateway_handler(login, app_login, app_origin, proxy_key, access_events=None):
    expected_host = endpoint(login.origin, allow_http=True).netloc

    class Gateway(Handler):
        def do_GET(self):
            if self.headers.get("Host") != expected_host:
                return self.reply(400)
            path = self.path.partition("?")[0]
            if path == "/":
                return self.reply(302, headers=[("Location", APP_HOME)])
            if path not in {APP_HOME, APP_CALLBACK, GATEWAY_CALLBACK, GATEWAY_SESSION}:
                return self.reply(404)
            return self.with_login(login, GATEWAY_CALLBACK, self.authenticated)

        def authenticated(self, path, identity):
            if path == GATEWAY_SESSION:
                return self.json(identity)
            if access_events is not None:
                try:
                    revocation, cutoff = access_events.matching_events(
                        identity["iss"], identity["sub"], identity["sid"])
                except sqlite3.Error:
                    return self.reply(503, b"Access event check unavailable.\n",
                                      [("Content-Type", "text/plain; charset=utf-8")])
                if revocation is not None:
                    sender, jti = revocation
                    LOG.info("access_decision %s", json.dumps({
                        "path": path, "decision": "deny", "reason": "session_revoked", "status": 403,
                        "set_issuer": sender, "jti": jti,
                    }))
                    return self.reply(403, b"Session revoked.\n", [("Content-Type", "text/plain; charset=utf-8")])
                auth_time = identity["auth_time"]
                if cutoff is not None and (auth_time is None or auth_time <= cutoff):
                    try:
                        return self.start_login(login, (identity["sub"], cutoff))
                    except (requests.RequestException, ValueError, KeyError, TypeError, AttributeError):
                        return self.reply(502)
            cookies = []
            for name in (app_login.session_cookie, app_login.pending_cookie):
                value = self.cookie(name)
                if value:
                    cookies.append(f"{name}={value}")
            try:
                with requests.Session() as http:
                    http.trust_env = False
                    response = http.get(app_origin + self.path, allow_redirects=False, timeout=5,
                                        headers={PROXY_HEADER: proxy_key, "Cookie": "; ".join(cookies)})
                headers = [(name, response.headers[name]) for name in ("Content-Type", "Location")
                           if name in response.headers]
                headers.extend(("Set-Cookie", value) for value in response.raw.headers.getlist("Set-Cookie"))
                return self.reply(response.status_code, response.content, headers)
            except requests.RequestException:
                return self.reply(502)

    return Gateway


@contextmanager
def running(server):
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield
    finally:
        server.shutdown()
        thread.join()


@contextmanager
def servers(config, relative):
    origin = config["origin"].rstrip("/")
    allow_http = config.get("allow_http_lab", False)
    public = endpoint(origin, allow_http)
    if public.path or public.port is None:
        raise ValueError("Gateway origin must specify an explicit port and no path")
    ttl = config.get("session_seconds", 1800)
    if type(ttl) is not int or ttl <= 0:
        raise ValueError("session_seconds must be a positive integer")
    ca_file = config.get("oidc_ca_file")
    provider = Provider(config["issuer"], allow_http, str(relative / ca_file) if ca_file else True)
    database = config.get("receiver_database")
    access_events = AccessEvents(relative / database) if database else None
    gateway_client, app_client = config["gateway_client"], config["app_client"]
    if gateway_client["client_id"] == app_client["client_id"]:
        raise ValueError("The gateway and application require separate OIDC clients")
    gateway_secret, app_secret = (os.environ[client["secret_env"]] for client in (gateway_client, app_client))
    if not gateway_secret or not app_secret:
        raise ValueError("Set both OIDC client secrets")
    gateway_login = Login(provider, gateway_client["client_id"], gateway_secret, origin, "gateway",
                          GATEWAY_CALLBACK, APP_HOME, ttl)
    app_login = Login(provider, app_client["client_id"], app_secret, origin, "app", APP_CALLBACK, APP_HOME, ttl,
                      cookie_path=APP_HOME)
    proxy_key = secrets.token_urlsafe(32)
    with ThreadingHTTPServer(("127.0.0.1", config.get("app_port", 0)),
                             application_handler(app_login, proxy_key)) as app:
        app_origin = f"http://127.0.0.1:{app.server_port}"
        with ThreadingHTTPServer(("127.0.0.1", public.port),
                                 gateway_handler(gateway_login, app_login, app_origin, proxy_key, access_events)) as gateway:
            if public.scheme == "https":
                tls = config["tls"]
                context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                context.minimum_version = ssl.TLSVersion.TLSv1_2
                context.load_cert_chain(relative / tls["cert_file"], relative / tls["key_file"])
                gateway.socket = context.wrap_socket(gateway.socket, server_side=True)
            yield gateway, app


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", type=Path, required=True)
    config_file = parser.parse_args().config
    config = json.loads(config_file.read_text(encoding="utf-8"))
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    with servers(config, config_file.parent) as (gateway, app), running(app):
        print(f"Gateway {config['origin']}{APP_HOME} | private application port {app.server_port}", flush=True)
        try:
            gateway.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
