"""Standalone Flask application with ordinary Keycloak OIDC login."""

import argparse
import json
import logging
import os
import sqlite3
from pathlib import Path

from authlib.integrations.flask_client import OAuth, OAuthError
from flask import Flask, redirect, session, url_for
from requests import RequestException


def account_identity(claims):
    return {"iss": claims["iss"], "sub": claims["sub"]}


def store_cookie_identity(identity):
    session.clear()
    session["identity"] = identity


def read_cookie_identity():
    return session.get("identity")


def create_app(settings, identity_for_session=account_identity, *,
               store_identity=store_cookie_identity, read_identity=read_cookie_identity):
    app = Flask(__name__)
    secret = os.environ[settings["session_secret_env"]]
    client_secret = os.environ[settings["client_secret_env"]]
    if not secret or not client_secret:
        raise ValueError("Set both application secrets")
    app.config.update(
        SECRET_KEY=secret, SESSION_COOKIE_NAME="ssf_direct_app",
        SESSION_COOKIE_SECURE=True, SESSION_COOKIE_SAMESITE="Lax",
    )
    issuer = settings["issuer"]
    oauth = OAuth(app)
    client = oauth.register(
        "keycloak", client_id=settings["client_id"], client_secret=client_secret,
        server_metadata_url=issuer.rstrip("/") + "/.well-known/openid-configuration",
        client_kwargs={"scope": "openid", "code_challenge_method": "S256"},
    )

    @app.after_request
    def disable_cache(response):
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.get("/login")
    def login():
        return client.authorize_redirect(settings["redirect_uri"])

    @app.get("/callback")
    def callback():
        try:
            claims = client.authorize_access_token().get("userinfo")
            if not claims or claims.get("iss") != issuer or not claims.get("sub"):
                return "Invalid OIDC identity.", 400
            identity = identity_for_session(claims)
            store_identity(identity)
        except (OAuthError, ValueError):
            return "OIDC login rejected.", 400
        except RequestException:
            return "OIDC provider unavailable.", 502
        except sqlite3.Error:
            return "Application session unavailable.", 503
        return redirect(url_for("me"), code=303)

    @app.get("/me")
    def me():
        try:
            identity = read_identity()
        except sqlite3.Error:
            return "Application session unavailable.", 503
        if identity is None:
            return redirect(url_for("login"))
        return {"application": "Standalone OIDC app", **identity}

    return app


def run(factory):
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", type=Path, required=True)
    config = parser.parse_args().config.resolve()
    settings = json.loads(config.read_text(encoding="utf-8"))
    app = factory(settings, config.parent)
    tls = settings["tls"]
    # The development server's access log includes the authorization code.
    logging.getLogger("werkzeug").setLevel(logging.ERROR)
    print(f"OIDC application on port {settings.get('port', 19103)}", flush=True)
    app.run(host="127.0.0.1", port=settings.get("port", 19103),
            ssl_context=(str(config.parent / tls["cert_file"]), str(config.parent / tls["key_file"])))


if __name__ == "__main__":
    run(lambda settings, _relative: create_app(settings))
