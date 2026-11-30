"""OIDC Authorization Code login for the gateway and the lab application."""

import base64
import hashlib
import secrets
import time
from functools import cached_property
from threading import Lock
from urllib.parse import urlencode, urlsplit

import jwt
import requests


class LoginRejected(ValueError):
    pass


class ReauthenticationRejected(LoginRejected):
    pass


def endpoint(url, allow_http=False):
    parsed = urlsplit(url)
    local = parsed.hostname in {"localhost", "127.0.0.1", "::1"}
    if (not parsed.hostname or parsed.username is not None or parsed.query or parsed.fragment
            or (parsed.scheme != "https" and not (allow_http and local and parsed.scheme == "http"))):
        raise ValueError("Use HTTPS or explicitly enable HTTP on loopback for the lab")
    return parsed


class Provider:
    def __init__(self, issuer, allow_http, ca_file=True):
        self.issuer = issuer
        self.origin = endpoint(issuer, allow_http).netloc
        self.allow_http = allow_http
        self.ca_file = ca_file

    def request_json(self, method, url, **kwargs):
        with requests.Session() as http:
            http.trust_env = False
            response = http.request(method, url, timeout=5, allow_redirects=False, verify=self.ca_file, **kwargs)
            if response.status_code == 400 and method == "POST":
                raise LoginRejected("Authorization code rejected")
            if response.status_code != 200:
                raise requests.HTTPError("OIDC endpoint returned an unexpected response")
            return response.json()

    @cached_property
    def metadata(self):
        data = self.request_json("GET", self.issuer.rstrip("/") + "/.well-known/openid-configuration")
        if data["issuer"] != self.issuer:
            raise ValueError("Unexpected OIDC issuer in discovery")
        for name in ("authorization_endpoint", "token_endpoint", "jwks_uri"):
            url = endpoint(data[name], self.allow_http)
            if url.netloc != self.origin or url.scheme != urlsplit(self.issuer).scheme:
                raise ValueError("Keycloak endpoints must share the configured issuer origin")
        return data

    def identity(self, token, client_id, nonce):
        header = jwt.get_unverified_header(token)
        if header.get("alg") != "RS256" or "crit" in header or not header.get("kid"):
            raise LoginRejected("Unexpected ID Token header")
        keys = self.request_json("GET", self.metadata["jwks_uri"])["keys"]
        matches = [key for key in keys if key.get("kid") == header["kid"] and key.get("kty") == "RSA"
                   and key.get("use", "sig") == "sig" and key.get("alg", "RS256") == "RS256"
                   and "d" not in key]
        if len(matches) != 1:
            raise LoginRejected("Missing or ambiguous ID Token signing key")
        key = jwt.PyJWK.from_dict(matches[0], algorithm="RS256").key
        if key.key_size < 2048:
            raise LoginRejected("ID Token signing key is too small")
        claims = jwt.decode(token, key, algorithms=["RS256"], audience=client_id, issuer=self.issuer,
                            options={"require": ["iss", "sub", "aud", "exp", "iat", "nonce"]}, leeway=15)
        audience = claims["aud"]
        azp = claims.get("azp")
        if (claims["nonce"] != nonce or not isinstance(claims["sub"], str) or not claims["sub"]
                or type(claims["iat"]) is not int or type(claims["exp"]) is not int
                or ("azp" in claims and azp != client_id)
                or (isinstance(audience, list) and len(audience) > 1 and azp != client_id)):
            raise LoginRejected("Unexpected ID Token claims")
        sid, auth_time = claims.get("sid"), claims.get("auth_time")
        if (sid is not None and (not isinstance(sid, str) or not sid)
                or auth_time is not None and (type(auth_time) is not int or not 0 <= auth_time <= claims["iat"])):
            raise LoginRejected("Invalid session claims")
        return {"iss": claims["iss"], "sub": claims["sub"], "sid": sid, "auth_time": auth_time}


class Login:
    def __init__(self, provider, client_id, secret, origin, prefix, callback, home, session_seconds, cookie_path="/"):
        self.provider = provider
        self.client_id = client_id
        self.secret = secret
        self.origin = origin
        self.pending_cookie = prefix + "_pending"
        self.session_cookie = prefix + "_session"
        self.cookie_path = cookie_path
        self.callback_url = origin + callback
        self.home = home
        self.session_seconds = session_seconds
        self.pending = {}
        self.sessions = {}
        self.lock = Lock()

    def prune(self, entries):
        now = time.monotonic()
        for key in [key for key, (expires, _) in entries.items() if expires <= now]:
            del entries[key]

    def begin(self, previous, reauthenticate=None):
        authorize = self.provider.metadata["authorization_endpoint"]
        flow, state, nonce, verifier = (secrets.token_urlsafe(32) for _ in range(4))
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
        params = {"response_type": "code", "client_id": self.client_id, "scope": "openid",
                  "redirect_uri": self.callback_url, "state": state, "nonce": nonce,
                  "code_challenge": challenge, "code_challenge_method": "S256"}
        if reauthenticate is not None:
            sub, cutoff = reauthenticate
            reauthenticate = (sub, max(cutoff + 1, int(time.time())))
            params.update(prompt="login", max_age=0)
        with self.lock:
            self.prune(self.pending)
            self.pending.pop(previous, None)
            self.pending[flow] = (time.monotonic() + 300, (state, nonce, verifier, reauthenticate))
        return flow, authorize + "?" + urlencode(params)

    def finish(self, flow, query, previous_session):
        with self.lock:
            self.prune(self.pending)
            pending = self.pending.get(flow)
            if not pending or query.get("state") != [pending[1][0]]:
                raise LoginRejected("Unknown login state")
            del self.pending[flow]
        codes = query.get("code", [])
        if "error" in query or len(codes) != 1 or not codes[0]:
            raise LoginRejected("Missing authorization code")
        _, nonce, verifier, reauthenticate = pending[1]
        response = self.provider.request_json(
            "POST", self.provider.metadata["token_endpoint"], auth=(self.client_id, self.secret),
            data={"grant_type": "authorization_code", "code": codes[0],
                  "redirect_uri": self.callback_url, "code_verifier": verifier},
        )
        identity = self.provider.identity(response["id_token"], self.client_id, nonce)
        if reauthenticate is not None:
            sub, earliest = reauthenticate
            auth_time = identity["auth_time"]
            if identity["sub"] != sub or auth_time is None or auth_time < earliest:
                raise ReauthenticationRejected("Fresh authentication for the same account is required")
        session = secrets.token_urlsafe(32)
        with self.lock:
            self.prune(self.sessions)
            self.sessions.pop(previous_session, None)
            self.sessions[session] = (time.monotonic() + self.session_seconds, identity)
        return session

    def identify(self, session):
        with self.lock:
            self.prune(self.sessions)
            entry = self.sessions.get(session)
        return entry[1] if entry else None
