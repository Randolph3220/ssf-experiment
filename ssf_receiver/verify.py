"""Validate incoming SETs against preconfigured Push streams."""

import time
from threading import Lock
from urllib.parse import urlsplit

import jwt
import requests

MEDIA_TYPE = "application/secevent+jwt"
BASE = "https://schemas.openid.net/secevent/caep/event-type/"
CREDENTIAL_CHANGE = BASE + "credential-change"
SESSION_REVOKED = BASE + "session-revoked"
SUPPORTED_EVENTS = {CREDENTIAL_CHANGE, SESSION_REVOKED}


class InvalidSET(ValueError):
    pass


class KeysUnavailable(RuntimeError):
    pass


def https_url(value):
    url = urlsplit(value)
    if url.scheme != "https" or not url.hostname or url.username is not None or "?" in value or "#" in value:
        raise ValueError("Expected an HTTPS URL without credentials, query or fragment")
    return url


class SigningKeys:
    """Discover and cache public keys for one configured SET issuer."""

    def __init__(self, issuer, ca_file):
        url = https_url(issuer)
        self.issuer = issuer
        self.discovery = url._replace(path="/.well-known/ssf-configuration" + url.path.rstrip("/")).geturl()
        self.ca_file = ca_file
        self.keys = {}
        self.expires = 0
        self.refresh_after = 0
        self.refresh_failed = False
        self.lock = Lock()

    def fetch(self, url):
        with requests.Session() as http:
            http.trust_env = False
            response = http.get(url, verify=self.ca_file, timeout=5, allow_redirects=False)
            if response.status_code != 200:
                raise ValueError("Unexpected response from signing key service")
            return response.json()

    def load(self):
        metadata = self.fetch(self.discovery)
        if metadata["issuer"] != self.issuer:
            raise ValueError("Discovered issuer does not match the configured issuer")
        jwks_url = metadata["jwks_uri"]
        https_url(jwks_url)
        keys = {}
        for entry in self.fetch(jwks_url)["keys"]:
            if (entry.get("kty") != "RSA" or "d" in entry or entry.get("alg", "RS256") != "RS256"
                    or entry.get("use", "sig") != "sig"
                    or "verify" not in entry.get("key_ops", ["verify"])):
                continue
            kid = entry.get("kid")
            if not nonempty(kid):
                continue
            key = jwt.PyJWK.from_dict(entry, algorithm="RS256").key
            if key.key_size < 2048 or kid in keys:
                raise ValueError("Weak or ambiguous signing key")
            keys[kid] = key
        return keys

    def get(self, kid):
        with self.lock:
            now = time.monotonic()
            if now < self.expires and kid in self.keys:
                return self.keys[kid]
            if now >= self.refresh_after:
                self.refresh_after = now + 5
                try:
                    self.keys = self.load()
                except (requests.RequestException, jwt.PyJWTError, ValueError, TypeError, KeyError, AttributeError) as exc:
                    self.refresh_failed = True
                    raise KeysUnavailable from exc
                self.refresh_failed = False
                self.expires = time.monotonic() + 300
            if self.refresh_failed:
                raise KeysUnavailable
            if kid not in self.keys:
                raise InvalidSET("Unknown signing key")
            return self.keys[kid]


def nonempty(value):
    return isinstance(value, str) and bool(value.strip())


class Verifier:
    def __init__(self, streams, ca_file=True):
        self.streams = {}
        self.keys = {}
        for stream in streams:
            issuer, audience = stream["issuer"], stream["audience"]
            subject_issuer = stream["subject_issuer"]
            events = set(stream["events"])
            if not all(map(nonempty, (issuer, audience, subject_issuer))) or not events or events - SUPPORTED_EVENTS:
                raise ValueError("Invalid stream configuration")
            if (issuer, audience) in self.streams:
                raise ValueError("Each issuer and audience pair must be unique")
            self.streams[issuer, audience] = (subject_issuer, events)
            if issuer not in self.keys:
                self.keys[issuer] = SigningKeys(issuer, ca_file)
        if not self.streams:
            raise ValueError("Configure at least one Push stream")

    def verify(self, token):
        try:
            header = jwt.get_unverified_header(token)
            claims = jwt.decode(token, options={"verify_signature": False})
            kid = header.get("kid")
            if (header.get("typ") != "secevent+jwt" or header.get("alg") != "RS256"
                    or "crit" in header or not nonempty(kid)):
                raise InvalidSET("Unsupported SET header")
            issuer, audience = claims.get("iss"), claims.get("aud")
            if isinstance(audience, list) and len(audience) == 1:
                audience = audience[0]
            if not nonempty(issuer) or not nonempty(audience) or (issuer, audience) not in self.streams:
                raise InvalidSET("Unrecognized issuer or audience")
            key = self.keys[issuer].get(kid)
            claims = jwt.decode(token, key, algorithms=["RS256"], issuer=issuer, audience=audience,
                                leeway=30, options={"require": ["iss", "aud", "jti", "iat", "sub_id", "events"]})
        except (jwt.PyJWTError, TypeError, OverflowError, RecursionError) as exc:
            raise InvalidSET("Invalid SET encoding, signature or claims") from exc

        if "sub" in claims or "exp" in claims or not nonempty(claims["jti"]) or type(claims["iat"]) is not int:
            raise InvalidSET("Invalid SET claims")

        subject_issuer, allowed = self.streams[issuer, audience]
        events = claims["events"]
        if not isinstance(events, dict) or len(events) != 1:
            raise InvalidSET("Expected one event")
        event_type, details = next(iter(events.items()))
        if event_type not in allowed or not isinstance(details, dict):
            raise InvalidSET("Unsupported event")
        if "event_timestamp" in details and type(details["event_timestamp"]) is not int:
            raise InvalidSET("Invalid event timestamp")
        subject = claims["sub_id"]
        if not isinstance(subject, dict):
            raise InvalidSET("Invalid event subject")
        if event_type == CREDENTIAL_CHANGE:
            if (subject.get("format") != "iss_sub" or subject.get("iss") != subject_issuer
                    or not nonempty(subject.get("sub")) or details.get("credential_type") != "password"
                    or details.get("change_type") != "update"):
                raise InvalidSET("Invalid password change event")
            subject_id = subject["sub"]
        else:
            if subject.get("format") != "opaque" or not nonempty(subject.get("id")):
                raise InvalidSET("Invalid session revocation subject")
            subject_id = subject["id"]
        return issuer, audience, claims["jti"], claims["iat"], event_type, subject_issuer, subject_id, details
