"""Install a session-revoked SET endpoint in a Flask application."""

import sqlite3

from flask import request

from . import MEDIA_TYPE, InvalidSET, KeysUnavailable, Verifier
from .verify import SESSION_REVOKED


def mount_session_revocation(app, *, sender_issuer, audience, subject_issuer, inbox,
                             ca_file=True, path="/events", on_revoke=None):
    """Register HTTPS Push handling. on_revoke may write using the Inbox transaction."""
    verifier = Verifier([{
        "issuer": sender_issuer,
        "audience": audience,
        "subject_issuer": subject_issuer,
        "events": [SESSION_REVOKED],
    }], ca_file)

    @app.post(path)
    def ssf_session_revocation():
        if request.mimetype != MEDIA_TYPE:
            return {"err": "invalid_request"}, 400
        request.max_content_length = 65536
        try:
            token = request.get_data(cache=False)
            if not token:
                raise InvalidSET("Empty SET")
            result = inbox.save(token, verifier.verify(token), on_insert=on_revoke)
        except (ValueError, OverflowError):
            return {"err": "invalid_request"}, 400
        except (KeysUnavailable, sqlite3.Error):
            return "", 503
        if result == "conflict":
            return {"err": "invalid_request"}, 400
        return "", 202
