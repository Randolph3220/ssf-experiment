"""Add application-side CAEP session revocation to the Flask baseline."""

import sqlite3

from flask import request, session

from ssf_receiver import Inbox
from ssf_receiver.flask import mount_session_revocation
from ssf_receiver.store import AccessEvents

from .baseline import account_identity, create_app, run


def session_identity(claims):
    sid = claims.get("sid")
    if not isinstance(sid, str) or not sid:
        raise ValueError("This application requires an OIDC session identifier")
    return {**account_identity(claims), "sid": sid}


def mount_receiver(app, settings, relative, inbox, *, on_insert=None):
    ssf = settings["ssf"]
    ca_file = ssf.get("sender_ca_file")
    mount_session_revocation(
        app, sender_issuer=ssf["sender_issuer"], audience=ssf["audience"],
        subject_issuer=settings["issuer"], inbox=inbox,
        ca_file=str(relative / ca_file) if ca_file else True, on_revoke=on_insert,
    )


def create_integrated_app(settings, relative):
    app = create_app(settings, identity_for_session=session_identity)
    database = relative / settings["ssf"]["database"]
    mount_receiver(app, settings, relative, Inbox(database))
    revocations = AccessEvents(database)

    @app.before_request
    def check_revocation():
        if request.endpoint != "me":
            return None
        identity = session.get("identity")
        if identity is None:
            return None
        if not identity.get("sid"):
            # A cookie from the pre-integration version cannot be matched.
            session.clear()
            return "Sign in again to establish a session identifier.", 401
        try:
            revoked, _ = revocations.for_identity(identity["iss"], identity["sub"], identity["sid"])
        except sqlite3.Error:
            return "Session revocation check unavailable.", 503
        if revoked:
            return "Session revoked.", 403
        return None

    return app


if __name__ == "__main__":
    run(create_integrated_app)
