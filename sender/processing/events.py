"""Map normalized source facts to CAEP without changing their subject scope."""
from datetime import datetime

BASE = "https://schemas.openid.net/secevent/caep/event-type/"
RULES = {
    "password_changed": ("account", "oidc_sub", "credential-change"),
    "session_revoked": ("session", "oidc_sid", "session-revoked"),
}


def map_event(event):
    rule = RULES.get(event.get("operation"))
    if rule is None:
        return "unsupported_operation", None
    if not event.get("record_key"):
        return "missing_record_key", None
    kind, namespace, event_name = rule
    subject = event["subject"]
    identifier, issuer = subject.get("id"), subject.get("issuer")
    if (subject.get("kind") != kind or subject.get("id_namespace") != namespace
            or not isinstance(identifier, str) or not identifier or not issuer):
        return "unresolved_subject", None
    if kind == "account":
        sub = {"format": "iss_sub", "iss": issuer, "sub": identifier}
        details = {"credential_type": "password", "change_type": "update"}
    else:
        sub = {"format": "opaque", "id": identifier}
        details = {}
    if event.get("time_kind") == "occurred_at" and event.get("source_time"):
        try:
            occurred = datetime.fromisoformat(event["source_time"].replace("Z", "+00:00"))
            if occurred.tzinfo is None:
                raise ValueError
            details["event_timestamp"] = int(occurred.timestamp())
        except (ValueError, TypeError, AttributeError, OverflowError):
            return "invalid_event_time", None
    return "queued", {"subject_issuer": issuer, "sub_id": sub, "events": {BASE + event_name: details}}
