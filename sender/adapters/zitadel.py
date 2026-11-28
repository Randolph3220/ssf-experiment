"""Verify ZITADEL Actions v2 deliveries before normalizing them."""
import hashlib
import hmac
import time

TYPES = {
    ("user.human.password.changed", "user"): ("password_changed", "account", "oidc_sub"),
    ("session.terminated", "session"): ("session_revoked", "session", "oidc_sid"),
}


def verify(body, header, key, *, now=None, max_age=300):
    values = {}
    for pair in header.split(","):
        name, separator, value = pair.strip().partition("=")
        if separator:
            values.setdefault(name, []).append(value)
    timestamps = values.get("t", [])
    if len(timestamps) != 1 or not timestamps[0].isascii() or not timestamps[0].isdecimal():
        return False
    stamp = timestamps[0]
    if len(stamp) > 12 or abs((time.time() if now is None else now) - int(stamp)) > max_age:
        return False
    expected = hmac.new(key.encode(), stamp.encode() + b"." + body, hashlib.sha256).hexdigest()
    return any(value.isascii() and hmac.compare_digest(value, expected) for value in values.get("v1", []))


def normalize(row, *, source, issuer, expected_instance):
    if expected_instance is not None and row.get("instanceID") != expected_instance:
        raise ValueError("Unexpected ZITADEL instance")
    spec = TYPES.get((row.get("event_type"), row.get("aggregateType")))
    if spec is None:
        return None
    operation, kind, namespace = spec
    identifier, sequence = row.get("aggregateID"), row.get("sequence")
    record_key = None
    if isinstance(identifier, str) and identifier and type(sequence) is int and sequence > 0:
        record_key = f"{row['aggregateType']}:{identifier}:{sequence}"
    return {"source": source, "record_key": record_key, "operation": operation,
            "source_time": row.get("created_at"), "time_kind": "recorded_at",
            "subject": {"kind": kind, "issuer": issuer, "id_namespace": namespace, "id": identifier}}
