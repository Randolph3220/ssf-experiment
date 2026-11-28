"""Read Keycloak audit records with a dedicated service account."""
import json
import logging
import sqlite3
import time
from datetime import datetime, timezone

import requests

LOG = logging.getLogger(__name__)


def normalize(record, *, source, issuer, feed):
    if record.get("error"):
        return None
    if feed == "events" and record.get("type") == "UPDATE_PASSWORD":
        operation, kind, identifier = "password_changed", "account", record.get("userId")
    elif (feed == "admin-events" and record.get("operationType") == "DELETE"
          and record.get("resourceType") == "USER_SESSION"):
        try:
            details = record.get("representation")
            if isinstance(details, str):
                details = json.loads(details)
        except (ValueError, TypeError):
            details = {}
        if not isinstance(details, dict) or details.get("offline") is not False:
            return None
        operation, kind = "session_revoked", "session"
        parts = str(record.get("resourcePath", "")).split("/")
        identifier = parts[1] if len(parts) == 2 and parts[0] == "sessions" else None
    else:
        return None

    timestamp = record.get("time")
    return {
        "source": source, "record_key": f"{feed}:{record['id']}" if record.get("id") else None,
        "operation": operation,
        "source_time": datetime.fromtimestamp(timestamp / 1000, timezone.utc).isoformat()
        if type(timestamp) is int else None,
        "time_kind": "recorded_at",
        "subject": {"kind": kind, "issuer": issuer,
                    "id_namespace": "oidc_sub" if kind == "account" else "oidc_sid", "id": identifier},
    }


class AuditReader:
    def __init__(self, config, secret):
        self.config = config
        self.secret = secret
        self.issuer = config["issuer"].rstrip("/")
        base, realm = self.issuer.rsplit("/realms/", 1)
        self.admin_url = f"{base}/admin/realms/{realm}"
        self.http = requests.Session()
        self.http.trust_env = False

    def read(self, feed, start, end):
        response = self.http.post(self.issuer + "/protocol/openid-connect/token",
            auth=(self.config["client_id"], self.secret),
            data={"grant_type": "client_credentials", "scope": "kc-admin-api"}, timeout=10)
        response.raise_for_status()
        headers = {"Authorization": "Bearer " + response.json()["access_token"]}
        first = 0
        while True:
            page = self.http.get(f"{self.admin_url}/{feed}", headers=headers,
                params={"dateFrom": start, "dateTo": end, "direction": "asc", "first": first, "max": 100},
                timeout=10)
            page.raise_for_status()
            records = page.json()
            for record in records:
                event = normalize(record, source=self.config["source"], issuer=self.issuer, feed=feed)
                if event is not None:
                    yield event
            if len(records) < 100:
                break
            first += len(records)

    def poll(self, store):
        end = int(time.time() * 1000)
        source = self.config["source"]
        for feed in ("events", "admin-events"):
            try:
                cursor = store.cursor(source, feed)
                if cursor is not None and end < cursor:
                    LOG.warning("Keycloak clock moved behind the audit cursor for %s", feed)
                    continue
                lookback = self.config.get("overlap_ms", 30000)
                start = max(0, (end if cursor is None else cursor) - lookback)
                batch = list(self.read(feed, start, end))
                store.ingest(batch, checkpoint=(source, feed, end))
            except (requests.RequestException, ValueError, KeyError, sqlite3.Error) as error:
                LOG.warning("Keycloak poll failed for %s: %s", feed, type(error).__name__)
