"""Record only the identifiers and event fields needed for IdP comparison."""
import hmac
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

SECRET = os.environ["LAB_WEBHOOK_TOKEN"]
SAMPLE = Path("/samples/observations.jsonl")
FIELDS = {"event_id", "action", "occurred_at", "source_user_id"}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def allowed(self):
        return hmac.compare_digest(self.headers.get("Authorization", ""), f"Bearer {SECRET}")

    def reply(self, status, data=b""):
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path != "/samples" or not self.allowed():
            return self.reply(404)
        rows = [json.loads(line) for line in SAMPLE.read_text().splitlines()] if SAMPLE.exists() else []
        self.reply(200, json.dumps(rows).encode())

    def do_POST(self):
        if self.path != "/events" or not self.allowed():
            return self.reply(404)
        try:
            size = int(self.headers.get("Content-Length", "0"))
            if not 0 < size <= 8192:
                return self.reply(400)
            event = json.loads(self.rfile.read(size))
            if not isinstance(event, dict) or set(event) != FIELDS or event.get("action") != "password_set":
                return self.reply(400)
            if any(type(value) not in (str, int) for value in event.values()):
                return self.reply(400)
        except (ValueError, UnicodeError):
            return self.reply(400)
        with SAMPLE.open("a", encoding="utf-8") as file:
            file.write(json.dumps(event) + "\n")
            file.flush()
            os.fsync(file.fileno())
        self.reply(202)


HTTPServer(("0.0.0.0", 8000), Handler).serve_forever()
