"""Temporary capture for the isolated ZITADEL experiment."""
import base64
import hmac
import json
import os
from collections import deque
from http.server import BaseHTTPRequestHandler, HTTPServer

rows = deque(maxlen=32)
key = os.environ["SAMPLE_READER_KEY"]
kinds = {"user.human.password.changed", "session.terminated"}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def do_POST(self):
        if self.path != "/events":
            self.send_error(404)
            return
        try:
            size = int(self.headers.get("Content-Length", "0"))
            if not 0 < size <= 32768:
                raise ValueError
            raw = self.rfile.read(size)
            obj = json.loads(raw)
            if obj.get("event_type") in kinds:
                rows.append({"signature": self.headers.get("ZITADEL-Signature", ""),
                             "body": base64.b64encode(raw).decode()})
        except (ValueError, AttributeError):
            self.send_error(400)
            return
        self.send_response(204)
        self.end_headers()

    def do_GET(self):
        if self.path != "/samples" or not hmac.compare_digest(self.headers.get("Authorization", ""), "Bearer " + key):
            self.send_error(404)
            return
        body = json.dumps(list(rows)).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


HTTPServer(("0.0.0.0", 8000), Handler).serve_forever()
