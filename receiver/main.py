"""Run the standalone HTTPS Push receiver."""

import argparse
import json
import logging
import sqlite3
import ssl
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from .store import Inbox
from .verify import InvalidSET, KeysUnavailable, Verifier

LOG = logging.getLogger("receiver")
MEDIA_TYPE = "application/secevent+jwt"


def handler_factory(verifier, inbox):
    class Handler(BaseHTTPRequestHandler):
        timeout = 5

        def log_message(self, *_args):
            pass

        def reply(self, status, error=None):
            body = json.dumps({"err": error}).encode() if error else b""
            self.send_response(status)
            if body:
                self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if body:
                self.wfile.write(body)

        def do_POST(self):
            if self.path != "/events":
                return self.reply(404)
            if self.headers.get_content_type() != MEDIA_TYPE:
                return self.reply(400, "invalid_request")
            try:
                lengths = self.headers.get_all("Content-Length", [])
                if len(lengths) != 1 or not lengths[0].isascii() or not lengths[0].isdecimal():
                    raise InvalidSET
                size = int(lengths[0])
                if not 0 < size <= 65536 or "Transfer-Encoding" in self.headers:
                    raise InvalidSET
                token = self.rfile.read(size)
                if len(token) != size:
                    raise InvalidSET
                result = inbox.save(token, verifier.verify(token))
            except TimeoutError:
                return self.reply(408)
            except (ValueError, OverflowError):
                return self.reply(400, "invalid_request")
            except (KeysUnavailable, sqlite3.Error) as exc:
                LOG.warning("SET intake temporarily unavailable (%s)", type(exc).__name__)
                return self.reply(503)
            if result == "conflict":
                LOG.warning("Rejected SET with a conflicting issuer and jti")
                return self.reply(400, "invalid_request")
            return self.reply(202)

    return Handler


class HTTPSReceiver(ThreadingHTTPServer):
    def __init__(self, address, handler, context):
        self.context = context
        super().__init__(address, handler)

    def process_request_thread(self, request, client_address):
        request.settimeout(5)
        try:
            secured = self.context.wrap_socket(request, server_side=True)
        except OSError:
            self.shutdown_request(request)
            return
        super().process_request_thread(secured, client_address)


def server_for(config_file):
    config = json.loads(config_file.read_text(encoding="utf-8"))
    relative = config_file.parent
    tls = config["tls"]
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(relative / tls["cert_file"], relative / tls["key_file"])
    ca_file = config.get("sender_ca_file")
    verifier = Verifier(config["streams"], str(relative / ca_file) if ca_file else True)
    inbox = Inbox(relative / config["database"])
    address = (config.get("host", "127.0.0.1"), config.get("port", 19101))
    return HTTPSReceiver(address, handler_factory(verifier, inbox), context)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", type=Path, required=True)
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    with server_for(args.config.resolve()) as server:
        LOG.info("Receiver listening on %s:%s", *server.server_address)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
