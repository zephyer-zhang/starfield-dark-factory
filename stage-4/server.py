"""HTTP front end. The service lock covers authentication through commit."""

import gc
import os
import threading
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote

from contract import Refusal, as_of, decode, encode, exposure_query, read_days, require
from journal import Store, WRITERS

DASHBOARD = Path(__file__).with_name("dashboard.html").read_bytes()


def route(method, path):
    parts = path.split("/")
    if method == "POST":
        if path in ("/tokens", "/releases", "/advisories", "/plans", "/yanks", "/freezes",
                    "/acceptances"):
            return parts[1], None
        if len(parts) == 4 and parts[2]:
            if ((parts[1] == "deployments" and parts[3] in ("changes", "scans"))
                    or (parts[1] == "advisories" and parts[3] in
                        ("exploited", "amendments", "withdrawal"))):
                return parts[3], parts[2]
    elif method == "GET":
        if path in ("/exposures", "/summary"):
            return parts[1], None
        if len(parts) == 3 and parts[2]:
            if parts[1] == "deployments":
                return "deployment", parts[2]
            if parts[1] == "advisories":
                return "advisory", parts[2]
    raise Refusal(404, "not_found")


class Service:
    def __init__(self, location):
        self.store = Store(location)
        self.lock = threading.Lock()

    def handle(self, method, target, headers, raw):
        path, _, query = target.partition("?")
        path = unquote(path)
        if method == "GET" and path == "/health":
            return 200, b'{"status":"ok"}'
        if method == "GET" and path == "/dashboard":
            require(raw == b"")
            return 200, DASHBOARD
        if method == "POST" and path in ("/_test/reset", "/_test/import"):
            require(raw is not None)
            # A candidate is independent of the live fleet. Only the final
            # replacement needs to block other callers.
            candidate = self.store.candidate(path.split("/")[-1], decode(raw))
            with self.lock:
                return self.store.replace(candidate)
        with self.lock:
            if method == "GET" and path == "/_test/export":
                require(raw == b"")
                return 200, self.store.history.export()

            fleet = self.store.history.fleet
            auth = headers.get_all("Authorization", [])
            role, team = fleet.caller(auth[0] if len(auth) == 1 else "")
            operation, resource = route(method, path)
            if method == "POST":
                allowed = role in WRITERS[operation]
            else:
                allowed = role == "ops" or (role == "team" and operation in ("deployment", "exposures"))
            if not allowed:
                raise Refusal(403, "forbidden")
            fleet.check_path(operation, resource, team)
            require(raw is not None)

            if method == "POST":
                body = decode(raw)
                keys = headers.get_all("Idempotency-Key", [])
                require(len(keys) == 1 and 1 <= len(keys[0]) <= 200)
                return self.store.write((role, team), operation, resource, keys[0], body)

            require(not raw)
            params = parse_qs(query, keep_blank_values=True)
            if operation == "deployment":
                deployment = fleet.deployments[resource].at(as_of(params, fleet))
                result = {"deployment": deployment.record()}
            elif operation == "advisory":
                result = {"advisory": fleet.advisories[resource].record}
            elif operation == "summary":
                result = fleet.summary(*read_days(params, fleet))
            else:
                page = exposure_query(params)
                result = fleet.exposures(team, *page, *read_days(params, fleet))
            return 200, encode(result)


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    disable_nagle_algorithm = True

    def read_body(self):
        lengths = self.headers.get_all("Content-Length", [])
        encodings = self.headers.get_all("Transfer-Encoding", [])
        if not encodings:
            if not lengths:
                return b""
            if len(lengths) != 1 or not lengths[0].isascii() or not lengths[0].isdigit():
                raise ValueError
            return self.rfile.read(int(lengths[0]))
        if lengths or len(encodings) != 1 or encodings[0].lower() != "chunked":
            raise ValueError
        parts = []
        while True:
            line = self.rfile.readline(65537)
            if not line.endswith(b"\r\n"):
                raise ValueError
            size = int(line.split(b";", 1)[0], 16)
            if size < 0:
                raise ValueError
            if size == 0:
                while True:
                    trailer = self.rfile.readline(65537)
                    if trailer == b"\r\n":
                        return b"".join(parts)
                    if not trailer.endswith(b"\r\n"):
                        raise ValueError
            parts.append(self.rfile.read(size))
            if self.rfile.read(2) != b"\r\n":
                raise ValueError

    def dispatch(self):
        try:
            try:
                raw = self.read_body()
            except (ValueError, OverflowError):
                self.close_connection = True
                raw = None
            status, answer = self.server.service.handle(self.command, self.path, self.headers, raw)
        except Refusal as error:
            status, result = error.response()
            answer = encode(result)
        except Exception:
            traceback.print_exc()
            status = 500
            answer = encode({"error": {"code": "internal_error", "message": "internal error"}})
        try:
            self.send_response(status)
            self.send_header("Cache-Control", "no-store")
            if status != 204:
                media_type = "text/html; charset=utf-8" if answer is DASHBOARD else "application/json"
                self.send_header("Content-Type", media_type)
                self.send_header("Content-Length", str(len(answer)))
            self.end_headers()
            if answer:
                self.wfile.write(answer)
        except (BrokenPipeError, ConnectionResetError):
            self.close_connection = True

    do_GET = do_POST = dispatch

    def log_message(self, *args):
        pass


class Server(ThreadingHTTPServer):
    request_queue_size = 128


if __name__ == "__main__":
    # Most allocations are short-lived JSON objects or immutable inventory
    # history. Amortize cyclic collection over batches of writes and replay.
    gc.set_threshold(100_000, 30, 10)
    service = Service(os.environ.get("EXPOSURE_DB", "exposure.sqlite3"))
    with Server(("0.0.0.0", int(os.environ.get("PORT", 8080))), Handler) as server:
        server.service = service
        server.serve_forever()
