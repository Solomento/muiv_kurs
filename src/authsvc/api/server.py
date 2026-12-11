"""Bounded stdlib HTTP transport bound exclusively to IPv4 loopback."""

from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from authsvc.api.middleware import RequestError
from authsvc.core.errors import ConfigError


def make_handler(app):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.0"
        server_version = "Authsvc"
        sys_version = ""

        def setup(self):
            super().setup()
            self.connection.settimeout(10)

        def log_message(self, _format, *_args):
            # Request paths and credentials never enter a raw HTTP access log.
            return

        def _handle(self):
            try:
                for name in ("Host", "Authorization", "Content-Length", "Content-Type"):
                    if len(self.headers.get_all(name, [])) > 1:
                        raise RequestError(400, "Duplicate security-sensitive header.")
                length = self.headers.get("Content-Length", "0")
                if not length.isascii() or not length.isdecimal():
                    raise RequestError(400, "Invalid request Content-Length.")
                size = int(length)
                if size > app.body_limit:
                    raise RequestError(413, "Request body exceeds the configured limit.")
                if self.headers.get("Transfer-Encoding") is not None:
                    raise RequestError(400, "Transfer encoding is not supported.")
                raw = self.rfile.read(size) if size else b""
                if len(raw) != size:
                    raise RequestError(400, "Request body is incomplete.")
                response = app.handle(
                    self.command, self.path, self.headers, raw, remote_ip=self.client_address[0]
                )
            except Exception as error:
                from authsvc.api.errors import error_response
                from authsvc.api.router import Response

                status, data = error_response(error)
                response = Response(status, data)
            raw_response = (
                response.body
                if response.body is not None
                else json.dumps(
                    response.data, ensure_ascii=False, separators=(",", ":"), allow_nan=False
                ).encode("utf-8")
            )
            self.send_response(response.status)
            self.send_header(
                "Content-Type",
                response.headers.get("Content-Type", "application/json; charset=utf-8"),
            )
            self.send_header("Content-Length", str(len(raw_response)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            for key, value in response.headers.items():
                if key.lower() != "content-type":
                    self.send_header(key, value)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(raw_response)
            self.close_connection = True

        do_GET = _handle  # noqa: N815 - stdlib HTTP method protocol
        do_POST = _handle  # noqa: N815 - stdlib HTTP method protocol
        do_PUT = _handle  # noqa: N815 - stdlib HTTP method protocol
        do_PATCH = _handle  # noqa: N815 - stdlib HTTP method protocol
        do_DELETE = _handle  # noqa: N815 - stdlib HTTP method protocol
        do_OPTIONS = _handle  # noqa: N815 - stdlib HTTP method protocol
        do_HEAD = _handle  # noqa: N815 - stdlib HTTP method protocol
        do_TRACE = _handle  # noqa: N815 - stdlib HTTP method protocol
        do_CONNECT = _handle  # noqa: N815 - stdlib HTTP method protocol

    return Handler


def create_server(app, *, host="127.0.0.1", port=8088):
    if host != "127.0.0.1":
        raise ConfigError("HTTP service can bind only to 127.0.0.1.")
    if type(port) is not int or not 0 <= port <= 65535:
        raise ConfigError("HTTP port is invalid.")
    server = ThreadingHTTPServer((host, port), make_handler(app))
    server.daemon_threads = True
    return server


def serve(app, *, host="127.0.0.1", port=8088):
    with create_server(app, host=host, port=port) as server:
        server.serve_forever(poll_interval=0.2)
