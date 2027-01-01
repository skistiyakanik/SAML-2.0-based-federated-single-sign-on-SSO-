"""Plain-HTTP listener whose only job is to redirect to HTTPS."""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HOST = os.environ["PUBLIC_HOST"]


class Redirect(BaseHTTPRequestHandler):
    def do_GET(self):
        # The host is fixed by configuration, never taken from the request.
        self.send_response(301)
        self.send_header("Location", f"https://{HOST}{self.path}")
        self.send_header("Content-Length", "0")
        self.end_headers()

    do_HEAD = do_GET

    def do_POST(self):
        # Never accept (or silently replay) credentials or SAML over HTTP.
        self.send_error(403, "HTTPS required")


ThreadingHTTPServer((os.environ.get("BIND", "0.0.0.0"),
                     int(os.environ.get("HTTP_PORT", "8080"))), Redirect).serve_forever()
