"""ThreadingHTTPServer + dispatch table. No framework.

Every response carries the security headers (CSP without unsafe-inline,
nosniff, DENY framing). Auth model: /assets, /favicon.ico and /robots.txt
are public; everything else requires the cookie from auth.py. The /ws
route additionally checks Origin before upgrading (threat E).
"""
import re
import socket
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from . import HOST, UI_DIR, auth, handlers, limits, terminal, ws
from .validators import validate_term_id

SECURITY_HEADERS = [
    ("Content-Security-Policy",
     ("default-src 'self'; script-src 'self'; style-src 'self'; "
      "img-src 'self' data:; connect-src 'self' ws://127.0.0.1:* ws://localhost:*; "
      "base-uri 'none'; frame-ancestors 'none'; form-action 'self'")),
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "DENY"),
    ("Referrer-Policy", "no-referrer"),
]

TEXT = "text/plain"

MIME = {".html": "text/html; charset=utf-8", ".js": "text/javascript",
        ".css": "text/css", ".svg": "image/svg+xml", ".png": "image/png"}

PUBLIC_PATHS = re.compile(r"^/(assets/|favicon\.ico$|robots\.txt$)")


class Request:
    def __init__(self, handler, params, query, form):
        self.method = handler.command
        self.headers = handler.headers
        self.params = params
        self.query = query
        self.form = form


def _serve_index(_req):
    return _static_response("index.html")


def _serve_asset(req):
    return _static_response(req.params["path"])


def _static_response(rel_path):
    import os
    base = os.path.realpath(UI_DIR)
    full = os.path.realpath(os.path.join(base, rel_path))
    if not full.startswith(base + os.sep) or not os.path.isfile(full):
        return 404, TEXT, "Not found", []
    ext = os.path.splitext(full)[1]
    with open(full, "rb") as f:
        return 200, MIME.get(ext, "application/octet-stream"), f.read(), []


def _logout(_req):
    body = "Logged out. Restart ssh-ui for a fresh authenticated URL."
    return 200, TEXT, body, [("Set-Cookie", auth.clear_cookie_header())]


ROUTES = [
    ("GET", re.compile(r"^/$"), _serve_index),
    ("GET", re.compile(r"^/assets/(?P<path>[^\0]+)$"), _serve_asset),
    ("GET", re.compile(r"^/favicon\.ico$"), handlers.favicon),
    ("GET", re.compile(r"^/robots\.txt$"), handlers.robots),
    ("GET", re.compile(r"^/logout$"), _logout),
    ("GET", re.compile(r"^/api/identities$"), handlers.api_identities),
    ("GET", re.compile(r"^/api/templates$"), handlers.api_templates_get),
    ("POST", re.compile(r"^/api/templates$"), handlers.api_templates_post),
    ("DELETE", re.compile(r"^/api/templates/(?P<name>[^/]+)$"),
     handlers.api_template_delete),
    ("GET", re.compile(r"^/api/history$"), handlers.api_history),
    ("POST", re.compile(r"^/api/user/rotate$"), handlers.api_user_rotate),
    ("GET", re.compile(r"^/api/rotate/plan$"), handlers.api_rotate_plan),
    ("POST", re.compile(r"^/api/rotate/upgrade$"), handlers.api_rotate_upgrade),
    ("POST", re.compile(r"^/api/user/delete$"), handlers.api_user_delete),
    ("POST", re.compile(r"^/api/name/delete$"), handlers.api_name_delete),
]


class UIRequestHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "ssh-ui"

    def log_message(self, fmt, *args):  # quiet: no per-request stderr noise
        pass

    def _respond(self, status, content_type, body, extra_headers=()):
        if isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        for name, value in SECURITY_HEADERS:
            self.send_header(name, value)
        for name, value in extra_headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def _read_form(self):
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0 or length > 1 << 20:
            return {}
        raw = self.rfile.read(length).decode("utf-8", errors="replace")
        return {k: v[0] for k, v in parse_qs(raw, keep_blank_values=True).items()}

    def _origin_is_ours(self):
        """True unless the request names an origin other than this server's.

        Browsers send Origin on every POST, DELETE and WebSocket upgrade.
        It must be this UI itself: any other port on the same host counts
        as the same site, so the SameSite=Strict cookie would be sent from
        it. A request with no Origin is not from a browser page (curl,
        tests) and still needs the cookie.
        """
        origin = self.headers.get("Origin")
        if origin is None:
            return True
        port = self.server.server_address[1]
        return origin in (f"http://127.0.0.1:{port}", f"http://localhost:{port}")

    def _dispatch(self):
        parsed = urlparse(self.path)
        path, query = parsed.path, parse_qs(parsed.query, keep_blank_values=True)

        # One-time token exchange: set cookie, redirect to a clean URL.
        url_token = (query.get("token") or [None])[0]
        if url_token is not None and auth.token_matches(url_token):
            self._respond(302, TEXT, "", [
                ("Location", auth.strip_token(path, query)),
                ("Set-Cookie", auth.set_cookie_header()),
            ])
            return

        if path == "/ws":
            self._handle_ws(query)
            return

        if not PUBLIC_PATHS.match(path) and not auth.verify_request(self.headers):
            self._respond(401, TEXT, "Unauthorized: missing or invalid token")
            return
        if self.command != "GET" and not self._origin_is_ours():
            self._respond(403, TEXT, "Forbidden: request from another origin")
            return

        for method, pattern, func in ROUTES:
            if method != self.command:
                continue
            match = pattern.match(path)
            if match:
                form = self._read_form() if self.command in ("POST", "PUT") else {}
                req = Request(self, match.groupdict(), query, form)
                self._respond(*func(req))
                return
        self._respond(404, TEXT, "Not found")

    def _handle_ws(self, query):
        if not auth.verify_request(self.headers):
            self._respond(401, TEXT, "Unauthorized")
            return
        if not self._origin_is_ours():
            self._respond(403, TEXT, "Forbidden: request from another origin")
            return
        key = self.headers.get("Sec-WebSocket-Key")
        upgrade = (self.headers.get("Upgrade") or "").lower()
        if upgrade != "websocket" or not key:
            self._respond(400, TEXT, "Expected WebSocket upgrade")
            return
        try:
            term_id = validate_term_id((query.get("term_id") or [""])[0])
        except ValueError:
            self._respond(400, TEXT, "Invalid term_id")
            return
        if not limits.UPGRADES.allow():
            self._respond(429, TEXT, "Too many WebSocket connections; try again shortly")
            return
        if not limits.SESSIONS.acquire():
            self._respond(503, TEXT, "Too many terminal sessions open")
            return

        self.send_response(101, "Switching Protocols")
        self.send_header("Upgrade", "websocket")
        self.send_header("Connection", "Upgrade")
        self.send_header("Sec-WebSocket-Accept", ws.compute_accept(key))
        self.end_headers()
        self.wfile.flush()

        sock = self.connection
        sock.settimeout(None)
        websocket = ws.WebSocket(sock)
        try:
            terminal.ws_session(websocket, term_id)
        except (ws.ProtocolError, OSError) as e:
            code = e.code if isinstance(e, ws.ProtocolError) else ws.CLOSE_NORMAL
            websocket.close(code)
        finally:
            limits.SESSIONS.release()
            self.close_connection = True

    do_GET = do_POST = do_DELETE = _dispatch


def make_server(port):
    server = ThreadingHTTPServer((HOST, port), UIRequestHandler)
    server.daemon_threads = True
    return server


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind((HOST, 0))
        return s.getsockname()[1]
