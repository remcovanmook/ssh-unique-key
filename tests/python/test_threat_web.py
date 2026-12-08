"""Threat E (ARCHITECTURE.md §2): a web page must not be able to drive the UI.

Starts the real ssh-ui (lib/ssh-ui.py) on a free port, with HOME pointing at an
empty sandbox so no handler can reach the real key store, and talks to it the
way a browser would: without the cookie, with a wrong one, and from pages on
other origins, including another port on 127.0.0.1. Browsers treat every port
on a host as the same site, so SameSite=Strict alone does not stop a page
served from another local port; the Origin check must.
"""
import base64
import http.client
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest

import _path

SCRIPT = os.path.join(_path.LIB, "ssh-ui.py")


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class WebUIThreatTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.home = tempfile.mkdtemp(prefix="sshuk-web.")
        cls.port = _free_port()
        env = dict(os.environ, HOME=cls.home)
        cls.proc = subprocess.Popen(
            [sys.executable, "-u", SCRIPT, "--no-browser", "--port", str(cls.port)],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=env)
        cls.token = None
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            line = cls.proc.stdout.readline()
            if not line:
                break
            m = re.search(r"\?token=([A-Za-z0-9_-]+)", line)
            if m:
                cls.token = m.group(1)
                break
        if cls.token is None:
            cls.proc.kill()
            raise RuntimeError("ssh-ui did not print its URL")
        while time.monotonic() < deadline:
            try:
                socket.create_connection(("127.0.0.1", cls.port), timeout=1).close()
                break
            except OSError:
                time.sleep(0.05)
        cls.cookie = f"auth_token={cls.token}"
        cls.here = f"http://127.0.0.1:{cls.port}"

    @classmethod
    def tearDownClass(cls):
        cls.proc.terminate()
        try:
            cls.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            cls.proc.kill()
            cls.proc.wait()
        cls.proc.stdout.close()
        shutil.rmtree(cls.home, ignore_errors=True)

    def request(self, method, path, headers=None, body=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            conn.request(method, path, body=body, headers=headers or {})
            resp = conn.getresponse()
            resp.read()
            return resp
        finally:
            conn.close()

    def websocket(self, headers):
        h = {"Upgrade": "websocket", "Connection": "Upgrade",
             "Sec-WebSocket-Key": base64.b64encode(os.urandom(16)).decode(),
             "Sec-WebSocket-Version": "13", **headers}
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            conn.request("GET", "/ws?term_id=t1", headers=h)
            return conn.getresponse().status
        finally:
            conn.close()

    # --- the server listens on loopback only -------------------------------
    def test_listens_on_loopback_only(self):
        out = subprocess.run(["lsof", "-nP", "-a", "-p", str(self.proc.pid), "-iTCP", "-sTCP:LISTEN"],
                             check=False, capture_output=True, text=True).stdout
        if not out:
            self.skipTest("lsof unavailable")
        listening = [line.split()[8] for line in out.splitlines()[1:]]
        self.assertEqual(listening, [f"127.0.0.1:{self.port}"])

    # --- authentication ----------------------------------------------------------
    def test_no_cookie_is_refused(self):
        self.assertEqual(self.request("GET", "/api/templates").status, 401)
        self.assertEqual(self.request("GET", "/").status, 401)

    def test_wrong_cookie_is_refused(self):
        r = self.request("GET", "/api/templates", {"Cookie": "auth_token=" + "A" * 43})
        self.assertEqual(r.status, 401)

    def test_right_cookie_is_accepted(self):
        r = self.request("GET", "/api/templates", {"Cookie": self.cookie})
        self.assertEqual(r.status, 200)

    def test_wrong_url_token_gets_no_cookie(self):
        r = self.request("GET", "/?token=" + "A" * 43)
        self.assertEqual(r.status, 401)
        self.assertIsNone(r.getheader("Set-Cookie"))

    def test_url_token_is_exchanged_for_a_strict_cookie(self):
        r = self.request("GET", "/?token=" + self.token)
        self.assertEqual(r.status, 302)
        cookie = r.getheader("Set-Cookie")
        self.assertIn("HttpOnly", cookie)
        self.assertIn("SameSite=Strict", cookie)
        self.assertNotIn("token", r.getheader("Location"))

    def test_no_cross_origin_reads(self):
        r = self.request("GET", "/api/templates",
                         {"Cookie": self.cookie, "Origin": "https://attacker.example"})
        self.assertIsNone(r.getheader("Access-Control-Allow-Origin"))

    # --- requests that change things: same origin only ----------------------------
    def post(self, origin):
        headers = {"Cookie": self.cookie, "Content-Type": "application/x-www-form-urlencoded"}
        if origin is not None:
            headers["Origin"] = origin
        # An empty form: refused by validation if it ever reaches the handler,
        # and the store is an empty sandbox either way.
        return self.request("POST", "/api/name/delete", headers, body="").status

    def test_post_from_another_site_is_refused(self):
        self.assertEqual(self.post("https://attacker.example"), 403)

    def test_post_from_another_local_port_is_refused(self):
        self.assertEqual(self.post(f"http://127.0.0.1:{self.port + 1}"), 403)
        self.assertEqual(self.post(f"http://localhost:{self.port + 1}"), 403)

    def test_post_from_an_opaque_origin_is_refused(self):
        self.assertEqual(self.post("null"), 403)

    def test_post_from_the_ui_itself_reaches_the_handler(self):
        self.assertNotIn(self.post(self.here), (401, 403))
        self.assertNotIn(self.post(f"http://localhost:{self.port}"), (401, 403))

    def test_delete_from_another_local_port_is_refused(self):
        r = self.request("DELETE", "/api/templates/none",
                         {"Cookie": self.cookie, "Origin": f"http://127.0.0.1:{self.port + 1}"})
        self.assertEqual(r.status, 403)

    # --- the terminal WebSocket ------------------------------------------------------
    def test_websocket_without_cookie_is_refused(self):
        self.assertEqual(self.websocket({"Origin": self.here}), 401)

    def test_websocket_from_another_site_is_refused(self):
        self.assertNotEqual(self.websocket({"Cookie": self.cookie, "Origin": "https://attacker.example"}), 101)

    def test_websocket_from_another_local_port_is_refused(self):
        status = self.websocket({"Cookie": self.cookie, "Origin": f"http://127.0.0.1:{self.port + 1}"})
        self.assertNotEqual(status, 101)

    def test_websocket_from_the_ui_itself_is_accepted(self):
        self.assertEqual(self.websocket({"Cookie": self.cookie, "Origin": self.here}), 101)


if __name__ == "__main__":
    unittest.main()
