"""Phase 2 web hardening: rate limits, the per-session message limit, and a
deploy that never writes the password to disk."""
import json
import os
import stat
import tempfile
import unittest
from unittest import mock

import _path  # noqa: F401
from ssh_ui import handlers, limits, terminal, ws


class RateLimitTest(unittest.TestCase):
    def test_sliding_window(self):
        now = [0.0]
        rl = limits.RateLimit(3, 10.0, clock=lambda: now[0])
        self.assertEqual([rl.allow() for _ in range(4)], [True, True, True, False])
        now[0] = 10.5                      # the first three have aged out
        self.assertTrue(rl.allow())

    def test_slots(self):
        s = limits.Slots(2)
        self.assertTrue(s.acquire()); self.assertTrue(s.acquire())
        self.assertFalse(s.acquire())
        s.release()
        self.assertTrue(s.acquire())


class FakeSocket:
    """Feeds messages to ws_session and records what it sends back."""

    def __init__(self, messages):
        self._messages = list(messages)
        self.sent = []
        self.closed_with = None

    def recv_text(self):
        if self.closed_with is not None or not self._messages:
            return None
        return self._messages.pop(0)

    def send_text(self, text):
        self.sent.append(json.loads(text))

    def close(self, code=ws.CLOSE_NORMAL):
        self.closed_with = code


class SessionFloodTest(unittest.TestCase):
    def test_a_flood_closes_the_session(self):
        count, _ = limits.SESSION_MESSAGES
        sock = FakeSocket([json.dumps({"op": "resize", "cols": 80, "rows": 24})] * (count + 50))
        terminal.ws_session(sock, "flood-test")
        self.assertEqual(sock.closed_with, ws.CLOSE_POLICY)
        self.assertIn("too many messages", sock.sent[-1].get("message", ""))

    def test_normal_use_is_not_limited(self):
        sock = FakeSocket([json.dumps({"op": "resize", "cols": 80, "rows": 24})] * 50)
        terminal.ws_session(sock, "normal-test")
        self.assertIsNone(sock.closed_with)


def write(path, text):
    with open(path, "w") as f:
        f.write(text)


def read(path):
    with open(path) as f:
        return f.read()


class Req:
    def __init__(self, form):
        self.form = form


class DeployTest(unittest.TestCase):
    """api_deploy with a stand-in ssh-copy-id that runs $SSH_ASKPASS the way
    ssh does, and copies the askpass helper so its contents can be checked."""

    UUID = "a" * 64

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        base = self.tmp.name
        self.uuid_dir = os.path.join(base, "host-uuid")
        host = os.path.join(self.uuid_dir, self.UUID)
        os.makedirs(os.path.join(host, "root"))
        write(os.path.join(host, "root", "identity.pub"), "ssh-ed25519 AAAAtest x\n")
        write(os.path.join(host, "known_hosts.pin"), "* ssh-ed25519 AAAAhost\n")
        self.tmp_dir = os.path.join(base, "tmp")
        self.bin = os.path.join(base, "bin")
        os.makedirs(self.bin)
        self.record = os.path.join(base, "record")
        stub = os.path.join(self.bin, "ssh-copy-id")
        with open(stub, "w") as f:
            f.write("#!/bin/sh\n"
                    f'"$SSH_ASKPASS" > "{self.record}.password"\n'
                    f'cat "$SSH_ASKPASS" > "{self.record}.script"\n'
                    f'echo "$SSH_ASKPASS" > "{self.record}.path"\n'
                    f'printf "%s\\n" "$@" > "{self.record}.args"\n')
        os.chmod(stub, os.stat(stub).st_mode | stat.S_IEXEC)
        self.patches = [
            mock.patch.object(handlers, "UUID_DIR", self.uuid_dir),
            mock.patch.object(handlers, "TMP_DIR", self.tmp_dir),
            mock.patch.dict(os.environ, {"PATH": self.bin + os.pathsep + os.environ["PATH"]}),
        ]
        for p in self.patches:
            p.start()
        os.environ.pop("XDG_RUNTIME_DIR", None)

    def tearDown(self):
        for p in self.patches:
            p.stop()
        self.tmp.cleanup()

    def deploy(self, password):
        return handlers.api_deploy(Req({"uuid": self.UUID, "user": "root",
                                        "target_host": "alpha.test", "password": password}))

    def test_password_reaches_ssh_but_never_the_disk(self):
        secret = "s3cret 'with' \"quotes\" $(and) `more`"
        status, _, body, _ = self.deploy(secret)
        self.assertEqual(status, 200, body)
        self.assertEqual(read(self.record + ".password"), secret + "\n")
        self.assertNotIn("s3cret", read(self.record + ".script"))
        askpass = read(self.record + ".path").strip()
        self.assertFalse(os.path.lexists(askpass), "askpass helper left behind")
        self.assertEqual(os.stat(self.tmp_dir).st_mode & 0o777, 0o700)

    def test_pinned_to_the_hosts_pin_file(self):
        self.deploy("pw")
        args = read(self.record + ".args").split("\n")
        pin = os.path.join(self.uuid_dir, self.UUID, "known_hosts.pin")
        self.assertIn(f"UserKnownHostsFile={pin}", args)
        self.assertIn("StrictHostKeyChecking=yes", args)
        self.assertIn("GlobalKnownHostsFile=/dev/null", args)

    def test_multi_line_password_refused(self):
        status, _, _, _ = self.deploy("line1\nline2")
        self.assertEqual(status, 400)
        self.assertFalse(os.path.exists(self.record + ".password"))


if __name__ == "__main__":
    unittest.main()
