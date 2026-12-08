"""Phase 2 web hardening: rate limits and the per-session message limit."""
import json
import unittest

import _path  # noqa: F401
from ssh_ui import limits, terminal, ws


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


if __name__ == "__main__":
    unittest.main()
