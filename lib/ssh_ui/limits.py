"""Small, dependency-free limits for the WebSocket terminal.

The server binds to 127.0.0.1 and every request needs the session cookie,
but any page the user has open can still try to hammer localhost. These
bound what one browser, or one connection, can make the server do:

  * UPGRADES      at most 30 WebSocket upgrades per minute (all clients
                  together: everything arrives from 127.0.0.1);
  * SESSIONS      at most 8 WebSocket sessions open at once;
  * per session   at most 400 messages per 2 seconds — far above typing or
                  pasting (a paste is one message), far below a flood.
"""
import threading
import time


class RateLimit:
    """At most `count` events per `window` seconds (sliding window)."""

    def __init__(self, count, window, clock=time.monotonic):
        self.count = count
        self.window = window
        self._clock = clock
        self._events = []
        self._lock = threading.Lock()

    def allow(self):
        now = self._clock()
        with self._lock:
            cutoff = now - self.window
            self._events = [t for t in self._events if t > cutoff]
            if len(self._events) >= self.count:
                return False
            self._events.append(now)
            return True


class Slots:
    """At most `limit` holders at once. acquire() -> bool; release()."""

    def __init__(self, limit):
        self.limit = limit
        self._held = 0
        self._lock = threading.Lock()

    def acquire(self):
        with self._lock:
            if self._held >= self.limit:
                return False
            self._held += 1
            return True

    def release(self):
        with self._lock:
            self._held = max(0, self._held - 1)


UPGRADES = RateLimit(30, 60.0)
SESSIONS = Slots(8)
SESSION_MESSAGES = (400, 2.0)          # per WebSocket session: count, seconds
