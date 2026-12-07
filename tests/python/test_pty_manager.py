"""pty_manager smoke test: spawn, output pump, exit callback, reap."""
import threading
import unittest

import _path  # noqa: F401
from ssh_ui import pty_manager


class PtyManagerTest(unittest.TestCase):
    def test_spawn_output_and_exit(self):
        chunks = []
        exited = threading.Event()
        codes = []

        def on_output(data):
            chunks.append(data)

        def on_exit(code):
            codes.append(code)
            exited.set()

        pty_manager.spawn("t-test-1", ["/bin/echo", "pty-roundtrip"], on_output, on_exit)
        self.assertTrue(exited.wait(timeout=10), "PTY did not exit in time")
        self.assertIn("pty-roundtrip", "".join(chunks))
        self.assertEqual(codes, [0])
        self.assertFalse(pty_manager.exists("t-test-1"))

    def test_duplicate_term_id_rejected(self):
        done = threading.Event()
        pty_manager.spawn("t-test-2", ["/bin/sh", "-c", "sleep 2"],
                          lambda d: None, lambda c: done.set())
        with self.assertRaises(ValueError):
            pty_manager.spawn("t-test-2", ["/bin/echo", "x"],
                              lambda d: None, lambda c: None)
        pty_manager._reap("t-test-2")
        self.assertFalse(pty_manager.exists("t-test-2"))


if __name__ == "__main__":
    unittest.main()
