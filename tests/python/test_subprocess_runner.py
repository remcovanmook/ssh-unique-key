"""subprocess_runner smoke test with a stub CLI script."""
import os
import stat
import tempfile
import unittest

import _path  # noqa: F401
from ssh_ui import subprocess_runner


class RunCliTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        script = os.path.join(self.tmp.name, "fake-cli")
        with open(script, "w") as f:
            f.write('#!/bin/sh\necho "{\\"ok\\": true, \\"arg\\": \\"$1\\"}"\n'
                    'echo "progress" >&2\n')
        os.chmod(script, os.stat(script).st_mode | stat.S_IEXEC)
        self._saved = subprocess_runner.BIN_DIR
        subprocess_runner.BIN_DIR = self.tmp.name

    def tearDown(self):
        subprocess_runner.BIN_DIR = self._saved
        self.tmp.cleanup()

    def test_plain_run(self):
        result = subprocess_runner.run_cli("fake-cli", "hello")
        self.assertEqual(result["returncode"], 0)
        self.assertIn("hello", result["stdout"])
        self.assertIn("progress", result["stderr"])
        self.assertIsNone(result["data"])

    def test_json_output(self):
        result = subprocess_runner.run_cli("fake-cli", "world", json_output=True)
        self.assertEqual(result["data"], {"ok": True, "arg": "world"})


if __name__ == "__main__":
    unittest.main()
