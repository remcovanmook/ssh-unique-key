"""Bulk-rotation handlers: argv passed to ssh-user-rotate and JSON-lines parsing."""
import json
import os
import stat
import tempfile
import unittest

import _path  # noqa: F401
from ssh_ui import handlers, subprocess_runner

FAKE_CLI = """#!/bin/sh
echo "$@" > "$(dirname "$0")/argv"
echo "progress line" >&2
echo '{"target":"root@a.test","status":"planned","from":"rsa-2048","to":"ed25519","reason":"would upgrade"}'
echo 'not json'
echo '{"ok":true,"rotated":0,"partial":0,"skipped":0,"planned":1,"failed":0}'
"""


class BulkRotationTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.script = os.path.join(self.tmp.name, "ssh-user-rotate")
        self._write(FAKE_CLI)
        self._saved = subprocess_runner.BIN_DIR
        subprocess_runner.BIN_DIR = self.tmp.name

    def tearDown(self):
        subprocess_runner.BIN_DIR = self._saved
        self.tmp.cleanup()

    def _write(self, text):
        with open(self.script, "w") as f:
            f.write(text)
        os.chmod(self.script, os.stat(self.script).st_mode | stat.S_IEXEC)

    def _argv(self):
        with open(os.path.join(self.tmp.name, "argv")) as f:
            return f.read().split()

    def test_plan_is_a_dry_run(self):
        status, _ctype, body, _headers = handlers.api_rotate_plan(None)
        data = json.loads(body)
        self.assertEqual(status, 200)
        self.assertEqual(self._argv(), ["--all", "--upgrade", "--json", "--yes", "--dry-run"])
        self.assertTrue(data["ok"])
        self.assertEqual([i["target"] for i in data["items"]], ["root@a.test"])
        self.assertEqual(data["summary"]["planned"], 1)
        self.assertIn("progress line", data["log"])

    def test_upgrade_is_not_a_dry_run(self):
        handlers.api_rotate_upgrade(None)
        self.assertEqual(self._argv(), ["--all", "--upgrade", "--json", "--yes"])

    def test_missing_summary_is_an_error(self):
        self._write("#!/bin/sh\necho boom >&2\nexit 1\n")
        status, _ctype, body, _headers = handlers.api_rotate_plan(None)
        self.assertEqual(status, 500)
        self.assertFalse(json.loads(body)["ok"])


if __name__ == "__main__":
    unittest.main()
