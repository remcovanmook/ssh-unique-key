"""/api/history reads history.jsonl (schema 2): newest first, bad lines skipped."""
import json
import os
import tempfile
import unittest

import _path  # noqa: F401
from ssh_ui import handlers


class HistoryTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.log = os.path.join(self.tmp.name, "history.jsonl")
        self._saved = handlers.LOG_FILE
        handlers.LOG_FILE = self.log

    def tearDown(self):
        handlers.LOG_FILE = self._saved
        self.tmp.cleanup()

    def _entries(self):
        status, _ctype, body, _headers = handlers.api_history(None)
        self.assertEqual(status, 200)
        return json.loads(body)

    def test_reads_jsonl_newest_first(self):
        with open(self.log, "w") as f:
            f.write(json.dumps({"ts": "1", "user": "u", "action": "gen-key",
                                "target": "root@a.test", "details": "a | b"}) + "\n")
            f.write("not json\n")
            f.write("[1, 2]\n")
            f.write(json.dumps({"ts": "2", "user": "u", "action": "delete-user",
                                "target": "root@a.test", "details": "x", "extra": 1}) + "\n")
        entries = self._entries()
        self.assertEqual([e["ts"] for e in entries], ["2", "1"])
        self.assertEqual(entries[1]["details"], "a | b")
        self.assertEqual(set(entries[0]), {"ts", "user", "action", "target", "details"})

    def test_no_log(self):
        self.assertEqual(self._entries(), [])


if __name__ == "__main__":
    unittest.main()
