"""Delete handlers: every delete goes through ssh-del --yes --json, with the
host pinned by --expect-host; nothing is removed by the web server itself."""
import json
import os
import stat
import tempfile
import unittest

import _path  # noqa: F401
from ssh_ui import handlers, subprocess_runner

UUID = "a" * 64
OTHER = "b" * 64

FAKE_DEL = """#!/bin/sh
echo "$@" > "$(dirname "$0")/argv"
echo "progress line" >&2
echo '{"ok":true,"action":"delete-user","target":"root@a.test","fingerprint":"SHA256:x","remote":"removed","remote_error":"","host_forgotten":false}'
"""


class Req:
    def __init__(self, **form):
        self.form = form


class DeleteHandlersTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        t = self.tmp.name
        self.bin = os.path.join(t, "bin")
        self.uuid_dir = os.path.join(t, "host-uuid")
        self.host_dir = os.path.join(t, "by-host")
        for d in (self.bin, self.host_dir, os.path.join(self.uuid_dir, UUID, "root"),
                  os.path.join(self.uuid_dir, OTHER)):
            os.makedirs(d)
        # Two names for UUID (b.test sorts after a.test), one for OTHER.
        for name, target in (("b.test", UUID), ("a.test", UUID), ("c.test", OTHER)):
            os.symlink(os.path.join(self.uuid_dir, target), os.path.join(self.host_dir, name))
        self._write(FAKE_DEL)
        self._saved = (subprocess_runner.BIN_DIR, handlers.HOST_DIR, handlers.UUID_DIR)
        subprocess_runner.BIN_DIR = self.bin
        handlers.HOST_DIR, handlers.UUID_DIR = self.host_dir, self.uuid_dir

    def tearDown(self):
        subprocess_runner.BIN_DIR, handlers.HOST_DIR, handlers.UUID_DIR = self._saved
        self.tmp.cleanup()

    def _write(self, text):
        path = os.path.join(self.bin, "ssh-del")
        with open(path, "w") as f:
            f.write(text)
        os.chmod(path, os.stat(path).st_mode | stat.S_IEXEC)

    def _argv(self):
        path = os.path.join(self.bin, "argv")
        if not os.path.exists(path):
            return None
        with open(path) as f:
            return f.read().split()

    def test_user_delete_goes_through_ssh_del(self):
        status, _c, body, _h = handlers.api_user_delete(Req(uuid=UUID, user="root"))
        data = json.loads(body)
        self.assertEqual(status, 200)
        self.assertEqual(self._argv(), ["--yes", "--json", "--expect-host", UUID, "root@a.test"])
        self.assertEqual(data["remote"], "removed")
        self.assertIn("progress line", data["log"])
        # The web server deleted nothing itself.
        self.assertTrue(os.path.isdir(os.path.join(self.uuid_dir, UUID, "root")))

    def test_user_delete_unknown_login(self):
        status, _c, _b, _h = handlers.api_user_delete(Req(uuid=UUID, user="nobody"))
        self.assertEqual(status, 404)
        self.assertIsNone(self._argv())

    def test_user_delete_host_without_name(self):
        os.makedirs(os.path.join(self.uuid_dir, "c" * 64, "root"))
        status, _c, _b, _h = handlers.api_user_delete(Req(uuid="c" * 64, user="root"))
        self.assertEqual(status, 409)
        self.assertIsNone(self._argv())

    def test_user_delete_bad_input(self):
        for form in ({"uuid": "../x", "user": "root"}, {"uuid": UUID, "user": "-oProxyCommand=x"}):
            status, _c, _b, _h = handlers.api_user_delete(Req(**form))
            self.assertEqual(status, 400)
        self.assertIsNone(self._argv())

    def test_name_delete_goes_through_ssh_del(self):
        status, _c, _b, _h = handlers.api_name_delete(Req(uuid=UUID, name="b.test"))
        self.assertEqual(status, 200)
        self.assertEqual(self._argv(), ["--yes", "--json", "--expect-host", UUID, "--name", "b.test"])
        self.assertTrue(os.path.islink(os.path.join(self.host_dir, "b.test")))

    def test_name_delete_refuses_a_name_of_another_host(self):
        status, _c, _b, _h = handlers.api_name_delete(Req(uuid=UUID, name="c.test"))
        self.assertEqual(status, 404)
        self.assertIsNone(self._argv())

    def test_name_delete_bad_input(self):
        for name in ("../a.test", "-x", "", "a test"):
            status, _c, _b, _h = handlers.api_name_delete(Req(uuid=UUID, name=name))
            self.assertEqual(status, 400, name)
        self.assertIsNone(self._argv())

    def test_ssh_del_failure_is_reported(self):
        self._write("#!/bin/sh\necho '[ERROR] last name of its host' >&2\nexit 1\n")
        status, _c, body, _h = handlers.api_name_delete(Req(uuid=UUID, name="a.test"))
        data = json.loads(body)
        self.assertEqual(status, 500)
        self.assertFalse(data["ok"])
        self.assertIn("last name", data["error"])


if __name__ == "__main__":
    unittest.main()
