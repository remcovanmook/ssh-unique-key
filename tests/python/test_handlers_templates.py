"""Template handlers: create, key generation and removal all go through
ssh-template --json; the web server makes no keys and deletes no files."""
import json
import os
import stat
import tempfile
import unittest

import _path  # noqa: F401
from ssh_ui import handlers, subprocess_runner

# A stand-in for ssh-template: logs each argv, then succeeds unless the
# subcommand is named in the FAIL file. `create` makes the folder, as the
# real one does.
FAKE = """#!/bin/sh
here=$(dirname "$0")
echo "$@" >> "$here/argv"
for a in "$@"; do case "$a" in --*) ;; *) sub="$a"; break ;; esac; done
if [ -f "$here/FAIL" ] && grep -qx "$sub" "$here/FAIL"; then
    printf 'working...\\n\\033[0;31m[ERROR]\\033[0m %s went wrong\\n' "$sub" >&2
    exit 1
fi
case "$sub" in
    create) mkdir -p "$TEMPLATE_DIR_FOR_TEST/$3"; echo '{"ok":true,"action":"template-create","name":"x"}' ;;
    generate-keys) echo '{"ok":true,"action":"template-genkeys","name":"x","keys":"ed25519 ecdsa-384 rsa-4096"}' ;;
    remove) echo '{"ok":true,"action":"template-delete","name":"x"}' ;;
esac
"""


class Req:
    def __init__(self, form=None, params=None):
        self.form = form or {}
        self.params = params or {}


class TemplateHandlersTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.bin = os.path.join(self.tmp.name, "bin")
        self.tdir = os.path.join(self.tmp.name, "templates")
        os.makedirs(self.bin)
        os.makedirs(self.tdir)
        path = os.path.join(self.bin, "ssh-template")
        with open(path, "w") as f:
            f.write(FAKE)
        os.chmod(path, os.stat(path).st_mode | stat.S_IEXEC)
        os.environ["TEMPLATE_DIR_FOR_TEST"] = self.tdir
        self._saved = (subprocess_runner.BIN_DIR, handlers.TEMPLATE_DIR)
        subprocess_runner.BIN_DIR = self.bin
        handlers.TEMPLATE_DIR = self.tdir

    def tearDown(self):
        subprocess_runner.BIN_DIR, handlers.TEMPLATE_DIR = self._saved
        os.environ.pop("TEMPLATE_DIR_FOR_TEST", None)
        self.tmp.cleanup()

    def _fail(self, *subs):
        with open(os.path.join(self.bin, "FAIL"), "w") as f:
            f.write("\n".join(subs) + "\n")

    def _calls(self):
        path = os.path.join(self.bin, "argv")
        if not os.path.exists(path):
            return []
        with open(path) as f:
            return [line.split() for line in f.read().splitlines()]

    def _post(self, **form):
        status, _c, body, _h = handlers.api_templates_post(Req(form=form))
        return status, json.loads(body)

    def _delete(self, name):
        status, _c, body, _h = handlers.api_template_delete(Req(params={"name": name}))
        return status, json.loads(body)

    def test_standard_template_gets_its_keys_from_ssh_template(self):
        status, data = self._post(name="fleet", type="standard")
        self.assertEqual(status, 200)
        self.assertEqual(self._calls(), [["--json", "create", "fleet"],
                                         ["--json", "generate-keys", "fleet"]])
        self.assertEqual(data["keys"], "ed25519 ecdsa-384 rsa-4096")

    def test_hardware_and_opk_templates_are_only_created(self):
        for t in ("sk", "opk"):
            status, _data = self._post(name=f"t{t}", type=t)
            self.assertEqual(status, 200)
        self.assertEqual(self._calls(), [["--json", "create", "tsk"], ["--json", "create", "topk"]])

    def test_failed_key_generation_removes_the_empty_template(self):
        self._fail("generate-keys")
        status, data = self._post(name="fleet", type="standard")
        self.assertEqual(status, 500)
        self.assertEqual(self._calls()[-1], ["--json", "--yes", "remove", "fleet"])
        # The message is the last stderr line, without colour codes.
        self.assertEqual(data["error"], "[ERROR] generate-keys went wrong")
        self.assertNotIn("\x1b", data["log"])

    def test_failed_create_is_reported(self):
        self._fail("create")
        status, data = self._post(name="fleet", type="standard")
        self.assertEqual(status, 500)
        self.assertEqual(len(self._calls()), 1)
        self.assertIn("create went wrong", data["error"])

    def test_refused_before_running_anything(self):
        os.makedirs(os.path.join(self.tdir, "exists"))
        cases = ({"name": "exists", "type": "standard"}, {"name": "../x", "type": "standard"},
                 {"name": "-x", "type": "standard"}, {"name": "ok", "type": "bogus"})
        for form in cases:
            status, _data = self._post(**form)
            self.assertEqual(status, 400, form)
        self.assertEqual(self._calls(), [])

    def test_delete_goes_through_ssh_template(self):
        os.makedirs(os.path.join(self.tdir, "fleet"))
        status, _data = self._delete("fleet")
        self.assertEqual(status, 200)
        self.assertEqual(self._calls(), [["--json", "--yes", "remove", "fleet"]])
        self.assertTrue(os.path.isdir(os.path.join(self.tdir, "fleet")),
                        "the web server removed the folder itself")

    def test_delete_refusal_is_shown(self):
        os.makedirs(os.path.join(self.tdir, "fleet"))
        self._fail("remove")
        status, data = self._delete("fleet")
        self.assertEqual(status, 409)
        self.assertEqual(data["error"], "[ERROR] remove went wrong")

    def test_delete_unknown_or_bad_name(self):
        self.assertEqual(self._delete("nothere")[0], 404)
        self.assertEqual(self._delete("../x")[0], 400)
        self.assertEqual(self._calls(), [])


if __name__ == "__main__":
    unittest.main()
