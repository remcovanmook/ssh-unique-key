"""Phase 4 task 5: every WebSocket message is checked in full at entry."""
import json
import os
import unittest

import _path  # noqa: F401
from ssh_ui import BIN_DIR, terminal
from test_web_hardening import FakeSocket


def parse(obj):
    return terminal.parse_message(json.dumps(obj))


def refused(test, obj, fragment=""):
    with test.assertRaises(ValueError) as cm:
        parse(obj) if not isinstance(obj, str) else terminal.parse_message(obj)
    test.assertIn(fragment, str(cm.exception))


# What the UI sends (lib/ui/app.js), field for field.
CREATE_FORM = {"user_host": "alice@example.com", "template": "none",
               "key_comment": "", "legacy": False}


class AcceptedTest(unittest.TestCase):
    def test_the_ui_create_form(self):
        kind, argv = parse({"op": "spawn", "cmd": "create", "args": CREATE_FORM})
        self.assertEqual(kind, "spawn")
        self.assertEqual(argv, [os.path.join(BIN_DIR, "ssh-new"), "alice@example.com"])

    def test_create_with_every_option(self):
        args = dict(CREATE_FORM, template="work", key_comment="laptop key", legacy=True)
        _, argv = parse({"op": "spawn", "cmd": "create", "args": args})
        self.assertEqual(argv[1:], ["--legacy", "--template", "work",
                                    "--key-comment", "laptop key", "alice@example.com"])

    def test_create_with_only_the_required_field(self):
        _, argv = parse({"op": "spawn", "cmd": "create",
                         "args": {"user_host": "alice@example.com"}})
        self.assertEqual(argv[1:], ["alice@example.com"])

    def test_connect_and_template(self):
        self.assertEqual(parse({"op": "spawn", "cmd": "connect",
                                "args": {"user": "bob", "host": "h.example"}}),
                         ("spawn", ["ssh", "bob@h.example"]))
        _, argv = parse({"op": "spawn", "cmd": "template",
                         "args": {"action": "generate-sk", "name": "yubi"}})
        self.assertEqual(argv[1:], ["generate-sk", "yubi"])

    def test_input_and_resize(self):
        self.assertEqual(parse({"op": "input", "data": "ls\r"}), ("input", "ls\r"))
        self.assertEqual(parse({"op": "input", "data": ""}), ("input", ""))
        self.assertEqual(parse({"op": "resize", "cols": 80, "rows": 24}), ("resize", 80, 24))


class RefusedTest(unittest.TestCase):
    def test_not_an_object(self):
        for raw in ("[]", "1", '"spawn"', "null", "{"):
            with self.subTest(raw=raw):
                refused(self, raw)

    def test_unknown_or_missing_op(self):
        refused(self, {"op": "exec"}, "unknown op")
        refused(self, {"op": ["spawn"]}, "unknown op")
        refused(self, {}, "unknown op")

    def test_unexpected_fields(self):
        refused(self, {"op": "input", "data": "x", "cmd": "connect"}, "unexpected cmd")
        refused(self, {"op": "resize", "cols": 80, "rows": 24, "x": 0}, "unexpected x")
        refused(self, {"op": "spawn", "cmd": "connect", "args": {"user": "u", "host": "h", "port": "22"}},
                "unexpected port")
        refused(self, {"op": "spawn", "cmd": "create", "args": dict(CREATE_FORM, argv=["sh"])},
                "unexpected argv")

    def test_missing_fields(self):
        refused(self, {"op": "input"}, "missing data")
        refused(self, {"op": "resize", "cols": 80}, "missing rows")
        refused(self, {"op": "spawn", "cmd": "connect"}, "missing args")
        refused(self, {"op": "spawn", "cmd": "connect", "args": {"user": "u"}}, "missing host")
        refused(self, {"op": "spawn", "cmd": "create", "args": {"template": "none"}}, "missing user_host")

    def test_wrong_types(self):
        refused(self, {"op": "spawn", "cmd": "connect", "args": ["u", "h"]}, "not an object")
        refused(self, {"op": "spawn", "cmd": ["connect"], "args": {}}, "unknown cmd")
        refused(self, {"op": "input", "data": 1}, "not a string")
        refused(self, {"op": "spawn", "cmd": "create", "args": dict(CREATE_FORM, legacy="yes")}, "legacy")
        refused(self, {"op": "spawn", "cmd": "create", "args": dict(CREATE_FORM, legacy=1)}, "legacy")
        refused(self, {"op": "spawn", "cmd": "create", "args": dict(CREATE_FORM, template=None)}, "template")
        refused(self, {"op": "spawn", "cmd": "create", "args": dict(CREATE_FORM, key_comment=7)}, "key_comment")
        refused(self, {"op": "spawn", "cmd": "create", "args": dict(CREATE_FORM, user_host=None)}, "user_host")
        refused(self, {"op": "spawn", "cmd": "template", "args": {"action": None, "name": "t"}}, "action")

    def test_bad_values(self):
        refused(self, {"op": "spawn", "cmd": "create", "args": dict(CREATE_FORM, user_host="-oProxyCommand=x@h")})
        refused(self, {"op": "spawn", "cmd": "create", "args": dict(CREATE_FORM, template="../x")})
        refused(self, {"op": "spawn", "cmd": "template", "args": {"action": "remove", "name": "t"}}, "action")
        refused(self, {"op": "spawn", "cmd": "connect", "args": {"user": "u", "host": "h;id"}})

    def test_sizes(self):
        for cols in (0, -1, 1001, 70000, 80.0, True, "80", None):
            with self.subTest(cols=cols):
                refused(self, {"op": "resize", "cols": cols, "rows": 24}, "cols")
        refused(self, {"op": "resize", "cols": 80, "rows": 1001}, "rows")

    def test_lone_surrogate(self):
        refused(self, '{"op": "input", "data": "\\ud800"}', "UTF-8")


class SessionTest(unittest.TestCase):
    """A refused message gets an error and the session carries on."""

    def run_session(self, messages):
        sock = FakeSocket(messages + [json.dumps({"op": "exec"})])
        terminal.ws_session(sock, "messages-test")
        return sock

    def test_bad_messages_do_not_end_the_session(self):
        sock = self.run_session(["[]", '{"op": "spawn", "cmd": "connect", "args": []}',
                                 '{"op": "resize", "cols": 99999, "rows": 24}',
                                 '{"op": "input", "data": "\\udfff"}'])
        self.assertIsNone(sock.closed_with)
        self.assertEqual([m["op"] for m in sock.sent], ["error"] * 5)
        self.assertEqual(sock.sent[-1]["message"], "unknown op: 'exec'")

    def test_input_and_resize_need_a_pty(self):
        sock = self.run_session([json.dumps({"op": "input", "data": "x"}),
                                 json.dumps({"op": "resize", "cols": 80, "rows": 24})])
        self.assertEqual([m["message"] for m in sock.sent[:2]], ["no PTY attached"] * 2)


if __name__ == "__main__":
    unittest.main()
