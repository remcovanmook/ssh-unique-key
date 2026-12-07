"""Validator accept/reject cases. Phase 2 replaces the inline table with the
shared golden corpus (tests/validators/inputs.tsv) exercised from bash too."""
import unittest

import _path  # noqa: F401
from ssh_ui import validators as v


CASES = [
    # (function, input, should_accept)
    (v.validate_user_host, "root@192.168.1.10", True),
    (v.validate_user_host, "deploy-bot@host.example.com", True),
    (v.validate_user_host, "roothost", False),
    (v.validate_user_host, "a@b@c", False),
    (v.validate_user_host, "root@host; rm -rf /", False),
    (v.validate_user_host, "root@host$(id)", False),
    (v.validate_user_host, "", False),
    (v.validate_user_host, "-oProxyCommand=x@host", False),
    (v.validate_user_host, "root@-host", False),
    (v.validate_user_host, "..@host", False),
    (v.validate_user_host, "root@..", False),
    (v.validate_user, "remco", True),
    (v.validate_user, "_svc.account", True),
    (v.validate_user, "-l", False),
    (v.validate_user, "..", False),
    (v.validate_hostname, "-4", False),
    (v.validate_hostname, "..", False),
    (v.validate_user, "../../../etc", False),
    (v.validate_user, "user name", False),
    (v.validate_hostname, "server.example.com", True),
    (v.validate_hostname, "10.0.0.1", True),
    (v.validate_hostname, "host:22", False),
    (v.validate_hostname, "host`id`", False),
    (v.validate_hostname, "a" * 256, False),
    (v.validate_template_name, "work_yubikey-2", True),
    (v.validate_template_name, "../escape", False),
    (v.validate_template_name, "a" * 65, False),
    (v.validate_key_comment, "user@host 2026", True),
    (v.validate_key_comment, "no'quotes", False),
    (v.validate_key_comment, "x" * 129, False),
    (v.validate_uuid, "a" * 64, True),
    (v.validate_uuid, "A" * 64, False),
    (v.validate_uuid, "a" * 63, False),
    (v.validate_term_id, "abc123_-", True),
    (v.validate_term_id, "abc/123", False),
    (v.validate_key_type, "ed25519", True),
    (v.validate_key_type, "dsa", False),
]


class ValidatorTest(unittest.TestCase):
    def test_table(self):
        for func, value, should_accept in CASES:
            with self.subTest(func=func.__name__, value=value[:40]):
                if should_accept:
                    self.assertEqual(func(value), value)
                else:
                    with self.assertRaises(ValueError):
                        func(value)

    def test_no_silent_transformation(self):
        self.assertEqual(v.validate_user_host("a@b"), "a@b")

    def test_non_string_rejected(self):
        for bad in (None, 42, ["a@b"]):
            with self.assertRaises(ValueError):
                v.validate_user_host(bad)


if __name__ == "__main__":
    unittest.main()
