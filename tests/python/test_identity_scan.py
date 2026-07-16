"""identity_scan smoke test against a synthetic on-disk tree."""
import os
import tempfile
import unittest

import _path  # noqa: F401
from ssh_ui import identity_scan


UUID_A = "a" * 64


class IdentityScanTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        base = self.tmp.name
        self.uuid_dir = os.path.join(base, "host-uuid")
        self.host_dir = os.path.join(base, "by-host")
        self.tmpl_dir = os.path.join(base, "templates")

        host_a = os.path.join(self.uuid_dir, UUID_A)
        user_dir = os.path.join(host_a, "remco")
        os.makedirs(user_dir)
        with open(os.path.join(host_a, "known_host_keys"), "w") as f:
            f.write("myhost ssh-ed25519 AAAAKEY1\nmyhost ssh-rsa AAAAKEY2\n")
        with open(os.path.join(user_dir, "identity.pub"), "w") as f:
            f.write("ssh-ed25519 AAAAPUB remco@myhost\n")

        os.makedirs(self.host_dir)
        os.symlink(os.path.join("..", "host-uuid", UUID_A),
                   os.path.join(self.host_dir, "myhost"))

        tmpl = os.path.join(self.tmpl_dir, "work")
        os.makedirs(tmpl)
        with open(os.path.join(tmpl, "id_ed25519.pub"), "w") as f:
            f.write("ssh-ed25519 AAAATPL template:work\n")

        self._saved = (identity_scan.UUID_DIR, identity_scan.HOST_DIR,
                       identity_scan.TEMPLATE_DIR)
        identity_scan.UUID_DIR = self.uuid_dir
        identity_scan.HOST_DIR = self.host_dir
        identity_scan.TEMPLATE_DIR = self.tmpl_dir

    def tearDown(self):
        (identity_scan.UUID_DIR, identity_scan.HOST_DIR,
         identity_scan.TEMPLATE_DIR) = self._saved
        self.tmp.cleanup()

    def test_identities(self):
        result = identity_scan.get_identities()
        self.assertEqual(len(result), 1)
        ident = result[0]
        self.assertEqual(ident["uuid"], UUID_A)
        self.assertEqual(ident["aliases"], ["myhost"])
        self.assertEqual(len(ident["host_keys"]), 2)
        self.assertEqual(ident["host_keys"][0]["type"], "ed25519")
        self.assertEqual(len(ident["users"]), 1)
        user = ident["users"][0]
        self.assertEqual(user["name"], "remco")
        self.assertFalse(user["is_template"])
        self.assertEqual(user["ssh_keys"][0]["type"], "ed25519")

    def test_templates(self):
        result = identity_scan.get_templates_list()
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["name"], "work")
        self.assertEqual(result[0]["keys"], ["ed25519"])

    def test_template_symlink_detected(self):
        user_dir = os.path.join(self.uuid_dir, UUID_A, "svc")
        os.makedirs(user_dir)
        os.symlink("../../../templates/work/id_ed25519",
                   os.path.join(user_dir, "identity"))
        ident = identity_scan.get_identities()[0]
        svc = [u for u in ident["users"] if u["name"] == "svc"][0]
        self.assertTrue(svc["is_template"])
        self.assertEqual(svc["template_name"], "work")


if __name__ == "__main__":
    unittest.main()
