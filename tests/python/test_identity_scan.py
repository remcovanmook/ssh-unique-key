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
        svc = next(u for u in ident["users"] if u["name"] == "svc")
        self.assertTrue(svc["is_template"])
        self.assertEqual(svc["template_name"], "work")


class KeyStrengthTest(unittest.TestCase):
    """The ladder matches key_info in bin/_ssh-unique-key.inc.sh, on real keys."""

    def _key(self, *args):
        import subprocess
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "k")
            subprocess.run(["ssh-keygen", "-q", "-N", "", "-f", path, *args], check=True)
            with open(path + ".pub") as f:
                ktype, blob = f.read().split()[:2]
        return identity_scan.key_strength(ktype, blob)

    def test_ladder(self):
        self.assertEqual(self._key("-t", "ed25519"), (40, "strong"))
        # OpenSSH's order: P-384 above Ed25519, P-256 and P-521 below it.
        self.assertEqual(self._key("-t", "ecdsa", "-b", "384"), (45, "strong"))
        self.assertEqual(self._key("-t", "ecdsa", "-b", "256"), (30, "strong"))
        self.assertEqual(self._key("-t", "ecdsa", "-b", "521"), (28, "strong"))
        self.assertEqual(self._key("-t", "rsa", "-b", "3072"), (20, "strong"))
        self.assertEqual(self._key("-t", "rsa", "-b", "2048"), (10, "weak"))

    def test_post_quantum_hybrid(self):
        import subprocess
        q = subprocess.run(["ssh", "-Q", "key"], check=False, capture_output=True, text=True).stdout.split()
        if "ssh-mldsa44-ed25519" not in q:
            self.skipTest("this OpenSSH has no ssh-mldsa44-ed25519")
        self.assertEqual(self._key("-t", "mldsa44-ed25519"), (50, "post-quantum"))

    def test_unreadable_rsa_blob_is_weak_not_an_error(self):
        self.assertEqual(identity_scan.key_strength("ssh-rsa", "!!notbase64"), (10, "weak"))
        self.assertEqual(identity_scan.key_strength("ssh-rsa", ""), (10, "weak"))
        self.assertEqual(identity_scan.key_strength("ssh-rsa", "AAAA"), (10, "weak"))

    def test_other_types(self):
        self.assertEqual(identity_scan.key_strength("ssh-dss", "x"), (0, "weak"))
        self.assertEqual(identity_scan.key_strength("sk-ssh-ed25519@openssh.com"), (-1, "hardware"))
        self.assertEqual(identity_scan.key_strength("ssh-foo"), (-1, "unknown"))


if __name__ == "__main__":
    unittest.main()
