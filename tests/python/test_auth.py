"""Auth smoke tests: cookie verification, token exchange helpers."""
import unittest

import _path  # noqa: F401
from ssh_ui import auth


class Headers(dict):
    pass


class AuthTest(unittest.TestCase):
    def test_valid_cookie_accepted(self):
        headers = Headers(Cookie=f"auth_token={auth.AUTH_TOKEN}")
        self.assertTrue(auth.verify_request(headers))

    def test_wrong_cookie_rejected(self):
        headers = Headers(Cookie="auth_token=nope")
        self.assertFalse(auth.verify_request(headers))

    def test_missing_cookie_rejected(self):
        self.assertFalse(auth.verify_request(Headers()))

    def test_other_cookies_ignored(self):
        headers = Headers(Cookie="session=abc; theme=dark")
        self.assertFalse(auth.verify_request(headers))

    def test_token_matches(self):
        self.assertTrue(auth.token_matches(auth.AUTH_TOKEN))
        self.assertFalse(auth.token_matches("x"))
        self.assertFalse(auth.token_matches(None))

    def test_set_cookie_flags(self):
        header = auth.set_cookie_header()
        self.assertIn("HttpOnly", header)
        self.assertIn("SameSite=Strict", header)

    def test_strip_token(self):
        self.assertEqual(auth.strip_token("/", {"token": ["x"]}), "/")
        self.assertEqual(
            auth.strip_token("/", {"token": ["x"], "popout": ["true"]}),
            "/?popout=true",
        )


if __name__ == "__main__":
    unittest.main()
