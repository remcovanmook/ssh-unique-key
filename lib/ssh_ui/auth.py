"""One-time URL token exchanged for an HTTP-only cookie; constant-time checks.

Model (ARCHITECTURE.md §8):
- AUTH_TOKEN is generated once per process start.
- The first request carrying ?token=<AUTH_TOKEN> gets a Set-Cookie
  (HttpOnly, SameSite=Strict) and a redirect to the same URL with the
  token stripped.
- Everything else is authenticated by that cookie, compared with
  hmac.compare_digest. There is no session store and no login route.
"""
import hmac
import secrets
from http import cookies
from urllib.parse import urlencode

AUTH_TOKEN = secrets.token_urlsafe(32)

COOKIE_NAME = "auth_token"


def _cookie_value(headers):
    raw = headers.get("Cookie")
    if not raw:
        return None
    jar = cookies.SimpleCookie()
    try:
        jar.load(raw)
    except cookies.CookieError:
        return None
    morsel = jar.get(COOKIE_NAME)
    return morsel.value if morsel else None


def verify_request(headers):
    """True iff the request's auth cookie matches AUTH_TOKEN (constant time)."""
    value = _cookie_value(headers)
    if value is None:
        return False
    return hmac.compare_digest(value, AUTH_TOKEN)


def token_matches(candidate):
    """Constant-time check of a URL-supplied token candidate."""
    if not isinstance(candidate, str):
        return False
    return hmac.compare_digest(candidate, AUTH_TOKEN)


def set_cookie_header():
    """Value for a Set-Cookie header establishing the auth cookie."""
    return f"{COOKIE_NAME}={AUTH_TOKEN}; HttpOnly; SameSite=Strict; Path=/"


def clear_cookie_header():
    return (
        f"{COOKIE_NAME}=; HttpOnly; SameSite=Strict; Path=/; "
        "Expires=Thu, 01 Jan 1970 00:00:00 GMT"
    )


def strip_token(path, query_params):
    """Rebuild a request path with the token query parameter removed."""
    params = {k: v for k, v in query_params.items() if k != "token"}
    flat = [(k, item) for k, v in params.items() for item in v]
    if flat:
        return f"{path}?{urlencode(flat)}"
    return path
