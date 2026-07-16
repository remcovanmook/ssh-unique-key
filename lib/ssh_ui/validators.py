"""Input validation for every value that crosses a trust boundary.

Each function takes a string and returns it unchanged on success, or raises
ValueError on failure. No silent transformation — callers never receive a
"cleaned up" value (ARCHITECTURE.md §8, attack-surface inventory).

Phase 2 pairs this module with bin/_validators.inc.sh and a shared golden
corpus; keep function names and semantics in sync with that plan.
"""
import re

_PATTERNS = {
    "user_host": re.compile(r"^[a-zA-Z0-9._-]+@[a-zA-Z0-9.-]+$"),
    "user": re.compile(r"^[a-zA-Z0-9._-]+$"),
    "hostname": re.compile(r"^[a-zA-Z0-9.-]+$"),
    "template_name": re.compile(r"^[a-zA-Z0-9_-]+$"),
    "key_comment": re.compile(r"^[a-zA-Z0-9 ._@-]+$"),
    "uuid": re.compile(r"^[a-f0-9]{64}$"),
    "term_id": re.compile(r"^[a-zA-Z0-9_-]+$"),
}

_KEY_TYPES = ("ed25519", "ecdsa", "rsa", "ed25519_sk")


def _check(value, kind, max_len):
    if not isinstance(value, str) or not value:
        raise ValueError(f"{kind}: empty or not a string")
    if len(value) > max_len:
        raise ValueError(f"{kind}: longer than {max_len} characters")
    if not _PATTERNS[kind].fullmatch(value):
        raise ValueError(f"{kind}: invalid characters")
    return value


def validate_user_host(value):
    return _check(value, "user_host", 320)


def validate_user(value):
    return _check(value, "user", 64)


def validate_hostname(value):
    return _check(value, "hostname", 255)


def validate_template_name(value):
    return _check(value, "template_name", 64)


def validate_key_comment(value):
    return _check(value, "key_comment", 128)


def validate_uuid(value):
    return _check(value, "uuid", 64)


def validate_term_id(value):
    return _check(value, "term_id", 64)


def validate_key_type(value):
    if value not in _KEY_TYPES:
        raise ValueError(f"key_type: must be one of {_KEY_TYPES}")
    return value
