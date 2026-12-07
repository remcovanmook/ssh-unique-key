"""Input validation for every value that crosses a trust boundary.

Each function takes a string and returns it unchanged on success, or raises
ValueError on failure. No silent transformation — callers never receive a
"cleaned up" value (ARCHITECTURE.md §8, attack-surface inventory).

Twin of bin/_validators.inc.sh: the same function set with the same
semantics, both tested against one shared list of inputs
(tests/validators/corpus.tsv).

Identifiers: non-empty, length-bounded, a fixed ASCII character class, no
leading "-", never "." or "..". Free text (notice_text): see below. Lengths
are in characters for the ASCII-only kinds (the same as bytes) and in UTF-8
bytes for notice_text, matching the bash module.
"""
import re

_PATTERNS = {
    "user_host": re.compile(r"[a-zA-Z0-9._-]+@[a-zA-Z0-9.-]+"),
    "user": re.compile(r"[a-zA-Z0-9._-]+"),
    "hostname": re.compile(r"[a-zA-Z0-9.-]+"),
    "template_name": re.compile(r"[a-zA-Z0-9_-]+"),
    "key_comment": re.compile(r"[a-zA-Z0-9 ._@-]+"),
    "uuid": re.compile(r"[a-f0-9]{64}"),
    "term_id": re.compile(r"[a-zA-Z0-9_-]+"),
    "issuer_url": re.compile(r"https://[a-zA-Z0-9.-]+(:[0-9]{1,5})?(/[a-zA-Z0-9._~/-]*)?"),
}

_KEY_TYPES = ("ed25519", "ecdsa", "rsa", "ed25519_sk")

# Bidirectional controls: they make a line display differently from what it
# contains.
_BIDI = set(range(0x202A, 0x202F)) | set(range(0x2066, 0x206A))


def _check(value, kind, max_len):
    if not isinstance(value, str) or not value:
        raise ValueError(f"{kind}: empty or not a string")
    if len(value) > max_len:
        raise ValueError(f"{kind}: longer than {max_len} characters")
    if value.startswith("-"):
        # Never parseable as an option by ssh/ssh-keygen.
        raise ValueError(f"{kind}: must not start with '-'")
    if value in (".", ".."):
        # Never a directory reference when used as a path component.
        raise ValueError(f"{kind}: reserved name")
    if not value.isascii() or not _PATTERNS[kind].fullmatch(value):
        raise ValueError(f"{kind}: invalid characters")
    return value


def validate_user_host(value):
    _check(value, "user_host", 320)
    user, _, host = value.partition("@")
    validate_user(user)
    validate_hostname(host)
    return value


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


def validate_issuer_url(value):
    return _check(value, "issuer_url", 255)


def validate_key_type(value):
    if value not in _KEY_TYPES:
        raise ValueError(f"key_type: must be one of {_KEY_TYPES}")
    return value


def validate_notice_text(value):
    """One line of printable text, at most 300 bytes of valid UTF-8."""
    if not isinstance(value, str) or not value:
        raise ValueError("notice_text: empty or not a string")
    try:
        encoded = value.encode("utf-8")      # fails on lone surrogates
    except UnicodeEncodeError:
        raise ValueError("notice_text: not valid UTF-8") from None
    if len(encoded) > 300:
        raise ValueError("notice_text: longer than 300 bytes")
    for ch in value:
        o = ord(ch)
        if o < 0x20 or o == 0x7F or 0x80 <= o <= 0x9F or o in _BIDI:
            raise ValueError("notice_text: control characters are not allowed")
    return value
