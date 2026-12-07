#!/bin/bash
# Input validators for the bash CLI — the twin of lib/ssh_ui/validators.py.
#
# Every value that crosses a trust boundary (CLI args, interactive answers,
# names read back from the store) goes through one of these. Both modules
# implement the same function set with the same semantics, and both are
# tested against one shared list of inputs (tests/validators/corpus.tsv).
#
# Identifiers (user, hostname, template name, ...): non-empty, length-bounded,
# a fixed ASCII character class, no leading "-" (never parseable as an option
# by ssh/ssh-keygen), never "." or ".." (always a plain path component).
# Free text (notice_text): one line of printable text, see below.
#
#   is_valid_<kind> VALUE   -> exit status only (0 valid, 1 invalid)
#   validate_<kind> VALUE   -> prints VALUE unchanged, or err()s
#
# No silent transformation: callers never receive a "cleaned up" value.
# Lengths are in bytes; for the ASCII-only kinds that is the same as
# characters, and notice_text is defined in UTF-8 bytes in both languages.

if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
    echo "Error: This is an include file and should not be executed directly." >&2
    exit 1
fi

# Never change the locale inside the shell (no `local LC_ALL=C`): restoring it
# on return makes bash call setlocale, which on macOS (Homebrew bash with
# libintl) enters CoreFoundation, and CoreFoundation crashes in a process that
# was forked without exec, as every ( … ) and $( … ) is. Instead the patterns
# below name their characters one by one (a list matches the same bytes in
# every locale, unlike a range such as a-z), and byte-level checks run in a
# separate C-locale process.
_SSHK_ALNUM='abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789'
_SSHK_DIGIT='0123456789'

# _sshk_valid VALUE MAX_LEN ERE — ERE must accept ASCII only, so that once it
# matched, the length in characters is the length in bytes.
_sshk_valid() {
    local value="$1" max="$2" re="$3"
    [ -n "$value" ] || return 1
    [[ "$value" =~ $re ]] || return 1
    [ "${#value}" -le "$max" ] || return 1
    [ "${value:0:1}" != "-" ] || return 1
    [ "$value" != "." ] && [ "$value" != ".." ] || return 1
    return 0
}

is_valid_user()          { _sshk_valid "$1" 64  "^[${_SSHK_ALNUM}._-]+\$"; }
is_valid_hostname()      { _sshk_valid "$1" 255 "^[${_SSHK_ALNUM}.-]+\$"; }
is_valid_user_host() {
    _sshk_valid "$1" 320 "^[${_SSHK_ALNUM}._-]+@[${_SSHK_ALNUM}.-]+\$" &&
        is_valid_user "${1%@*}" && is_valid_hostname "${1#*@}"
}
is_valid_uuid()          { _sshk_valid "$1" 64  "^[abcdef${_SSHK_DIGIT}]{64}\$"; }
is_valid_template_name() { _sshk_valid "$1" 64  "^[${_SSHK_ALNUM}_-]+\$"; }
is_valid_key_comment()   { _sshk_valid "$1" 128 "^[${_SSHK_ALNUM} ._@-]+\$"; }
is_valid_term_id()       { _sshk_valid "$1" 64  "^[${_SSHK_ALNUM}_-]+\$"; }
is_valid_days()          { _sshk_valid "$1" 5   "^[${_SSHK_DIGIT}]+\$"; }
is_valid_key_type() {
    case "$1" in ed25519|ecdsa|rsa|ed25519_sk) return 0 ;; esac
    return 1
}
# An OpenID Connect issuer for opkssh: https, a host, an optional port and an
# optional plain path. Nothing that a shell or opkssh could read as syntax.
is_valid_issuer_url() {
    _sshk_valid "$1" 255 "^https://[${_SSHK_ALNUM}.-]+(:[${_SSHK_DIGIT}]{1,5})?(/[${_SSHK_ALNUM}._~/-]*)?\$"
}

# notice_text: one line shown before connecting (ssh-new --comment). Any
# printable text, including non-ASCII, up to 300 bytes of valid UTF-8.
# Refused: control characters (C0, DEL, C1) and the bidirectional controls
# U+202A–U+202E and U+2066–U+2069, which can make a line display differently
# from what it contains. Unlike identifiers, a leading "-" is fine: the text
# is only ever written to a file.
_SSHK_NOTICE_BAD=$'[\x01-\x09\x0b-\x1f\x7f]|\xc2[\x80-\x9f]|\xe2\x80[\xaa-\xae]|\xe2\x81[\xa6-\xa9]'
is_valid_notice_text() {
    local v="$1" n
    [ -n "$v" ] || return 1
    case "$v" in *$'\n'*) return 1 ;; esac          # grep reads lines: check newlines here
    n=$(printf '%s' "$v" | wc -c) || return 1
    [ "$((n))" -le 300 ] || return 1
    printf '%s' "$v" | iconv -f UTF-8 -t UTF-8 >/dev/null 2>&1 || return 1
    # The rest are byte patterns: matched by grep in the C locale. 1 = no
    # match; 0 (a match) and 2 (an error) both refuse.
    printf '%s' "$v" | LC_ALL=C grep -qE -- "$_SSHK_NOTICE_BAD"
    [ "$?" -eq 1 ]
}

_sshk_validate() {
    local kind="$1" value="$2"
    if "is_valid_$kind" "$value"; then
        printf '%s\n' "$value"
    else
        err "Invalid $kind."
    fi
}

validate_user()          { _sshk_validate user "$1"; }
validate_hostname()      { _sshk_validate hostname "$1"; }
validate_user_host()     { _sshk_validate user_host "$1"; }
validate_uuid()          { _sshk_validate uuid "$1"; }
validate_template_name() { _sshk_validate template_name "$1"; }
validate_key_comment()   { _sshk_validate key_comment "$1"; }
validate_key_type()      { _sshk_validate key_type "$1"; }
validate_issuer_url()    { _sshk_validate issuer_url "$1"; }
validate_notice_text()   { _sshk_validate notice_text "$1"; }
