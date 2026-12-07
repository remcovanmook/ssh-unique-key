#!/bin/bash
# Input validators for the bash CLI — the twin of lib/ssh_ui/validators.py.
#
# Every value that crosses a trust boundary (CLI args, names read back from
# the filesystem store) goes through one of these. Semantics match the Python
# module exactly: non-empty, length-bounded, a fixed character class, no
# leading "-" (so a value can never be parsed as an option by ssh/ssh-keygen),
# and never "." or ".." (so a value is always a plain path component).
#
#   is_valid_<kind> VALUE   -> exit status only (0 valid, 1 invalid)
#   validate_<kind> VALUE   -> prints VALUE unchanged, or err()s
#
# No silent transformation: callers never receive a "cleaned up" value.
# REFACTOR.md Phase 2 extends this file and adds the shared golden corpus.

if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
    echo "Error: This is an include file and should not be executed directly." >&2
    exit 1
fi

# _sshk_valid VALUE MAX_LEN ERE
_sshk_valid() {
    local LC_ALL=C
    local value="$1" max="$2" re="$3"
    [ -n "$value" ] || return 1
    [ "${#value}" -le "$max" ] || return 1
    [ "${value:0:1}" != "-" ] || return 1
    [ "$value" != "." ] && [ "$value" != ".." ] || return 1
    [[ "$value" =~ $re ]] || return 1
    return 0
}

is_valid_user()      { _sshk_valid "$1" 64  '^[a-zA-Z0-9._-]+$'; }
is_valid_hostname()  { _sshk_valid "$1" 255 '^[a-zA-Z0-9.-]+$'; }
is_valid_user_host() {
    _sshk_valid "$1" 320 '^[a-zA-Z0-9._-]+@[a-zA-Z0-9.-]+$' &&
        is_valid_user "${1%@*}" && is_valid_hostname "${1#*@}"
}
is_valid_uuid()      { _sshk_valid "$1" 64  '^[a-f0-9]{64}$'; }
is_valid_key_comment() { _sshk_valid "$1" 128 '^[a-zA-Z0-9 ._@-]+$'; }
is_valid_days()      { _sshk_valid "$1" 5   '^[0-9]+$'; }

_sshk_validate() {
    local kind="$1" value="$2"
    if "is_valid_$kind" "$value"; then
        printf '%s\n' "$value"
    else
        err "Invalid $kind."
    fi
}

validate_user()        { _sshk_validate user "$1"; }
validate_hostname()    { _sshk_validate hostname "$1"; }
validate_user_host()   { _sshk_validate user_host "$1"; }
validate_uuid()        { _sshk_validate uuid "$1"; }
validate_key_comment() { _sshk_validate key_comment "$1"; }
