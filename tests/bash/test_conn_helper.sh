#!/bin/bash
# ssh-unique-key-conn, called directly with the arguments ssh would pass.
# No network. Covers the decisions the helper makes and, above all, the
# inputs it must refuse: its stdout becomes a trusted known_hosts line.
set -u
REPO_ROOT=${REPO_ROOT:-$(cd "$(dirname "$0")/../.." && pwd)}
REAL_HOME="$HOME"
SANDBOX=$(mktemp -d /tmp/sshuk-h.XXXXXX)     # short: unix-socket paths are limited
trap 'rm -rf "$SANDBOX"' EXIT

rc=0
CASE=""
fail() { echo "  FAIL [$CASE] $*" >&2; rc=1; }
check() { local what="$1"; shift; "$@" >/dev/null 2>&1 || fail "$what"; }
refute() { local what="$1"; shift; if "$@" >/dev/null 2>&1; then fail "$what"; fi; }

C1=0123456789abcdef0123456789abcdef01234567
N=0
new_case() {
    CASE="$1"; N=$((N + 1))
    export HOME="$SANDBOX/$N"
    mkdir -p "$HOME/.ssh"
    K="$HOME/.ssh/unique_keys"
    "$REPO_ROOT/install.sh" >/dev/null 2>&1 || fail "install failed"
    HELPER="$K/bin/ssh-unique-key-conn"
    unset SSH_AUTH_SOCK
}
# Set by add_host through eval.
DIR_a="" KEY_a="" KEY_b=""
# add_host LETTER NAME... — a provisioned host with one ed25519 host key.
add_host() {
    local l="$1"; shift
    local dir name
    dir="$K/host-uuid/$(printf '%064d' 0 | tr 0 "$l")"
    mkdir -p "$dir/root"
    ssh-keygen -q -t ed25519 -N "" -f "$dir/root/identity"
    ssh-keygen -q -t ed25519 -N "" -f "$SANDBOX/$N/hostkey_$l"
    echo "x $(awk '{print $1" "$2}' "$SANDBOX/$N/hostkey_$l.pub")" > "$dir/known_host_keys"
    for name in "$@"; do ln -s "$dir" "$K/by-host/$name"; done
    ( source "$K/bin/_ssh-unique-key.inc.sh"; index_host_keys "$dir" )
    eval "DIR_$l=\$dir"
    eval "KEY_$l=\$(awk '{print \$2}' \"\$SANDBOX/\$N/hostkey_$l.pub\")"
}
known() { OUT=$("$HELPER" known "$@" 2>&1); STATUS=$?; }
# shellcheck disable=SC2329  # called through check/refute
points_to() { [ "$(cd "$1" 2>/dev/null && pwd -P)" = "$(cd "$2" && pwd -P)" ]; }
make_socket() { python3 -c 'import socket,sys; s=socket.socket(socket.AF_UNIX); s.bind(sys.argv[1])' "$1"; }

# ---------------------------------------------------------------------------
new_case "a stored key under a new name: its own key in slot 1, nothing else"
add_host a alpha.test
known HOSTNAME "$KEY_a" ssh-ed25519 "[beta.test]:2222" beta.test "$C1" root
check "exit 0" [ "$STATUS" -eq 0 ]
check "prints exactly one known_hosts line" [ "$OUT" = "[beta.test]:2222 ssh-ed25519 $KEY_a" ]
check "slot 1 is the host's key for that user" [ "$K/conn/$C1/1" -ef "$DIR_a/root/identity" ]
check "with its public half" [ "$K/conn/$C1/1.pub" -ef "$DIR_a/root/identity.pub" ]
refute "a second slot" [ -e "$K/conn/$C1/2" ]
refute "agent made reachable" [ -e "$K/conn/$C1.a" ]
check "name registered for next time" points_to "$K/by-host/beta.test" "$DIR_a"
check "registration recorded in history" grep -qF '"action":"link-name","target":"beta.test"' "$K/history.jsonl"
known HOSTNAME "$KEY_a" ssh-ed25519 gamma.test gamma.test "$C1" nosuchuser
check "a user without a key on the host gets no slot" [ -z "$(ls "$K/conn/$C1" 2>/dev/null)" ]
known HOSTNAME "$KEY_a" ssh-ed25519 delta.test delta.test "$C1" "../x"
check "a hostile user name gets no slot" [ -z "$(ls "$K/conn/$C1" 2>/dev/null)" ]
check "but the key is still vouched for" [ "$OUT" = "delta.test ssh-ed25519 $KEY_a" ]

new_case "an ordinary host gets exactly ssh's default keys that exist"
add_host a alpha.test
ssh-keygen -q -t ed25519 -N "" -f "$HOME/.ssh/id_ed25519"
ssh-keygen -q -t ed25519 -N "" -f "$SANDBOX/$N/other"
known HOSTNAME "$(awk '{print $2}' "$SANDBOX/$N/other.pub")" ssh-ed25519 plain.test plain.test "$C1" root
check "prints nothing (no vouching)" [ -z "$OUT" ]
check "slot 1 is the default key" [ "$(readlink "$K/conn/$C1/1")" = "$HOME/.ssh/id_ed25519" ]
refute "a slot for a default key that does not exist" [ -e "$K/conn/$C1/2" ]
refute "name registered" [ -e "$K/by-host/plain.test" ]
refute "agent link without an agent" [ -e "$K/conn/$C1.a" ]

new_case "an ordinary host gets the user's own IdentityFile lines, not the defaults"
add_host a alpha.test
ssh-keygen -q -t ed25519 -N "" -f "$HOME/.ssh/id_ed25519"
mkdir -p "$HOME/.ssh/keys"; ssh-keygen -q -t ed25519 -N "" -f "$HOME/.ssh/keys/root@plain.test"
printf '\nHost *\n    IdentityFile ~/.ssh/keys/%%r@%%h\n    IdentityFile ~/.ssh/keys/%%C\n' >> "$HOME/.ssh/config"
ssh-keygen -q -t ed25519 -N "" -f "$SANDBOX/$N/other"
known HOSTNAME "$(awk '{print $2}' "$SANDBOX/$N/other.pub")" ssh-ed25519 plain.test plain.test "$C1" root
check "slot 1 is the per-host key, tokens expanded" [ "$(readlink "$K/conn/$C1/1")" = "$HOME/.ssh/keys/root@plain.test" ]
refute "the default key is offered too" grep -q "id_ed25519" <<<"$(ls -l "$K/conn/$C1")"
refute "a slot for a path it cannot expand" [ -e "$K/conn/$C1/2" ]

new_case "a hand-made entry's key comes first"
add_host a alpha.test
ssh-keygen -q -t ed25519 -N "" -f "$HOME/.ssh/id_ed25519"
mkdir -p "$K/by-host/hand.test/admin"; ssh-keygen -q -t ed25519 -N "" -f "$K/by-host/hand.test/admin/identity"
ssh-keygen -q -t ed25519 -N "" -f "$SANDBOX/$N/other"
known HOSTNAME "$(awk '{print $2}' "$SANDBOX/$N/other.pub")" ssh-ed25519 hand.test hand.test "$C1" admin
check "slot 1 is the hand-made key" [ "$(readlink "$K/conn/$C1/1")" = "$K/by-host/hand.test/admin/identity" ]
check "slot 2 is the default key" [ "$(readlink "$K/conn/$C1/2")" = "$HOME/.ssh/id_ed25519" ]

new_case "a name registered to another host is never satisfied by a stored key"
add_host a alpha.test
add_host b beta.test
ssh-keygen -q -t ed25519 -N "" -f "$HOME/.ssh/id_ed25519"
known HOSTNAME "$KEY_b" ssh-ed25519 alpha.test alpha.test "$C1" root
check "prints nothing" [ -z "$OUT" ]
refute "any slot" [ -e "$K/conn/$C1" ]
check "registration unchanged" points_to "$K/by-host/alpha.test" "$DIR_a"

new_case "a registered name answering with an unknown key gets nothing"
add_host a alpha.test
ssh-keygen -q -t ed25519 -N "" -f "$HOME/.ssh/id_ed25519"
ssh-keygen -q -t ed25519 -N "" -f "$SANDBOX/$N/other"
known HOSTNAME "$(awk '{print $2}' "$SANDBOX/$N/other.pub")" ssh-ed25519 alpha.test alpha.test "$C1" root
check "prints nothing" [ -z "$OUT" ]
refute "any slot" [ -e "$K/conn/$C1" ]

new_case "ORDER and ADDRESS invocations are ignored"
add_host a alpha.test
known ORDER NONE NONE new.test new.test "$C1"
check "ORDER prints nothing" [ -z "$OUT" ]
known ADDRESS "$KEY_a" ssh-ed25519 10.0.0.1 new.test "$C1"
check "ADDRESS prints nothing" [ -z "$OUT" ]
refute "anything was created" [ -e "$K/conn/$C1" ]

new_case "hostile arguments produce no output and no files"
add_host a alpha.test
before=$(find "$K" | sort)
known HOSTNAME "$KEY_a" ssh-ed25519 "evil.test ssh-ed25519 AAAAinjected" new.test "$C1"
check "lookup name with spaces" [ -z "$OUT" ]
known HOSTNAME "$KEY_a" ssh-ed25519 $'new.test\nother.test ssh-ed25519 AAAAinjected' new.test "$C1"
check "lookup name with a newline" [ -z "$OUT" ]
known HOSTNAME "../../etc/passwd" ssh-ed25519 new.test new.test "$C1"
check "key with path characters" [ -z "$OUT" ]
known HOSTNAME "$KEY_a" "ssh-ed25519 x" new.test new.test "$C1"
check "type with a space" [ -z "$OUT" ]
known HOSTNAME "$KEY_a" ssh-ed25519 new.test new.test "../../../tmp/x"
check "connection hash that is not hex" [ -z "$OUT" ]
known HOSTNAME "$KEY_a" ssh-ed25519 new.test new.test ""
check "empty connection hash" [ -z "$OUT" ]
check "nothing was created" [ "$(find "$K" | sort)" = "$before" ]
"$HELPER" reset "../../x" >/dev/null 2>&1
check "reset with a bad hash creates nothing" [ "$(find "$K" | sort)" = "$before" ]

new_case "a name ssh would not accept as a hostname is vouched for but not registered"
add_host a alpha.test
known HOSTNAME "$KEY_a" ssh-ed25519 new.test "../escape" "$C1"
check "still vouched (the key is ours)" [ "$OUT" = "new.test ssh-ed25519 $KEY_a" ]
refute "registered a path-like name" [ -e "$K/by-host/../escape" ]
check "by-host unchanged" [ "$(ls "$K/by-host")" = "alpha.test" ]

new_case "an index entry pointing outside the store is ignored"
add_host a alpha.test
ssh-keygen -q -t ed25519 -N "" -f "$SANDBOX/$N/other"
h=$(printf 'ssh-ed25519 %s' "$(awk '{print $2}' "$SANDBOX/$N/other.pub")" | shasum -a 256 | awk '{print $1}')
ln -s "$HOME" "$K/by-key/$h"
known HOSTNAME "$(awk '{print $2}' "$SANDBOX/$N/other.pub")" ssh-ed25519 new.test new.test "$C1"
check "prints nothing" [ -z "$OUT" ]
# A slot may exist only for the ordinary key, never into the bogus target.
if [ -e "$K/conn/$C1/1" ] || [ -L "$K/conn/$C1/1" ]; then
    check "no slot into the store" [ "$(readlink "$K/conn/$C1/1")" = "${HOME}/.ssh/id_ed25519" ]
fi

new_case "reset forgets the previous connection and notes a running agent"
add_host a alpha.test
known HOSTNAME "$KEY_a" ssh-ed25519 beta.test beta.test "$C1"
make_socket "$SANDBOX/$N/agent.sock"
SSH_AUTH_SOCK="$SANDBOX/$N/agent.sock" "$HELPER" reset "$C1"
refute "previous slots left" [ -e "$K/conn/$C1" ]
check "agent noted" [ "$(readlink "$K/conn/$C1.e")" = "$SANDBOX/$N/agent.sock" ]
"$HELPER" reset "$C1"
refute "agent note kept when no agent is running" [ -L "$K/conn/$C1.e" ]

new_case "an ordinary host can reach the agent from the environment"
add_host a alpha.test
ssh-keygen -q -t ed25519 -N "" -f "$SANDBOX/$N/other"
OTHER=$(awk '{print $2}' "$SANDBOX/$N/other.pub")
make_socket "$SANDBOX/$N/agent.sock"
SSH_AUTH_SOCK="$SANDBOX/$N/agent.sock" "$HELPER" reset "$C1"
known HOSTNAME "$OTHER" ssh-ed25519 plain.test plain.test "$C1"
check "agent reachable for this connection" [ "$(readlink "$K/conn/$C1.a")" = "$SANDBOX/$N/agent.sock" ]
SSH_AUTH_SOCK="$SANDBOX/$N/agent.sock" "$HELPER" reset "$C1"
known HOSTNAME "$KEY_a" ssh-ed25519 gamma.test gamma.test "$C1"
refute "agent reachable for a store host" [ -e "$K/conn/$C1.a" ]

new_case "a configured IdentityAgent wins over the environment, per host"
add_host a alpha.test
ssh-keygen -q -t ed25519 -N "" -f "$SANDBOX/$N/other"
OTHER=$(awk '{print $2}' "$SANDBOX/$N/other.pub")
make_socket "$SANDBOX/$N/env.sock"; make_socket "$SANDBOX/$N/cfg.sock"
printf '\nHost work-*\n    IdentityAgent %s\nHost quiet-*\n    IdentityAgent none\n' "$SANDBOX/$N/cfg.sock" >> "$HOME/.ssh/config"
SSH_AUTH_SOCK="$SANDBOX/$N/env.sock" "$HELPER" reset "$C1"
known HOSTNAME "$OTHER" ssh-ed25519 work-1.test work-1.test "$C1"
check "configured agent used for a matching host" [ "$(readlink "$K/conn/$C1.a")" = "$SANDBOX/$N/cfg.sock" ]
SSH_AUTH_SOCK="$SANDBOX/$N/env.sock" "$HELPER" reset "$C1"
known HOSTNAME "$OTHER" ssh-ed25519 plain.test plain.test "$C1"
check "environment agent used otherwise" [ "$(readlink "$K/conn/$C1.a")" = "$SANDBOX/$N/env.sock" ]
SSH_AUTH_SOCK="$SANDBOX/$N/env.sock" "$HELPER" reset "$C1"
known HOSTNAME "$OTHER" ssh-ed25519 quiet-1.test quiet-1.test "$C1"
refute "agent reachable where the user set IdentityAgent none" [ -e "$K/conn/$C1.a" ]
refute "scratch config left behind" ls "$K/conn/"*.c

export HOME="$REAL_HOME"
exit "$rc"
