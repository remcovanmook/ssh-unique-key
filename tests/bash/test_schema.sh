#!/bin/bash
# The store's layout version (SCHEMA) and its migration: install.sh upgrades a
# schema-1 store (history.log -> history.jsonl) and refuses a newer one;
# commands that change the store refuse any other layout; ssh-doctor reports
# the layout and things that must not be in a store; ssh-restore upgrades an
# old backup and refuses one from a newer version. No network.
set -u
REPO_ROOT=${REPO_ROOT:-$(cd "$(dirname "$0")/../.." && pwd)}
REAL_HOME="$HOME"; REAL_PATH="$PATH"
SANDBOX=$(mktemp -d /tmp/sshuk-sc.XXXXXX)
trap 'rm -rf "$SANDBOX"' EXIT
unset SSH_AUTH_SOCK

rc=0
CASE=""
fail() { echo "  FAIL [$CASE] $*" >&2; rc=1; }
check() { local what="$1"; shift; "$@" >/dev/null 2>&1 || fail "$what"; }
refute() { local what="$1"; shift; if "$@" >/dev/null 2>&1; then fail "$what"; fi; }
blob() { awk '{print $1" "$2}' "$1"; }
sha() { printf '%s' "$1" | shasum -a 256 | awk '{print $1}'; }
mode() { stat -c %a "$1" 2>/dev/null || stat -f %Lp "$1"; }

N=0
new_home() { # a home with the commands installed and an empty store
    CASE="$1"; N=$((N + 1))
    export HOME="$SANDBOX/$N"
    mkdir -p "$HOME/.ssh"; chmod 700 "$HOME/.ssh"
    export PATH="$HOME/bin:$REAL_PATH"
    K="$HOME/.ssh/unique_keys"
    "$REPO_ROOT/install.sh" >"$SANDBOX/install.$N" 2>&1 || fail "install failed"
}
add_host() { # NAME — a provisioned host with one login (root)
    ssh-keygen -q -t ed25519 -N "" -f "$SANDBOX/$N.hk"
    HDIR="$K/host-uuid/$(sha "$(blob "$SANDBOX/$N.hk.pub")")"
    (umask 077 && mkdir -p "$HDIR/root"); chmod 700 "$HDIR"
    echo "$1 $(blob "$SANDBOX/$N.hk.pub")" > "$HDIR/known_host_keys"; : > "$HDIR/config"
    ssh-keygen -q -t ed25519 -N "" -C root -f "$HDIR/root/identity"
    ln -s "$HDIR" "$K/by-host/$1"
    ( source "$K/bin/_ssh-unique-key.inc.sh"; write_host_pin "$HDIR"; index_host_keys "$HDIR" )
}
# make_v1 — turn the store into what an older version left: no SCHEMA, the
# history in history.log ("ts|user|action|target|details").
make_v1() {
    rm -f "$K/SCHEMA" "$K/history.jsonl"
    printf '%s\n' \
        '2026-01-10T20:34:24Z|remco|create-identity|alpha.test|UUID: abc' \
        '2026-01-10T20:34:25Z|remco|gen-key|root@alpha.test|Type: ed25519' \
        '2026-01-11T09:00:00Z|remco|odd|x@y|a | pipe, "quotes" and \back' > "$K/history.log"
    chmod 600 "$K/history.log"
}
doctor() { OUT=$(ssh-doctor </dev/null 2>&1); STATUS=$?; }

# ---------------------------------------------------------------------------
new_home "a fresh install writes the current schema"
check "SCHEMA is 2" [ "$(cat "$K/SCHEMA")" = "2" ]
check "SCHEMA is private" [ "$(mode "$K/SCHEMA")" = "600" ]
doctor
check "doctor reports it" grep -q "store layout: schema 2" <<<"$OUT"

new_home "install upgrades a schema-1 store"
add_host alpha.test
make_v1
out=$(ssh-del --yes --keep-remote root@alpha.test 2>&1 </dev/null); st=$?
check "a command that changes the store refuses schema 1" [ "$st" -ne 0 ]
check "a command that changes the store refuses schema 1" grep -q "schema 1" <<<"$out"
check "and changed nothing" [ -f "$HDIR/root/identity" ]
out=$(ssh-history 2>&1 </dev/null); st=$?
check "ssh-history says how to upgrade" [ "$st" -ne 0 ]
check "ssh-history says how to upgrade" grep -q "install.sh" <<<"$out"
doctor
check "doctor: schema 1 is a failure" [ "$STATUS" -ne 0 ]
check "doctor: schema 1 is a failure" grep -q "\[FAIL\] store layout is schema 1" <<<"$OUT"
"$REPO_ROOT/install.sh" >"$SANDBOX/up.$N" 2>&1
check "install succeeds" [ $? -eq 0 ]
check "says it upgraded" grep -q "Upgraded the key store to schema 2" "$SANDBOX/up.$N"
check "SCHEMA is 2" [ "$(cat "$K/SCHEMA")" = "2" ]
refute "history.log left" [ -e "$K/history.log" ]
check "every line kept, as JSON" python3 -c '
import json, sys
rows = [json.loads(l) for l in open(sys.argv[1])]
assert len(rows) == 3, rows
assert rows[0] == {"ts": "2026-01-10T20:34:24Z", "user": "remco", "action": "create-identity", "target": "alpha.test", "details": "UUID: abc"}
assert rows[2]["details"] == "a | pipe, \"quotes\" and \\back", rows[2]' "$K/history.jsonl"
check "history is private" [ "$(mode "$K/history.jsonl")" = "600" ]
out=$(ssh-history keys alpha.test 2>&1 </dev/null)
check "ssh-history reads it" grep -q "root@alpha.test" <<<"$out"
out=$(ssh-history 2>&1 </dev/null)
check "a '|' in the details stays in one column" grep -qF 'a | pipe, "quotes" and \back' <<<"$out"
doctor
check "doctor: all good afterwards" [ "$STATUS" -eq 0 ]; [ "$STATUS" -eq 0 ] || grep -E "FAIL|warn" <<<"$OUT" | sed "s/^/      | /" >&2
out=$(ssh-del --yes --keep-remote root@alpha.test 2>&1 </dev/null); st=$?
check "commands work again" [ "$st" -eq 0 ]
[ "$st" -eq 0 ] || printf '%s\n' "$out" | tail -3 | sed 's/^/      | /' >&2
check "new entries are JSON too" grep -qF '"action":"delete-user","target":"root@alpha.test"' "$K/history.jsonl"

new_home "a store from a newer version is left alone"
add_host alpha.test
echo 3 > "$K/SCHEMA"
cp -R "$K/bin" "$SANDBOX/bin.$N"
out=$("$REPO_ROOT/install.sh" 2>&1); st=$?
check "install refuses" [ "$st" -ne 0 ]
check "install refuses" grep -q "newer version" <<<"$out"
check "installed commands untouched" diff -r "$K/bin" "$SANDBOX/bin.$N"
check "SCHEMA untouched" [ "$(cat "$K/SCHEMA")" = "3" ]
out=$(ssh-del --yes --keep-remote root@alpha.test 2>&1 </dev/null); st=$?
check "commands refuse it" [ "$st" -ne 0 ]
check "commands refuse it" grep -q "newer version" <<<"$out"
check "nothing deleted" [ -f "$HDIR/root/identity" ]
doctor
check "doctor: a failure" [ "$STATUS" -ne 0 ]
check "doctor: a failure" grep -q "schema 3, newer" <<<"$OUT"
echo "two" > "$K/SCHEMA"
out=$(ssh-del --yes --keep-remote root@alpha.test 2>&1 </dev/null); st=$?
check "a damaged SCHEMA is refused" [ "$st" -ne 0 ]
check "a damaged SCHEMA is refused" grep -q "damaged" <<<"$out"

new_home "doctor: things that must not be in a store"
add_host alpha.test
ln -s /tmp "$K/by-host/evil.test"
mkdir -p "$SANDBOX/elsewhere.$N"; ssh-keygen -q -t ed25519 -N "" -f "$SANDBOX/elsewhere.$N/id"
(umask 077 && mkdir -p "$HDIR/sneaky"); ln -s "$SANDBOX/elsewhere.$N/id" "$HDIR/sneaky/identity"
echo "this is not a key" >> "$HDIR/known_host_keys"
doctor
check "a failure" [ "$STATUS" -ne 0 ]
check "a name leading out of the store" grep -q "links that point outside the store:.*by-host/evil.test" <<<"$OUT"
check "a key leading out of the store" grep -q "links that point outside the store:.*sneaky/identity" <<<"$OUT"
check "a line that is not a host key" grep -q "alpha.test: 1 line(s) in known_host_keys are not host keys" <<<"$OUT"

new_home "restore: an old backup is upgraded, a newer one refused"
add_host alpha.test
make_v1
mkdir -p "$SANDBOX/arch.$N"
( cd "$HOME/.ssh" && tar -czf "$SANDBOX/arch.$N/v1.tgz" --exclude unique_keys/bin --exclude unique_keys/lib unique_keys )
echo 9 > "$K/SCHEMA"; rm -f "$K/history.log"
( cd "$HOME/.ssh" && tar -czf "$SANDBOX/arch.$N/v9.tgz" --exclude unique_keys/bin --exclude unique_keys/lib unique_keys )
echo 2 > "$K/SCHEMA"
out=$(ssh-restore --yes "$SANDBOX/arch.$N/v9.tgz" 2>&1 </dev/null); st=$?
check "a newer backup is refused" [ "$st" -ne 0 ]
check "a newer backup is refused" grep -q "newer version" <<<"$out"
check "store untouched" [ "$(cat "$K/SCHEMA")" = "2" ]
out=$(ssh-restore --yes "$SANDBOX/arch.$N/v1.tgz" 2>&1 </dev/null); st=$?
check "an old backup is restored" [ "$st" -eq 0 ]
[ "$st" -eq 0 ] || printf '%s\n' "$out" | tail -3 | sed 's/^/      | /' >&2
check "and upgraded" [ "$(cat "$K/SCHEMA")" = "2" ]
check "and upgraded" [ ! -e "$K/history.log" ]
check "its history kept, plus the restore" [ "$(grep -c . "$K/history.jsonl")" -eq 4 ]
doctor
check "doctor: all good" [ "$STATUS" -eq 0 ]

export HOME="$REAL_HOME" PATH="$REAL_PATH"
exit "$rc"
