#!/bin/bash
# ssh-host-rotate: accepting new host keys for a provisioned host. ssh-keyscan is
# replaced by a test double (tests/bash/stubs-keyscan); everything else —
# ssh -G, ssh-keygen, the store helpers — is real. No network.
#
# The real-sshd case (a server re-keyed, refused, accepted, logged in again)
# lives in test_conn_lookup.sh.
set -u
REPO_ROOT=${REPO_ROOT:-$(cd "$(dirname "$0")/../.." && pwd)}
ROTATE="$REPO_ROOT/bin/ssh-host-rotate"
REAL_HOME="$HOME"
SANDBOX=$(mktemp -d "${TMPDIR:-/tmp}/sshuk-rh.XXXXXX")
trap 'rm -rf "$SANDBOX"' EXIT
export PATH="$REPO_ROOT/tests/bash/stubs-keyscan:$PATH"

rc=0
CASE=""
fail() { echo "  FAIL [$CASE] $*" >&2; rc=1; }
check() { local what="$1"; shift; "$@" >/dev/null 2>&1 || fail "$what"; }
refute() { local what="$1"; shift; if "$@" >/dev/null 2>&1; then fail "$what"; fi; }

blob() { awk '{print $1" "$2}' "$1"; }
fp() { ssh-keygen -l -f "$1" | awk '{print $2}'; }
sha() { printf '%s' "$1" | shasum -a 256 | awk '{print $1}'; }
newkey() { ssh-keygen -q -t "$1" -N "" -f "$SANDBOX/$N/$2"; }
snapshot() { (cd "$STORE" && find . -print0 | sort -z | xargs -0 ls -ld 2>/dev/null | awk '{print $1, $NF}'; cat history.jsonl 2>/dev/null) | shasum | awk '{print $1}'; }

N=0
new_case() {
    CASE="$1"; N=$((N + 1))
    export HOME="$SANDBOX/$N/home"
    mkdir -p "$HOME/.ssh"
    STORE="$HOME/.ssh/unique_keys"
    mkdir -p "$STORE/host-uuid" "$STORE/by-host" "$STORE/by-key"
    echo 2 > "$STORE/SCHEMA"                     # the current layout (as install.sh leaves it)
    export FAKE_SCAN="$SANDBOX/$N/scan"
    : > "$FAKE_SCAN"
}
# add_host CHAR NAME... — a provisioned host with an ed25519 host key and one
# identity, as ssh-new leaves it. Sets HDIR and HKEY (host key file).
add_host() {
    local c="$1"; shift
    newkey ed25519 "hk_$c"; HKEY="$SANDBOX/$N/hk_$c.pub"
    HDIR="$STORE/host-uuid/$(uuid_of "$HKEY")"         # derived as ssh-new derives it
    mkdir -p "$HDIR/root"
    echo "$1 $(blob "$HKEY")" > "$HDIR/known_host_keys"
    newkey ed25519 "id_$c"; cp "$SANDBOX/$N/id_$c" "$HDIR/root/identity"; cp "$SANDBOX/$N/id_$c.pub" "$HDIR/root/identity.pub"
    : > "$HDIR/config"
    for name in "$@"; do ln -s "$HDIR" "$STORE/by-host/$name"; done
    ( source "$REPO_ROOT/bin/_ssh-unique-key.inc.sh"; write_host_pin "$HDIR"; index_host_keys "$HDIR" )
}
scan_is() { : > "$FAKE_SCAN"; for f in "$@"; do blob "$f" >> "$FAKE_SCAN"; done; }
uuid_of() { sha "$(blob "$1")"; }
run() { OUT=$("$ROTATE" "$@" 2>&1 </dev/null); STATUS=$?; }

# ---------------------------------------------------------------------------
new_case "unchanged keys: nothing to do"
add_host a alpha.test
scan_is "$HKEY"
before=$(snapshot)
run alpha.test
check "exit 0" [ "$STATUS" -eq 0 ]
check "says nothing changed" grep -q "have not changed" <<<"$OUT"
check "store untouched" [ "$(snapshot)" = "$before" ]

new_case "re-keyed host accepted with --expect"
add_host a alpha.test alias.test
OLD_DIR="$HDIR"; OLD_KEY="$HKEY"
ID_BEFORE=$(cat "$OLD_DIR/root/identity")
newkey ed25519 newhk; NEWK="$SANDBOX/$N/newhk.pub"
scan_is "$NEWK"
run --expect "$(fp "$NEWK")" alpha.test
NEW_DIR="$STORE/host-uuid/$(uuid_of "$NEWK")"
check "exit 0" [ "$STATUS" -eq 0 ]
check "host moved to the UUID of its new key" [ -d "$NEW_DIR" ]
refute "old directory left" [ -e "$OLD_DIR" ]
check "identity kept" [ "$(cat "$NEW_DIR/root/identity")" = "$ID_BEFORE" ]
check "stored keys are the new ones" [ "$(awk '{print $2" "$3}' "$NEW_DIR/known_host_keys")" = "$(blob "$NEWK")" ]
check "pin holds the new key" [ "$(cat "$NEW_DIR/known_hosts.pin")" = "* $(blob "$NEWK")" ]
check "pin config points at the new location" grep -qF "$NEW_DIR/known_hosts.pin" "$NEW_DIR/pinned.conf"
check "registered name follows" [ "$(readlink "$STORE/by-host/alpha.test")" = "$NEW_DIR" ]
check "every other name follows" [ "$(readlink "$STORE/by-host/alias.test")" = "$NEW_DIR" ]
check "new key indexed" [ "$(readlink "$STORE/by-key/$(uuid_of "$NEWK")")" = "$NEW_DIR" ]
refute "old key still indexed" [ -e "$STORE/by-key/$(uuid_of "$OLD_KEY")" ]
refute "old key still indexed" [ -L "$STORE/by-key/$(uuid_of "$OLD_KEY")" ]
check "fingerprints shown" grep -q "removed.*$(fp "$OLD_KEY")" <<<"$OUT"
check "history records both fingerprints" grep -q "\"action\":\"rehost\",\"target\":\"alpha.test\".*$(fp "$OLD_KEY").*$(fp "$NEWK")" "$STORE/history.jsonl"
refute "journal left" [ -e "$STORE/rehost.journal" ]
refute "lock left" [ -e "$STORE/.rehost.lock" ]

new_case "--json: the change in the result, failures included"
J="$REPO_ROOT/tests/bash/jsonl_check.py"
jrun() { OUT=$("$ROTATE" --json "$@" 2>/dev/null </dev/null); STATUS=$?; }
add_host a alpha.test alias.test
OLD_KEY="$HKEY"; OLD_UUID=$(uuid_of "$HKEY")
scan_is "$HKEY"
jrun alpha.test
check "unchanged: changed false: exit status" [ "$STATUS" -eq 0 ]
check "unchanged: changed false" python3 "$J" "$OUT" 'r == {"event":"result","ok":True,"host":"alpha.test","changed":False}'
newkey ed25519 newhk; NEWK="$SANDBOX/$N/newhk.pub"; scan_is "$NEWK"
jrun --dry-run alpha.test
check "dry run: the change, not made: exit status" [ "$STATUS" -eq 0 ]
check "dry run: the change, not made" python3 "$J" "$OUT" 'r["changed"] is False and r["dry_run"] is True and r["removed"] == ["'"$(fp "$OLD_KEY")"'"] and r["added"] == ["'"$(fp "$NEWK")"'"] and r["kept"] == []'
jrun alpha.test
check "no --expect, no terminal: ok false: exit status" [ "$STATUS" -ne 0 ]
check "no --expect, no terminal: ok false" python3 "$J" "$OUT" 'r["ok"] is False and "--expect" in r["error"]'
jrun --expect "$(fp "$NEWK")" alpha.test
check "accepted: exit 0" [ "$STATUS" -eq 0 ]
check "accepted: old and new host, every name" python3 "$J" "$OUT" 'r["ok"] and r["changed"] and r["accepted"] == "expected" and r["old_uuid"] == "'"$OLD_UUID"'" and r["new_uuid"] == "'"$(uuid_of "$NEWK")"'" and sorted(r["names"]) == ["alias.test", "alpha.test"]'

new_case "a fingerprint the server did not present is refused"
add_host a alpha.test
newkey ed25519 newhk; newkey ed25519 other
scan_is "$SANDBOX/$N/newhk.pub"
before=$(snapshot)
run --expect "$(fp "$SANDBOX/$N/other.pub")" alpha.test
check "exit non-zero" [ "$STATUS" -ne 0 ]
check "store untouched" [ "$(snapshot)" = "$before" ]

new_case "no terminal and no --expect: refused"
add_host a alpha.test
newkey ed25519 newhk; scan_is "$SANDBOX/$N/newhk.pub"
before=$(snapshot)
run alpha.test
check "exit non-zero" [ "$STATUS" -ne 0 ]
check "says how to accept" grep -q -- "--expect" <<<"$OUT"
check "store untouched" [ "$(snapshot)" = "$before" ]

new_case "--dry-run shows the change and accepts nothing"
add_host a alpha.test
newkey ed25519 newhk; scan_is "$SANDBOX/$N/newhk.pub"
before=$(snapshot)
run --dry-run --expect "$(fp "$SANDBOX/$N/newhk.pub")" alpha.test
check "exit 0" [ "$STATUS" -eq 0 ]
check "shows the added key" grep -q "added.*$(fp "$SANDBOX/$N/newhk.pub")" <<<"$OUT"
check "store untouched" [ "$(snapshot)" = "$before" ]

new_case "a key that belongs to another stored host is refused"
add_host a alpha.test; KEY_A="$HKEY"
add_host b beta.test
scan_is "$KEY_A"
before=$(snapshot)
run --expect "$(fp "$KEY_A")" beta.test
check "exit non-zero" [ "$STATUS" -ne 0 ]
check "says why" grep -q "another provisioned host" <<<"$OUT"
check "store untouched" [ "$(snapshot)" = "$before" ]

new_case "a host whose directory predates the current UUID derivation"
add_host a alpha.test
LEGACY="$STORE/host-uuid/$(printf '%064d' 0 | tr 0 f)"
mv "$HDIR" "$LEGACY"; ln -sfn "$LEGACY" "$STORE/by-host/alpha.test"
( source "$REPO_ROOT/bin/_ssh-unique-key.inc.sh"; rm -f "$STORE"/by-key/*; write_host_pin "$LEGACY"; index_host_keys "$LEGACY" )
newkey ed25519 newhk; NEWK="$SANDBOX/$N/newhk.pub"
scan_is "$NEWK"
run --expect "$(fp "$NEWK")" alpha.test
check "exit 0" [ "$STATUS" -eq 0 ]
check "moved to the derived UUID" [ "$(readlink "$STORE/by-host/alpha.test")" = "$STORE/host-uuid/$(uuid_of "$NEWK")" ]

new_case "an added key alongside the unchanged one keeps the UUID"
add_host a alpha.test
OLD_DIR="$HDIR"; OLD_KEY="$HKEY"
newkey rsa addedrsa; ADDED="$SANDBOX/$N/addedrsa.pub"
scan_is "$OLD_KEY" "$ADDED"
before=$(snapshot)
run --expect "$(fp "$OLD_KEY")" alpha.test
check "expecting only the unchanged key is refused" [ "$STATUS" -ne 0 ]
check "store untouched" [ "$(snapshot)" = "$before" ]
run --expect "$(fp "$ADDED")" alpha.test
check "expecting the added key is accepted" [ "$STATUS" -eq 0 ]
check "same directory" [ -d "$OLD_DIR" ]
check "both keys stored" [ "$(wc -l < "$OLD_DIR/known_host_keys" | tr -d ' ')" -eq 2 ]
check "added key indexed" [ "$(readlink "$STORE/by-key/$(uuid_of "$ADDED")")" = "$OLD_DIR" ]
check "unchanged key still indexed" [ "$(readlink "$STORE/by-key/$(uuid_of "$OLD_KEY")")" = "$OLD_DIR" ]

new_case "an unfinished identity rotation blocks it"
add_host a alpha.test
touch "$HDIR/root/identity.next"
newkey ed25519 newhk; scan_is "$SANDBOX/$N/newhk.pub"
before=$(snapshot)
run --expect "$(fp "$SANDBOX/$N/newhk.pub")" alpha.test
check "exit non-zero" [ "$STATUS" -ne 0 ]
check "store untouched" [ "$(snapshot)" = "$before" ]

new_case "an interrupted change is finished by the next run"
add_host a alpha.test alias.test
OLD_DIR="$HDIR"; OLD_KEY="$HKEY"
newkey ed25519 newhk; NEWK="$SANDBOX/$N/newhk.pub"
NEW_DIR="$STORE/host-uuid/$(uuid_of "$NEWK")"
# State after a crash right after the directory rename.
echo "alpha.test $(blob "$NEWK")" > "$OLD_DIR/known_host_keys.next"
echo "$(basename "$OLD_DIR") $(basename "$NEW_DIR")" > "$STORE/rehost.journal"
mv "$OLD_DIR" "$NEW_DIR"
scan_is "$NEWK"
run alpha.test
check "exit 0" [ "$STATUS" -eq 0 ]
check "says it finished the earlier change" grep -q "interrupted" <<<"$OUT"
check "names repointed" [ "$(readlink "$STORE/by-host/alias.test")" = "$NEW_DIR" ]
check "new keys in place" [ "$(awk '{print $2" "$3}' "$NEW_DIR/known_host_keys")" = "$(blob "$NEWK")" ]
check "new key indexed" [ "$(readlink "$STORE/by-key/$(uuid_of "$NEWK")")" = "$NEW_DIR" ]
refute "old key still indexed" [ -L "$STORE/by-key/$(uuid_of "$OLD_KEY")" ]
refute "journal left" [ -e "$STORE/rehost.journal" ]

new_case "scans where ssh would connect"
add_host a alpha.test
printf 'Host alpha.test\n    HostName 10.9.8.7\n    Port 2222\n' > "$HOME/.ssh/config"
scan_is "$HKEY"
run alpha.test
check "exit 0" [ "$STATUS" -eq 0 ]
check "used the configured address and port" grep -qE -- "-p 2222 .*10\.9\.8\.7" "$FAKE_SCAN.args"

new_case "a host behind a jump host is scanned through it, never directly"
add_host a alpha.test
printf 'Host alpha.test\n    ProxyJump jump.invalid\n' > "$HOME/.ssh/config"
run alpha.test
check "exit non-zero (the jump host does not exist)" [ "$STATUS" -ne 0 ]
check "says it goes through the jump host" grep -q "via proxyjump jump.invalid" <<<"$OUT"
refute "scanned the host directly" [ -s "$FAKE_SCAN.args" ]

new_case "names that are not provisioned hosts are refused"
add_host a alpha.test
mkdir -p "$STORE/by-host/handmade.test/admin"
for bad in '../alpha.test' '-oProxyCommand=x' 'nothere.test' 'handmade.test' 'alpha.test;id' ''; do
    run --expect "SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU" "$bad"
    check "refuses '$bad'" [ "$STATUS" -ne 0 ]
done
run --expect "not-a-fingerprint" alpha.test
check "refuses a malformed --expect" [ "$STATUS" -ne 0 ]
refute "anything was scanned" [ -s "$FAKE_SCAN.args" ]

export HOME="$REAL_HOME"
exit "$rc"
