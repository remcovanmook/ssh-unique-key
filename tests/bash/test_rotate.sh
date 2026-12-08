#!/bin/bash
# ssh-user-rotate: safety and selection behaviour, run against the ssh test
# double in tests/bash/stubs (no network). Real ssh-keygen is used throughout.
#
# The cases that matter most are the lockout ones: the old key must never be
# removed from the host unless a login was positively attributed to the new
# key, and an interrupted run must always be recoverable.
set -u
REPO_ROOT=${REPO_ROOT:-$(cd "$(dirname "$0")/../.." && pwd)}
ROTATE="$REPO_ROOT/bin/ssh-user-rotate"
REAL_HOME="$HOME"

SANDBOX=$(mktemp -d "${TMPDIR:-/tmp}/sshuk-test.XXXXXX")
trap 'rm -rf "$SANDBOX"' EXIT
export PATH="$REPO_ROOT/tests/bash/stubs:$PATH"

rc=0
CASE=""
fail() { echo "  FAIL [$CASE] $*" >&2; rc=1; }
check() { # check DESCRIPTION COMMAND...
    local what="$1"; shift
    "$@" >/dev/null 2>&1 || fail "$what"
}
refute() {
    local what="$1"; shift
    if "$@" >/dev/null 2>&1; then fail "$what"; fi
}

blob() { awk 'NR==1 {print $1" "$2}' "$1"; }
fp() { ssh-keygen -l -f "$1" | awk '{print $2}'; }
keytype() { ssh-keygen -l -f "$1" | sed -n 's/.*(\([A-Z0-9-]*\))$/\1/p'; }
# shellcheck disable=SC2329  # called through check/refute
remote_has() { grep -qF -- "$(blob "$1")" "$FAKE_REMOTE/home/.ssh/authorized_keys"; }
# shellcheck disable=SC2329  # called through check/refute
pair_matches() { [ "$(ssh-keygen -y -f "$1" | awk '{print $1" "$2}')" = "$(blob "$1.pub")" ]; }

N=0
# new_case NAME — fresh local store ($HOME) and fresh fake remote.
new_case() {
    CASE="$1"; N=$((N + 1))
    export HOME="$SANDBOX/$N/home"
    export FAKE_REMOTE="$SANDBOX/$N/remote"
    STORE="$HOME/.ssh/unique_keys"
    mkdir -p "$STORE/host-uuid" "$STORE/by-host" "$FAKE_REMOTE/home/.ssh"
    echo 2 > "$STORE/SCHEMA"                     # the current layout (as install.sh leaves it)
    : > "$FAKE_REMOTE/log"
    echo "ssh-ed25519,ecdsa-sha2-nistp256,rsa-sha2-512,rsa-sha2-256" > "$FAKE_REMOTE/sigalgs"
}

# add_host HOST UUID_CHAR — host with its own host key; sets UUID_PATH.
add_host() {
    local host="$1" uuid
    uuid=$(printf "%064d" 0 | tr 0 "$2")
    UUID_PATH="$STORE/host-uuid/$uuid"
    mkdir -p "$UUID_PATH"
    ssh-keygen -q -t ed25519 -N "" -f "$FAKE_REMOTE/hostkey_$host"
    blob "$FAKE_REMOTE/hostkey_$host.pub" > "$FAKE_REMOTE/hostkey"
    echo "$host $(cat "$FAKE_REMOTE/hostkey")" > "$UUID_PATH/known_host_keys"
    ln -s "$UUID_PATH" "$STORE/by-host/$host"
}

# add_user USER TYPE [BITS] — identity under UUID_PATH, authorized remotely.
add_user() {
    local dir="$UUID_PATH/$1"
    mkdir -p "$dir"
    if [ -n "${3:-}" ]; then
        ssh-keygen -q -t "$2" -b "$3" -N "" -C "$1@test" -f "$dir/identity"
    else
        ssh-keygen -q -t "$2" -N "" -C "$1@test" -f "$dir/identity"
    fi
    # Deliberately no trailing newline after the last line.
    printf 'ssh-ed25519 AAAAUNRELATED someone@else\n%s' "$(cat "$dir/identity.pub")" \
        >> "$FAKE_REMOTE/home/.ssh/authorized_keys"
    ID="$dir/identity"
    cp "$ID.pub" "$SANDBOX/$N/old.pub"
    OLD="$SANDBOX/$N/old.pub"
}

run() { OUT=$("$ROTATE" "$@" 2>"$SANDBOX/$N/stderr"); STATUS=$?; }

# ---------------------------------------------------------------------------
new_case "upgrade rsa-2048 to ed25519"
add_host alpha.test a; add_user root rsa 2048
run root@alpha.test
check "exit 0" [ "$STATUS" -eq 0 ]
check "identity is now ed25519" [ "$(keytype "$ID.pub")" = "ED25519" ]
check "private and public match" pair_matches "$ID"
check "new key authorized on host" remote_has "$ID.pub"
refute "old key still authorized on host" remote_has "$OLD"
check "unrelated authorized_keys line kept" grep -qF "AAAAUNRELATED" "$FAKE_REMOTE/home/.ssh/authorized_keys"
check "each key on its own line" [ "$(wc -l < "$FAKE_REMOTE/home/.ssh/authorized_keys")" -eq 2 ]
refute "identity.next left behind" [ -e "$ID.next" ]
refute "lock left behind" [ -e "$(dirname "$ID")/.rotate.lock" ]
check "key comment preserved" grep -q "root@test" "$ID.pub"
check "private key is 0600" [ -n "$(find "$ID" -prune -type f -perm 0600)" ]
check "history entry written" grep -qF '"action":"rotate-key","target":"root@alpha.test","details":"rsa-2048 -> ed25519' "$STORE/history.jsonl"
# (-G lines are the local option-support check, not connections.)
refute "an unpinned connection was made" grep -v -e "StrictHostKeyChecking=yes" -e " -G " "$FAKE_REMOTE/log"

new_case "--upgrade skips a key already at the strongest type"
add_host alpha.test a; add_user root ed25519
run --upgrade root@alpha.test
check "exit 0" [ "$STATUS" -eq 0 ]
check "reported skipped" grep -q "^skipped" <<<"$OUT"
check "key unchanged" [ "$(blob "$ID.pub")" = "$(blob "$OLD")" ]

new_case "rotation without --upgrade replaces a same-strength key"
add_host alpha.test a; add_user root ed25519
run root@alpha.test
check "exit 0" [ "$STATUS" -eq 0 ]
refute "key unchanged" [ "$(blob "$ID.pub")" = "$(blob "$OLD")" ]
refute "old key still authorized" remote_has "$OLD"

new_case "--dry-run changes nothing"
add_host alpha.test a; add_user root rsa 2048
cp "$FAKE_REMOTE/home/.ssh/authorized_keys" "$SANDBOX/$N/ak.before"
run --dry-run root@alpha.test
check "exit 0" [ "$STATUS" -eq 0 ]
check "reports planned upgrade to ed25519" grep -q "^planned.*rsa-2048.*ed25519.*would upgrade" <<<"$OUT"
check "local key unchanged" [ "$(blob "$ID.pub")" = "$(blob "$OLD")" ]
check "remote unchanged" cmp -s "$FAKE_REMOTE/home/.ssh/authorized_keys" "$SANDBOX/$N/ak.before"
refute "identity.next created" [ -e "$ID.next" ]

new_case "falls back a rung when the host rejects the advertised type"
add_host alpha.test a; add_user root rsa 2048
echo "ED25519" > "$FAKE_REMOTE/reject_types"
run root@alpha.test
check "exit 0" [ "$STATUS" -eq 0 ]
check "identity is now ecdsa" [ "$(keytype "$ID.pub")" = "ECDSA" ]
check "new key authorized" remote_has "$ID.pub"
refute "old key still authorized" remote_has "$OLD"
refute "rejected ed25519 key left on host" grep -q "^ssh-ed25519 AAAAC3" "$FAKE_REMOTE/home/.ssh/authorized_keys"

# OpenSSH's order since December 2026: ECDSA P-384 above Ed25519, P-256 and
# P-521 below it. The curve is always given to ssh-keygen explicitly.
bits() { ssh-keygen -l -f "$1" | awk '{print $1}'; }
new_case "ECDSA P-384 above ed25519 when the server offers it"
add_host alpha.test a; add_user root ed25519
echo "ssh-ed25519,ecdsa-sha2-nistp256,ecdsa-sha2-nistp384,rsa-sha2-512" > "$FAKE_REMOTE/sigalgs"
run --upgrade root@alpha.test
check "exit 0" [ "$STATUS" -eq 0 ]
check "ed25519 upgraded to ecdsa P-384" [ "$(keytype "$ID.pub")" = "ECDSA" ]
check "ed25519 upgraded to ecdsa P-384" [ "$(bits "$ID.pub")" = "384" ]
check "new key authorized" remote_has "$ID.pub"
refute "old ed25519 key still authorized" remote_has "$OLD"
run --upgrade root@alpha.test
check "P-384 is the strongest this server takes" grep -q "^skipped.*already the strongest" <<<"$OUT"

new_case "a server without P-384: ed25519 is not moved down to P-256"
add_host alpha.test a; add_user root ed25519
run --upgrade root@alpha.test
check "skipped" grep -q "^skipped.*already the strongest" <<<"$OUT"

new_case "a P-521 key ranks below P-256 and ed25519, so it moves up"
add_host alpha.test a; add_user root ecdsa 521
run --upgrade --dry-run root@alpha.test
check "planned: ecdsa-521 to ed25519" grep -q "^planned.*ecdsa-521.*ed25519.*would upgrade" <<<"$OUT"

new_case "P-384 advertised but rejected: back to ed25519"
add_host alpha.test a; add_user root rsa 2048
echo "ssh-ed25519,ecdsa-sha2-nistp384,rsa-sha2-512" > "$FAKE_REMOTE/sigalgs"
echo "ECDSA" > "$FAKE_REMOTE/reject_types"
run root@alpha.test
check "exit 0" [ "$STATUS" -eq 0 ]
check "fell back to ed25519" [ "$(keytype "$ID.pub")" = "ED25519" ]
refute "rejected ecdsa key left on the server" grep -q "^ecdsa-sha2-nistp384 " "$FAKE_REMOTE/home/.ssh/authorized_keys"

new_case "a login that succeeds via the OLD key does not count as verification"
add_host alpha.test a; add_user root rsa 2048
fp "$ID.pub" > "$FAKE_REMOTE/accept_only_fp"      # host will only ever accept the old key
echo "$ID" > "$FAKE_REMOTE/extra_identity"         # and ssh offers it alongside the new one
cp "$FAKE_REMOTE/home/.ssh/authorized_keys" "$SANDBOX/$N/ak.before"
run root@alpha.test
check "exit non-zero" [ "$STATUS" -ne 0 ]
check "reported failed" grep -q "^failed" <<<"$OUT"
check "local key unchanged" [ "$(blob "$ID.pub")" = "$(blob "$OLD")" ]
check "old key still authorized" remote_has "$OLD"
check "no candidate keys left on host" [ "$(sort "$FAKE_REMOTE/home/.ssh/authorized_keys")" = "$(sort "$SANDBOX/$N/ak.before")" ]
refute "identity.next left behind" [ -e "$ID.next" ]

new_case "host key mismatch aborts before anything changes"
add_host alpha.test a; add_user root rsa 2048
echo "ssh-ed25519 AAAAIMPOSTOR" > "$FAKE_REMOTE/hostkey"
run root@alpha.test
check "exit non-zero" [ "$STATUS" -ne 0 ]
check "reports mismatch" grep -q "HOST KEY MISMATCH" <<<"$OUT"
check "local key unchanged" [ "$(blob "$ID.pub")" = "$(blob "$OLD")" ]
refute "identity.next created" [ -e "$ID.next" ]

new_case "failure to remove the old key is reported, not hidden"
add_host alpha.test a; add_user root rsa 2048
echo "grep -vF" > "$FAKE_REMOTE/fail_cmd"
run root@alpha.test
check "exit non-zero" [ "$STATUS" -ne 0 ]
check "reported partial" grep -q "^partial.*STILL AUTHORIZED" <<<"$OUT"
check "local key is the new one" [ "$(keytype "$ID.pub")" = "ED25519" ]
check "new key authorized" remote_has "$ID.pub"
check "private and public match" pair_matches "$ID"

new_case "resume: new key already installed, old not yet removed"
add_host alpha.test a; add_user root rsa 2048
ssh-keygen -q -t ed25519 -N "" -f "$ID.next"
printf '\n%s\n' "$(cat "$ID.next.pub")" >> "$FAKE_REMOTE/home/.ssh/authorized_keys"
cp "$ID.next.pub" "$SANDBOX/$N/next.pub"
run root@alpha.test
check "exit 0" [ "$STATUS" -eq 0 ]
check "the interrupted key was adopted" [ "$(blob "$ID.pub")" = "$(blob "$SANDBOX/$N/next.pub")" ]
check "private and public match" pair_matches "$ID"
refute "old key still authorized" remote_has "$OLD"
refute "identity.next left behind" [ -e "$ID.next" ]

new_case "resume: new key never installed is discarded, rotation restarts"
add_host alpha.test a; add_user root rsa 2048
ssh-keygen -q -t ed25519 -N "" -f "$ID.next"
cp "$ID.next.pub" "$SANDBOX/$N/next.pub"
run root@alpha.test
check "exit 0" [ "$STATUS" -eq 0 ]
refute "stale identity.next was adopted" [ "$(blob "$ID.pub")" = "$(blob "$SANDBOX/$N/next.pub")" ]
check "new key authorized" remote_has "$ID.pub"
refute "old key still authorized" remote_has "$OLD"

new_case "resume: neither key works, both are kept"
add_host alpha.test a; add_user root rsa 2048
ssh-keygen -q -t ed25519 -N "" -f "$ID.next"
: > "$FAKE_REMOTE/home/.ssh/authorized_keys"
run root@alpha.test
check "exit non-zero" [ "$STATUS" -ne 0 ]
check "identity kept" [ "$(blob "$ID.pub")" = "$(blob "$OLD")" ]
check "identity.next kept" [ -f "$ID.next" ]

new_case "interrupted local swap is completed"
add_host alpha.test a; add_user root ed25519
ssh-keygen -q -t ed25519 -N "" -f "$SANDBOX/$N/new"
cat "$SANDBOX/$N/new.pub" > "$FAKE_REMOTE/home/.ssh/authorized_keys"
mv "$SANDBOX/$N/new" "$ID"                      # private renamed ...
cp "$SANDBOX/$N/new.pub" "$ID.next.pub"         # ... crash before the public one
run --upgrade root@alpha.test
check "exit 0" [ "$STATUS" -eq 0 ]
check "private and public match" pair_matches "$ID"
refute "identity.next.pub left behind" [ -e "$ID.next.pub" ]

new_case "stray identity.next.pub that does not match is not adopted"
add_host alpha.test a; add_user root ed25519
ssh-keygen -q -t ed25519 -N "" -f "$SANDBOX/$N/stray"
cp "$SANDBOX/$N/stray.pub" "$ID.next.pub"
run --upgrade root@alpha.test
check "public key unchanged" [ "$(blob "$ID.pub")" = "$(blob "$OLD")" ]
refute "stray file left behind" [ -e "$ID.next.pub" ]

new_case "template-linked identities are skipped"
add_host alpha.test a; add_user root ed25519
mkdir -p "$STORE/templates/yubi"
mv "$ID" "$STORE/templates/yubi/id_ed25519"
ln -s "../../../templates/yubi/id_ed25519" "$ID"
run root@alpha.test
check "exit 0" [ "$STATUS" -eq 0 ]
check "reported skipped" grep -q "^skipped.*template-linked" <<<"$OUT"
check "symlink untouched" [ -L "$ID" ]

new_case "--older-than skips fresh keys"
add_host alpha.test a; add_user root rsa 2048
run --older-than 30 root@alpha.test
check "reported skipped" grep -q "^skipped.*not older than 30 days" <<<"$OUT"
check "key unchanged" [ "$(blob "$ID.pub")" = "$(blob "$OLD")" ]

new_case "--host --upgrade --json across several users"
add_host alpha.test a
add_user root rsa 2048; WEAK="$ID"
add_user deploy ed25519; STRONG="$ID"; cp "$STRONG.pub" "$SANDBOX/$N/strong.pub"
run --host alpha.test --upgrade --json --yes
check "exit 0" [ "$STATUS" -eq 0 ]
check "every stdout line is JSON" python3 -c 'import json,sys; [json.loads(l) for l in sys.stdin]' <<<"$OUT"
check "summary counts" [ "$(tail -1 <<<"$OUT")" = '{"ok":true,"rotated":1,"partial":0,"skipped":1,"planned":0,"failed":0}' ]
check "weak key upgraded" [ "$(keytype "$WEAK.pub")" = "ED25519" ]
check "strong key untouched" [ "$(blob "$STRONG.pub")" = "$(blob "$SANDBOX/$N/strong.pub")" ]

new_case "--all continues past a failing host"
add_host alpha.test a; add_user root rsa 2048; GOOD="$ID"
GOOD_REMOTE_HOSTKEY=$(cat "$FAKE_REMOTE/hostkey")
add_host beta.test b; add_user root rsa 2048
# The fake remote presents alpha's key, so beta fails pinning.
echo "$GOOD_REMOTE_HOSTKEY" > "$FAKE_REMOTE/hostkey"
run --all --json --yes
check "exit non-zero" [ "$STATUS" -ne 0 ]
check "summary counts" [ "$(tail -1 <<<"$OUT")" = '{"ok":false,"rotated":1,"partial":0,"skipped":0,"planned":0,"failed":1}' ]
check "healthy host rotated" [ "$(keytype "$GOOD.pub")" = "ED25519" ]

new_case "bulk rotation asks first; --dry-run and --yes do not"
add_host alpha.test a; add_user root rsa 2048
run --all
check "refused without a terminal or --yes" [ "$STATUS" -ne 0 ]
check "says how to proceed" grep -q -- "--yes" "$SANDBOX/$N/stderr"
check "nothing rotated" [ "$(blob "$ID.pub")" = "$(blob "$OLD")" ]
run --all --dry-run
check "a dry run needs no confirmation" [ "$STATUS" -eq 0 ]
run --all --yes
check "--yes rotates" [ "$STATUS" -eq 0 ]
check "--yes rotates" [ "$(keytype "$ID.pub")" = "ED25519" ]

# Which ssh clients count. By default each ssh on PATH, plus /usr/bin/ssh even
# when PATH leaves it out: tools that ignore PATH run it.
new_case "the ssh clients whose key types count"
mkdir -p "$SANDBOX/minpath"
for t in awk tr; do ln -s "$(command -v "$t")" "$SANDBOX/minpath/$t"; done
ln -s "$REPO_ROOT/tests/bash/stubs/ssh" "$SANDBOX/minpath/ssh"
# shellcheck disable=SC2016  # $1 belongs to the inner bash
clients=$(env -u SSHUK_SSH_CLIENTS PATH="$SANDBOX/minpath" "$BASH" -c 'source "$1/bin/_ssh-unique-key.inc.sh" && local_ssh_clients' _ "$REPO_ROOT" 2>/dev/null)
check "the ssh on PATH" grep -qxF "$SANDBOX/minpath/ssh" <<<"$clients"
if [ -x /usr/bin/ssh ]; then
    check "and /usr/bin/ssh, though PATH leaves it out" grep -qxF /usr/bin/ssh <<<"$clients"
fi
# shellcheck disable=SC2016  # $1 belongs to the inner bash
clients=$(SSHUK_SSH_CLIENTS="$SANDBOX/minpath/ssh:/nonexistent/ssh" "$BASH" -c 'source "$1/bin/_ssh-unique-key.inc.sh" && local_ssh_clients' _ "$REPO_ROOT" 2>/dev/null)
check "SSHUK_SSH_CLIENTS: exactly the programs it names that exist" [ "$clients" = "$SANDBOX/minpath/ssh" ]

# --type: exactly the type asked for, weaker ones included.
new_case "--type moves to a weaker type when asked"
add_host alpha.test a; add_user root ecdsa 384
echo "ecdsa-sha2-nistp384,ssh-ed25519,rsa-sha2-512" > "$FAKE_REMOTE/sigalgs"
run --dry-run --type ed25519 root@alpha.test
check "dry run: says it is a step down" grep -q "^planned.*weaker type asked for" <<<"$OUT"
check "dry run: key unchanged" cmp -s "$ID.pub" "$OLD"
run --type ed25519 root@alpha.test
check "exit 0" [ "$STATUS" -eq 0 ]
check "identity is now ed25519" [ "$(keytype "$ID.pub")" = "ED25519" ]
check "new key authorized" remote_has "$ID.pub"
refute "old key no longer authorized" remote_has "$OLD"

new_case "--type a host does not accept: refused, nothing changed"
add_host alpha.test a; add_user root ed25519
echo "ssh-ed25519" > "$FAKE_REMOTE/sigalgs"
run --type rsa root@alpha.test
check "fails" [ "$STATUS" -ne 0 ]
check "says why" grep -q "does not accept rsa" <<<"$OUT"
check "key unchanged" cmp -s "$ID.pub" "$OLD"
check "old key still authorized" remote_has "$OLD"

new_case "--type: bad values and conflicts are refused"
add_host alpha.test a; add_user root ed25519
run --type dsa root@alpha.test
check "an unknown type is refused" [ "$STATUS" -ne 0 ]
run --type ed25519 --upgrade root@alpha.test
check "--type with --upgrade is refused" [ "$STATUS" -ne 0 ]
check "key unchanged" cmp -s "$ID.pub" "$OLD"

# Post-quantum. A key type is used only when every ssh on this machine can
# load it (SSHUK_SSH_CLIENTS names them here). PQ_SSH is a real ssh that has
# the hybrid; OLD_SSH answers like an older one that does not.
PQ_SSH=""
here=$(cd "$REPO_ROOT/tests/bash/stubs" && pwd)
while IFS= read -r c; do
    [ "$(cd "$(dirname "$c")" && pwd)" = "$here" ] && continue
    "$c" -Q key 2>/dev/null | grep -qx ssh-mldsa44-ed25519 && { PQ_SSH="$c"; break; }
done < <(type -ap ssh; echo /usr/bin/ssh)
if [ -n "$PQ_SSH" ]; then
    PRE_PQ_PATH="$PATH"     # its ssh-keygen makes the hybrid keys below
    PATH="$REPO_ROOT/tests/bash/stubs:$(dirname "$PQ_SSH"):$PATH"; export PATH
    mkdir -p "$SANDBOX/old-ssh"; OLD_SSH="$SANDBOX/old-ssh/ssh"
    # shellcheck disable=SC2016  # $1/$2 belong to the script being written
    printf '#!/bin/sh\n# An older ssh: no post-quantum key types.\n[ "$1" = -Q ] || exit 1\n"%s" -Q "$2" | grep -v mldsa\n' "$PQ_SSH" > "$OLD_SSH"
    chmod 755 "$OLD_SSH"
    export SSHUK_SSH_CLIENTS="$PQ_SSH"

    new_case "post-quantum hybrid (ML-DSA-44 + Ed25519) when the server offers it"
    add_host alpha.test a; add_user root ed25519
    echo "ssh-mldsa44-ed25519,ssh-ed25519,ecdsa-sha2-nistp256,rsa-sha2-512" > "$FAKE_REMOTE/sigalgs"
    run --upgrade root@alpha.test
    check "exit 0" [ "$STATUS" -eq 0 ]
    check "ed25519 upgraded to the hybrid" [ "$(keytype "$ID.pub")" = "MLDSA44-ED25519" ]
    check "private and public match" pair_matches "$ID"
    check "new key authorized" remote_has "$ID.pub"
    refute "old ed25519 key still authorized" remote_has "$OLD"
    run --upgrade root@alpha.test
    check "a hybrid key is already the strongest" grep -q "^skipped.*already the strongest" <<<"$OUT"

    new_case "no hybrid when the server does not offer it"
    add_host alpha.test a; add_user root ed25519
    run --upgrade root@alpha.test
    check "skipped: ed25519 is the best this server takes" grep -q "^skipped.*already the strongest" <<<"$OUT"

    new_case "a server that advertises the hybrid but rejects it: back to ed25519"
    add_host alpha.test a; add_user root rsa 2048
    echo "ssh-mldsa44-ed25519,ssh-ed25519,rsa-sha2-512" > "$FAKE_REMOTE/sigalgs"
    echo "MLDSA44-ED25519" > "$FAKE_REMOTE/reject_types"
    run root@alpha.test
    check "exit 0" [ "$STATUS" -eq 0 ]
    check "fell back to ed25519" [ "$(keytype "$ID.pub")" = "ED25519" ]
    refute "rejected hybrid key left on the server" grep -q "^ssh-mldsa44-ed25519 " "$FAKE_REMOTE/home/.ssh/authorized_keys"

    export SSHUK_SSH_CLIENTS="$PQ_SSH:$OLD_SSH"
    new_case "no hybrid when another ssh on this machine cannot load it"
    add_host alpha.test a; add_user root rsa 2048
    echo "ssh-mldsa44-ed25519,ssh-ed25519,rsa-sha2-512" > "$FAKE_REMOTE/sigalgs"
    run root@alpha.test
    check "exit 0" [ "$STATUS" -eq 0 ]
    check "ed25519, not the hybrid" [ "$(keytype "$ID.pub")" = "ED25519" ]
    run --upgrade root@alpha.test
    check "--upgrade: ed25519 is already the best every ssh here can use" grep -q "^skipped.*already the strongest" <<<"$OUT"
    check "--upgrade: says the hybrid was skipped, and which ssh cannot load it" grep -qF "mldsa44-ed25519 skipped: $OLD_SSH cannot load it" <<<"$OUT"

    # An ssh that has the hybrid only under the other name (as Apple's
    # OpenSSH 10.5 does): a different key type, so it cannot load ours.
    DRAFT_SSH="$SANDBOX/old-ssh/ssh-draft"
    # shellcheck disable=SC2016  # $1/$2 belong to the script being written
    printf '#!/bin/sh\n[ "$1" = -Q ] || exit 1\n"%s" -Q "$2" | sed "/mldsa/s/\\$/@openssh.com/"\n' "$PQ_SSH" > "$DRAFT_SSH"
    chmod 755 "$DRAFT_SSH"
    SSHUK_SSH_CLIENTS="$PQ_SSH:$DRAFT_SSH"
    new_case "no hybrid when another ssh here has it only under the other name"
    add_host alpha.test a; add_user root rsa 2048
    echo "ssh-mldsa44-ed25519,ssh-ed25519,rsa-sha2-512" > "$FAKE_REMOTE/sigalgs"
    run --dry-run --upgrade root@alpha.test
    check "dry run: plans ed25519" grep -q "^planned.*-> ed25519 .*would upgrade" <<<"$OUT"
    check "dry run: names the other key type" grep -qF "$DRAFT_SSH cannot load it (it has only ssh-mldsa44-ed25519@openssh.com, a different key type)" <<<"$OUT"
    SSHUK_SSH_CLIENTS="$PQ_SSH:$OLD_SSH"

    new_case "a hybrid key another ssh here cannot load is replaced, even by a weaker type"
    add_host alpha.test a; add_user root ssh-mldsa44-ed25519
    echo "ssh-mldsa44-ed25519,ssh-ed25519,rsa-sha2-512" > "$FAKE_REMOTE/sigalgs"
    run --dry-run --upgrade root@alpha.test
    check "dry run: says why" grep -q "^planned.*some ssh on this machine cannot load" <<<"$OUT"
    run --upgrade root@alpha.test
    check "exit 0" [ "$STATUS" -eq 0 ]
    check "now ed25519" [ "$(keytype "$ID.pub")" = "ED25519" ]
    check "new key authorized" remote_has "$ID.pub"
    refute "hybrid key no longer authorized" remote_has "$OLD"

    new_case "--type the hybrid, while another ssh here cannot load it: refused"
    add_host alpha.test a; add_user root ed25519
    echo "ssh-mldsa44-ed25519,ssh-ed25519" > "$FAKE_REMOTE/sigalgs"
    run --type mldsa44-ed25519 root@alpha.test
    check "fails" [ "$STATUS" -ne 0 ]
    check "names the ssh that cannot" grep -qF "$OLD_SSH" <<<"$OUT"
    check "key unchanged" cmp -s "$ID.pub" "$OLD"
    unset SSHUK_SSH_CLIENTS
    export PATH="$PRE_PQ_PATH"
else
    echo "  [SKIP] this OpenSSH has no ssh-mldsa44-ed25519: post-quantum rotation not tested"
fi

new_case "stored host keys in the old two-column format"
add_host alpha.test a; add_user root rsa 2048
awk '{print $2" "$3}' "$UUID_PATH/known_host_keys" > "$UUID_PATH/kh.tmp" && mv "$UUID_PATH/kh.tmp" "$UUID_PATH/known_host_keys"
run root@alpha.test
check "exit 0 (no false host-key mismatch)" [ "$STATUS" -eq 0 ]
check "rotated" [ "$(keytype "$ID.pub")" = "ED25519" ]

new_case "--all uses a host name that answers, not the first in sort order"
add_host alpha.test a; add_user root rsa 2048
ln -s "$UUID_PATH" "$STORE/by-host/aaa-stale.test"
echo "aaa-stale.test" > "$FAKE_REMOTE/unreachable"
run --all --yes --json
check "exit 0" [ "$STATUS" -eq 0 ]
check "rotated through the name that answers" grep -q '"target":"root@alpha.test","status":"rotated"' <<<"$OUT"
check "rotated" [ "$(keytype "$ID.pub")" = "ED25519" ]

new_case "legacy <uuid> <user> form still works"
add_host alpha.test a; add_user root rsa 2048
run "$(basename "$UUID_PATH")" root
check "exit 0" [ "$STATUS" -eq 0 ]
check "identity is now ed25519" [ "$(keytype "$ID.pub")" = "ED25519" ]

new_case "hostile arguments are rejected before any connection"
add_host alpha.test a; add_user root rsa 2048
for bad in 'root@alpha.test;id' '-oProxyCommand=x@alpha.test' 'root@../alpha' 'ro ot@alpha.test' \
    '..@alpha.test' 'root@..' 'root@-alpha.test' $'root@alpha.test\nx' ''; do
    run "$bad"
    check "rejects '$bad'" [ "$STATUS" -ne 0 ]
done
run --host '../alpha.test'
check "rejects path-like --host" [ "$STATUS" -ne 0 ]
run --older-than 3x --all
check "rejects non-numeric --older-than" [ "$STATUS" -ne 0 ]
check "no connection was attempted" [ ! -s "$FAKE_REMOTE/log" ]

new_case "remote remove refuses to drop the key it must keep"
mkdir -p "$SANDBOX/$N/h/.ssh"
AK="$SANDBOX/$N/h/.ssh/authorized_keys"
printf 'ssh-rsa AAAAOLD old\n' > "$AK"
eval "$(grep '^REMOTE_REMOVE=' "$REPO_ROOT/bin/_ssh-unique-key.inc.sh")"
printf 'ssh-rsa AAAAOLD\nssh-ed25519 AAAANEW\n' | HOME="$SANDBOX/$N/h" sh -c "$REMOTE_REMOVE"
check "exit 3" [ "$?" -eq 3 ]
check "authorized_keys untouched" grep -q "AAAAOLD" "$AK"
refute "temp file left behind" ls "$AK".rotate.*

export HOME="$REAL_HOME"
exit "$rc"
