#!/bin/bash
# ssh-list and ssh-doctor against sandbox installations. No network: ssh is
# only asked to parse configs (-G). Both commands must never change the store.
set -u
REPO_ROOT=${REPO_ROOT:-$(cd "$(dirname "$0")/../.." && pwd)}
REAL_HOME="$HOME"; REAL_PATH="$PATH"
SANDBOX=$(mktemp -d /tmp/sshuk-ld.XXXXXX)
trap 'rm -rf "$SANDBOX"' EXIT
unset SSH_AUTH_SOCK

rc=0
CASE=""
fail() { echo "  FAIL [$CASE] $*" >&2; rc=1; }
check() { local what="$1"; shift; "$@" >/dev/null 2>&1 || fail "$what"; }
refute() { local what="$1"; shift; if "$@" >/dev/null 2>&1; then fail "$what"; fi; }

blob() { awk '{print $1" "$2}' "$1"; }
sha() { printf '%s' "$1" | shasum -a 256 | awk '{print $1}'; }
# shellcheck disable=SC2012  # only the mode column is read
snapshot() { (cd "$STORE" && find . -path ./conn -prune -o -print | sort | while read -r f; do printf '%s %s\n' "$(ls -ld "$f" | awk '{print $1}')" "$f"; done; cat history.jsonl 2>/dev/null) | shasum | awk '{print $1}'; }

N=0
new_case() {
    CASE="$1"; N=$((N + 1))
    export HOME="$SANDBOX/$N"
    mkdir -p "$HOME/.ssh"; chmod 700 "$HOME/.ssh"
    export PATH="$HOME/bin:$REAL_PATH"
    STORE="$HOME/.ssh/unique_keys"
    "$REPO_ROOT/install.sh" >"$SANDBOX/install.$N" 2>&1 || fail "install failed"
}
# add_host CHAR NAME... ; then add_login USER TYPE [BITS]
add_host() {
    local c="$1" name; shift
    ssh-keygen -q -t ed25519 -N "" -f "$SANDBOX/$N.hk_$c"
    HKEY="$SANDBOX/$N.hk_$c.pub"
    HDIR="$STORE/host-uuid/$(sha "$(blob "$HKEY")")"
    (umask 077 && mkdir -p "$HDIR")
    echo "$1 $(blob "$HKEY")" > "$HDIR/known_host_keys"; : > "$HDIR/config"
    for name in "$@"; do ln -s "$HDIR" "$STORE/by-host/$name"; done
    ( source "$STORE/bin/_ssh-unique-key.inc.sh"; write_host_pin "$HDIR"; index_host_keys "$HDIR" )
}
add_login() {
    (umask 077 && mkdir -p "$HDIR/$1")
    if [ -n "${3:-}" ]; then ssh-keygen -q -t "$2" -b "$3" -N "" -C "$1" -f "$HDIR/$1/identity"
    else ssh-keygen -q -t "$2" -N "" -C "$1" -f "$HDIR/$1/identity"; fi
}
doctor() { OUT=$(ssh-doctor </dev/null 2>&1); STATUS=$?; }
list() { OUT=$(ssh-list "$@" </dev/null 2>&1); STATUS=$?; }
# shellcheck disable=SC2329  # called through check/refute
has_fail() { grep -q "\[FAIL\] .*$1" <<<"$OUT"; }
# shellcheck disable=SC2329  # called through check/refute
has_warn() { grep -q "\[warn\] .*$1" <<<"$OUT"; }

# --- ssh-doctor -----------------------------------------------------------------
new_case "doctor: a healthy installation"
add_host a alpha.test alias.test; add_login root ed25519
before=$(snapshot)
doctor
check "exit 0" [ "$STATUS" -eq 0 ]
check "all good" grep -q "All good" <<<"$OUT"
check "counts the store" grep -q "1 hosts, 2 names, 1 logins" <<<"$OUT"
check "store untouched" [ "$(snapshot)" = "$before" ]

new_case "doctor: broken pieces are failures, each with a fix"
add_host a alpha.test; add_login root ed25519
A_DIR="$HDIR"
add_host b beta.test; add_login root ed25519
B_DIR="$HDIR"
echo "* ssh-ed25519 AAAAstale" > "$A_DIR/known_hosts.pin"
rm -f "$STORE/by-key/$(sha "$(blob "$HKEY")")"
chmod 644 "$B_DIR/root/identity"
ln -s "$STORE/host-uuid/$(printf '%064d' 0 | tr 0 c)" "$STORE/by-host/gone.test"
echo "x y" > "$STORE/rehost.journal"
before=$(snapshot)
doctor
check "exit 1" [ "$STATUS" -eq 1 ]
check "stale pin" has_fail "alpha.test: pin files missing or out of date"
check "missing index entry" has_fail "beta.test: not found by its host key"
check "open private key" has_fail "root@beta.test: private key is readable by others"
check "dangling name" has_fail "name gone.test points at a host that is gone"
check "interrupted host-key change" has_fail "host-key change was interrupted"
check "every failure says what to do" [ "$(grep -c '\[FAIL\]' <<<"$OUT")" -eq "$(grep -A1 '\[FAIL\]' <<<"$OUT" | grep -c -- '->')" ]
check "store untouched" [ "$(snapshot)" = "$before" ]

new_case "doctor: config problems"
add_host a alpha.test; add_login root ed25519
CFG="$HOME/.ssh/config"; cp "$CFG" "$SANDBOX/$N.cfg"
rm -f "$STORE/bin/ssh-unique-key-conn"
doctor
check "missing helper is a failure" has_fail "names a helper that is missing"
cp "$SANDBOX/$N.cfg" "$CFG"
printf '# --- SSH-UNIQUE-KEY START ---\nHost keepme\n' > "$CFG"
doctor
check "damaged block is a failure" has_fail "block is damaged"
printf '# --- SSH-UNIQUE-KEY START ---\nInclude %s/by-key/%%K/trusted.conf\n# --- SSH-UNIQUE-KEY END ---\n' "$STORE" > "$CFG"
doctor
check "old %K block is a failure" has_fail "old %K version"
check "and so is the parse error it causes" has_fail "ssh cannot parse it"
printf 'Host keepme\n' > "$CFG"
doctor
check "no block is a failure" has_fail "has no ssh-unique-key block"
check "exit 1" [ "$STATUS" -eq 1 ]

new_case "doctor: things to know about are warnings"
add_host a alpha.test; add_login root ed25519; add_login old rsa 2048
touch "$HDIR/root/identity.next"
mkdir -p "$STORE/by-host/handmade.test/admin"
ln -s "$HDIR" "$HDIR/$(basename "$HDIR")"
printf '\nIdentityFile ~/.ssh/id_shared\n' >> "$HOME/.ssh/config"
chmod 755 "$STORE"
doctor
check "exit 0" [ "$STATUS" -eq 0 ]
check "weak key, with the command that fixes it" has_warn "old@alpha.test: weak key (rsa-2048)"
check "weak key, with the command that fixes it" grep -q "ssh-user-rotate --upgrade old@alpha.test" <<<"$OUT"
check "unfinished rotation" has_warn "root@alpha.test: an identity rotation is unfinished"
check "hand-made entry" has_warn "handmade.test: hand-made entry"
check "stray link" has_warn "1 host(s) contain a stray link"
check "shared key" has_warn "id_shared"
check "open store dir behind a private ~/.ssh" has_warn "store directories open to others"
refute "the stray link counted as a login" grep -q "logins" <<<"$(grep '\[warn\]' <<<"$OUT" | grep "$(basename "$HDIR")@")"
chmod 755 "$HOME/.ssh"
doctor
check "open store dir behind an open ~/.ssh is a failure" has_fail "store directories open to others"
chmod 700 "$HOME/.ssh"

new_case "install repairs what doctor reports as reinstall-fixable"
add_host a alpha.test; add_login root ed25519
ln -s "$HDIR" "$HDIR/$(basename "$HDIR")"
echo "* ssh-ed25519 AAAAstale" > "$HDIR/known_hosts.pin"
chmod 755 "$STORE"; mkdir -p "$STORE/tmp"; chmod 755 "$STORE/tmp"
"$REPO_ROOT/install.sh" >/dev/null 2>&1
doctor
check "exit 0" [ "$STATUS" -eq 0 ]
check "all good" grep -q "All good" <<<"$OUT"
refute "stray link left" [ -L "$HDIR/$(basename "$HDIR")" ]
check "store directory is 700" [ "$(stat -c %a "$STORE" 2>/dev/null || stat -f %Lp "$STORE")" = "700" ]

# --- ssh-list -------------------------------------------------------------------
new_case "list: hosts, names, logins and what needs attention"
add_host a alpha.test alias1.test alias2.test; add_login root ed25519; add_login old rsa 2048
A_DIR="$HDIR"
ln -s "$HDIR" "$HDIR/$(basename "$HDIR")"
add_host b beta.test
(umask 077 && mkdir -p "$STORE/templates/yubi" "$HDIR/deploy")
ssh-keygen -q -t ed25519 -N "" -f "$STORE/templates/yubi/id_ed25519"
ln -s "../../../templates/yubi/id_ed25519" "$HDIR/deploy/identity"
ln -s "../../../templates/yubi/id_ed25519.pub" "$HDIR/deploy/identity.pub"
rm -f "$HDIR/pinned.conf"
mkdir -p "$STORE/by-host/handmade.test/admin"
ssh-keygen -q -t ed25519 -N "" -f "$STORE/by-host/handmade.test/admin/identity"
before=$(snapshot)
list
check "exit 0" [ "$STATUS" -eq 0 ]
# Names are listed alphabetically: alias1.test comes before alpha.test.
check "first name and alias count" grep -qE '^alias1\.test \(\+2\) +(old|root) ' <<<"$OUT"
check "key type" grep -qE ' root +ed25519 ' <<<"$OUT"
check "weak key flagged" grep -qE ' old +rsa-2048 .*weak' <<<"$OUT"
check "template login" grep -qE ' deploy +template:yubi ' <<<"$OUT"
check "unpinned host flagged" grep -qE '^beta\.test .*not pinned' <<<"$OUT"
check "hand-made entry listed" grep -qE '^handmade\.test +admin .*hand-made' <<<"$OUT"
refute "stray link listed as a user" grep -q "$(basename "$A_DIR")" <<<"$OUT"
list --weak
check "--weak shows the weak login" grep -qE ' old +rsa-2048' <<<"$OUT"
refute "--weak shows strong logins" grep -qE ' root +ed25519' <<<"$OUT"
list --json
check "--json is one valid object per line" python3 -c 'import json,sys; [json.loads(l) for l in sys.stdin]' <<<"$OUT"
check "--json carries all names" python3 -c 'import json,sys; r=[json.loads(l) for l in sys.stdin]; a=[x for x in r if "alpha.test" in x["names"]][0]; assert sorted(a["names"])==["alias1.test","alias2.test","alpha.test"]; assert any(l["weak"] for l in a["logins"])' <<<"$OUT"
list alpha.test
check "detail: all names" grep -q "alias1.test alias2.test alpha.test" <<<"$OUT"
check "detail: host-key fingerprint" grep -q "$(ssh-keygen -l -f "$SANDBOX/$N.hk_a.pub" | awk '{print $2}')" <<<"$OUT"
check "detail: pinned" grep -q "pinned: *yes" <<<"$OUT"
list nothere.test
check "unknown host is an error" [ "$STATUS" -ne 0 ]
list '../x'
check "hostile name refused" [ "$STATUS" -ne 0 ]
check "store untouched" [ "$(snapshot)" = "$before" ]

new_case "doctor: a host config this ssh rejects (e.g. ssh-dss after OpenSSH 10)"
add_host a alpha.test; add_login root ed25519
printf 'Ciphers +no-such-cipher\n' >> "$HDIR/config"
doctor
check "fails" [ "$STATUS" -ne 0 ]
check "fails" has_fail "alpha.test: this ssh rejects its config"
check "names the bad option" grep -q "no-such-cipher" <<<"$OUT"

new_case "the key ladder: ECDSA ranked by curve, as OpenSSH orders them"
add_host a alpha.test
add_login p384 ecdsa 384; add_login ed ed25519; add_login p256 ecdsa 256; add_login p521 ecdsa 521
list --json
check "P-384 45 > Ed25519 40 > P-256 30 > P-521 28, all upgradable" python3 -c 'import json,sys
d={l["user"]: l for x in map(json.loads, sys.stdin) for l in x["logins"]}
assert [d[u]["rank"] for u in ("p384","ed","p256","p521")] == [45,40,30,28], d
assert all(d[u]["upgradable"] for u in d)' <<<"$OUT"
list
check "curve shown" grep -qE ' p384 +ecdsa-384 ' <<<"$OUT"
check "curve shown" grep -qE ' p256 +ecdsa-256 ' <<<"$OUT"
list --weak
refute "no ECDSA curve is weak" grep -q "ecdsa" <<<"$OUT"

new_case "the key ladder: post-quantum on top, the rest upgradable"
add_host a alpha.test; add_login root ed25519
add_host b beta.test
# This machine's only ssh, for the key types it may use (see local_ssh_clients).
export SSHUK_SSH_CLIENTS
SSHUK_SSH_CLIENTS=$(command -v ssh)
if ssh -Q key 2>/dev/null | grep -qx ssh-mldsa44-ed25519; then
    add_login pq mldsa44-ed25519
    list
    check "hybrid key named" grep -qE ' pq +mldsa44-ed25519 .*post-quantum' <<<"$OUT"
    list --upgradable
    check "--upgradable shows the ed25519 login" grep -qE ' root +ed25519' <<<"$OUT"
    refute "--upgradable shows the hybrid login" grep -qE ' pq +mldsa44' <<<"$OUT"
    list --json
    check "--json carries rank and upgradable" python3 -c 'import json,sys
r=[l for x in map(json.loads, sys.stdin) for l in x["logins"]]
d={l["user"]: l for l in r}
assert d["pq"]["rank"] == 50 and d["pq"]["upgradable"] is False
assert d["root"]["rank"] == 40 and d["root"]["upgradable"] is True' <<<"$OUT"
    doctor
    check "doctor: still all good" [ "$STATUS" -eq 0 ]
    check "doctor: still all good" grep -q "All good" <<<"$OUT"
    check "doctor: counts the one login below the hybrid" grep -q "\[info\] 1 login(s) could move to the post-quantum hybrid" <<<"$OUT"

    # A second, older ssh on this machine cannot load the hybrid key.
    OLD_SSH="$SANDBOX/old-ssh"
    # shellcheck disable=SC2016  # $1/$2 belong to the script being written
    printf '#!/bin/sh\n[ "$1" = -Q ] || exit 1\n"%s" -Q "$2" | grep -v mldsa\n' "$SSHUK_SSH_CLIENTS" > "$OLD_SSH"
    chmod 755 "$OLD_SSH"
    SSHUK_SSH_CLIENTS="$SSHUK_SSH_CLIENTS:$OLD_SSH" doctor
    check "doctor: warns about a key another ssh here cannot load" has_warn "pq@beta.test: mldsa44-ed25519 key, which $OLD_SSH cannot load"
    check "doctor: says how to fix it" grep -qF -- "-> ssh-user-rotate pq@beta.test" <<<"$OUT"
    refute "doctor: no hybrid hint when not every ssh here can use it" grep -q "could move to the post-quantum" <<<"$OUT"
    check "doctor: says why the hybrid is not used" grep -qF "mldsa44-ed25519 is not used: $OLD_SSH cannot load it" <<<"$OUT"
else
    add_login other ed25519
    list --upgradable
    check "--upgradable shows ed25519 logins" grep -qE ' root +ed25519' <<<"$OUT"
    doctor
    refute "doctor: no hybrid hint when this ssh cannot make one" grep -q "post-quantum" <<<"$OUT"
fi
unset SSHUK_SSH_CLIENTS

new_case "doctor: a link an older ssh-new left inside a hand-made entry"
add_host a alpha.test; add_login root ed25519
(umask 077 && mkdir -p "$STORE/by-host/hand.test/admin")
ln -s "$HDIR" "$STORE/by-host/hand.test/$(basename "$HDIR")"
doctor
check "still no failure" [ "$STATUS" -eq 0 ]
check "warns about the link, naming the host" has_warn "hand.test: contains a link to host $(basename "$HDIR" | cut -c1-8)"

new_case "list: empty store"
list
check "exit 0" [ "$STATUS" -eq 0 ]
check "only the header" [ "$(grep -c . <<<"$OUT")" -eq 1 ]

export HOME="$REAL_HOME" PATH="$REAL_PATH"
exit "$rc"
