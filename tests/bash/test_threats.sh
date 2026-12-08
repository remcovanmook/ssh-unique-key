#!/bin/bash
# Threat-model regression tests (ARCHITECTURE.md §2; REFACTOR.md Phase 6).
# Each case names the threat it guards and fails if that defence regresses.
#
#   A  every host gets its own key
#   B  nothing in one host's directory matches another's, and the public key
#      names neither the local user nor this machine
#   C  a host that presents other host keys than the ones stored is refused,
#      and the store is left exactly as it was
#   D  after every operation: every directory 0700, every private key 0600,
#      nothing group- or world-writable, nothing else readable by others
#   W1 a scan that sees only some of a host's keys never makes a second host
#
# No network and no sshd: ssh and ssh-keyscan are the test doubles in
# tests/bash/stubs and tests/bash/stubs-keyscan, so this runs everywhere.
# Threat E is tests/python/test_threat_web.py; F is test_vendor_tamper.sh.
set -u
REPO_ROOT=${REPO_ROOT:-$(cd "$(dirname "$0")/../.." && pwd)}
REAL_PATH="$PATH"
S=$(mktemp -d /tmp/sshuk-th.XXXXXX) && S=$(cd "$S" && pwd -P)   # macOS: /tmp is /private/tmp
trap 'rm -rf "$S"' EXIT
unset SSH_AUTH_SOCK

rc=0; CASE=""
exec 3>&2
fail() { echo "  FAIL [$CASE] $*" >&3; rc=1; }
check() { local what="$1"; shift; "$@" >/dev/null 2>&1 || fail "$what"; }
refute() { local what="$1"; shift; if "$@" >/dev/null 2>&1; then fail "$what"; fi; }

export HOME="$S/home"; mkdir -p "$HOME/.ssh"; chmod 700 "$HOME/.ssh"
export PATH="$HOME/bin:$REAL_PATH"
K="$HOME/.ssh/unique_keys"
"$REPO_ROOT/install.sh" >"$S/install.out" 2>&1 || { echo "  FAIL install"; cat "$S/install.out"; exit 1; }
# From here on ssh and ssh-keyscan are the test doubles.
export PATH="$REPO_ROOT/tests/bash/stubs:$REPO_ROOT/tests/bash/stubs-keyscan:$HOME/bin:$REAL_PATH"
# The ssh double needs a remote even for local work (ssh -G); this one has no host.
export FAKE_REMOTE="$S/remote_none"; mkdir -p "$FAKE_REMOTE/home"; : > "$FAKE_REMOTE/hostkey"

# server NAME TYPE... — a fake server with a host key of each TYPE. Its scan
# lists them all; it presents the first one on a connection.
server() {
    local n="$1" t; shift
    rm -f "$S/scan_$n"; mkdir -p "$S/remote_$n/home/.ssh"
    for t in "$@"; do
        [ -f "$S/hk_${n}_$t" ] || ssh-keygen -q -t "$t" -N "" -f "$S/hk_${n}_$t"
        awk '{print $1" "$2}' "$S/hk_${n}_$t.pub" >> "$S/scan_$n"
    done
    head -1 "$S/scan_$n" > "$S/remote_$n/hostkey"
}
# answers NAME TYPE... — from now on NAME presents only these of its keys.
answers() {
    local n="$1" t; shift
    rm -f "$S/scan_$n"
    for t in "$@"; do awk '{print $1" "$2}' "$S/hk_${n}_$t.pub" >> "$S/scan_$n"; done
    head -1 "$S/scan_$n" > "$S/remote_$n/hostkey"
}
# provision [OPTION...] USER@NAME — ssh-new against the fake server NAME.
provision() {
    local dest="${*: -1}" n
    n="${dest#*@}"; n="${n%.test}"
    FAKE_SCAN="$S/scan_$n" FAKE_REMOTE="$S/remote_$n" ssh-new --no-connect "$@" >"$S/last.out" 2>&1 </dev/null; STATUS=$?
}
host_dir() { cd "$K/by-host/$1" 2>/dev/null && pwd -P; }
blob() { awk '{print $1" "$2}' "$1"; }
# The store minus what changes on every run (the log, per-connection state).
snapshot() {
    (cd "$K" && find . \( -path ./conn -o -path ./tmp \) -prune -o -print | LC_ALL=C sort |
        while IFS= read -r f; do
            if [ -L "$f" ]; then printf 'L %s -> %s\n' "$f" "$(readlink "$f")"
            elif [ -f "$f" ]; then [ "$f" = ./history.jsonl ] || printf 'F %s %s\n' "$f" "$(shasum -a 256 < "$f")"
            else printf 'D %s\n' "$f"; fi
        done) | shasum -a 256
}

# --- D: permissions, checked after every operation ---------------------------
# Directories: 0700, with no exception. Private keys (an identity or a
# template key without .pub): 0600. Nothing is writable by group or others.
# Readable by others: only public keys, known_host_keys, and the installed
# program under bin/ and lib/ (code, no secrets).
# shellcheck disable=SC2329  # called through check
perms_ok() {
    local bad
    bad=$(
        find "$K" -type d ! -perm 0700
        find "$K" -type f \( -name identity -o -name 'id_*' \) ! -name '*.pub' ! -perm 0600
        find "$K" \( -type f -o -type d \) -perm -0002
        find "$K" \( -type f -o -type d \) -perm -0020
        find "$K" \( -path "$K/bin" -o -path "$K/lib" \) -prune -o \
            -type f ! -name '*.pub' ! -name known_host_keys -perm -0004 -print
    )
    [ -z "$bad" ] && return 0
    printf '%s\n' "$bad" | sed "s|^$K|    store|" >&3
    return 1
}
after() { local was="$CASE"; CASE="D: permissions after $1"; check "store permissions" perms_ok; CASE="$was"; }

after "install"

# --- A: per-host uniqueness ----------------------------------------------------
CASE="A: every host gets its own key"
server a ed25519; server b ed25519
provision root@a.test; check "a.test provisioned" [ "$STATUS" -eq 0 ]
after "ssh-new root@a.test"
provision root@b.test; check "b.test provisioned" [ "$STATUS" -eq 0 ]
provision deploy@a.test; check "a second login on a.test provisioned" [ "$STATUS" -eq 0 ]
after "ssh-new for a second host and a second login"
DA=$(host_dir a.test); DB=$(host_dir b.test)
check "a.test has a directory" [ -n "$DA" ]
check "b.test has a directory" [ -n "$DB" ]
check "the two hosts have different directories" [ "$DA" != "$DB" ]
check "root@a.test has a key" [ -f "$DA/root/identity.pub" ]
check "root@b.test has a key" [ -f "$DB/root/identity.pub" ]
check "deploy@a.test has a key" [ -f "$DA/deploy/identity.pub" ]
CASE="A: every host gets its own key"
check "three logins, three different public keys" \
    [ "$( { blob "$DA/root/identity.pub"; blob "$DB/root/identity.pub"; blob "$DA/deploy/identity.pub"; } | sort -u | wc -l)" -eq 3 ]
refute "root@a.test and root@b.test do not share a private key" cmp -s "$DA/root/identity" "$DB/root/identity"
refute "root@a.test and deploy@a.test do not share a private key" cmp -s "$DA/root/identity" "$DA/deploy/identity"

# --- B: no correlation ------------------------------------------------------------
CASE="B: nothing in one host's directory appears in another's"
# Empty files (a host config with no options yet) carry nothing to match.
same=""
while IFS= read -r f; do
    while IFS= read -r g; do
        cmp -s "$f" "$g" && same="$same ${f#"$DA"/}=${g#"$DB"/}"
    done < <(find "$DB" -type f -size +0)
done < <(find "$DA" -type f -size +0)
check "no file of a.test equals a file of b.test:$same" [ -z "$same" ]
CASE="B: the public key names neither this user nor this machine"
me=$(id -un); here=$(hostname | cut -d. -f1)
for p in "$DA/root/identity.pub" "$DB/root/identity.pub" "$DA/deploy/identity.pub"; do
    comment=$(awk '{$1=""; $2=""; sub(/^  /, ""); print}' "$p")
    case "$me" in root|deploy) ;; *) refute "${p#"$K"/} comment names $me" grep -qiF -- "$me" <<<"$comment" ;; esac
    refute "${p#"$K"/} comment names $here" grep -qiF -- "$here" <<<"$comment"
done

# --- C: MITM on re-engagement ---------------------------------------------------
CASE="C: plain ssh to a provisioned host is pinned to the stored keys"
# -F: ssh finds ~/.ssh/config through the account, not $HOME, and must
# never read the real one here.
G=$(ssh -F "$HOME/.ssh/config" -G root@a.test 2>/dev/null </dev/null)
check "StrictHostKeyChecking yes" grep -qx 'stricthostkeychecking true' <<<"$G"
check "only the host's own pin file" grep -qxF "userknownhostsfile $DA/known_hosts.pin" <<<"$G"
check "no global known_hosts" grep -qx 'globalknownhostsfile /dev/null' <<<"$G"
check "only the host's own key is offered" grep -qx 'identitiesonly yes' <<<"$G"
check "no agent" grep -qx 'identityagent none' <<<"$G"

cp "$DA/known_host_keys" "$S/a.kh"; before=$(snapshot); hosts=$(find "$K/host-uuid" -mindepth 1 -maxdepth 1 | wc -l)
mitm_refused() { # WHAT — the run just made must have changed nothing
    check "ssh-new refuses ($1)" [ "$STATUS" -ne 0 ]
    check "stored host keys untouched ($1)" cmp -s "$S/a.kh" "$DA/known_host_keys"
    check "store unchanged ($1)" [ "$(snapshot)" = "$before" ]
    check "no new host ($1)" [ "$(find "$K/host-uuid" -mindepth 1 -maxdepth 1 | wc -l)" -eq "$hosts" ]
}
CASE="C: a host that presents a different key is refused"
rm -f "$S/hk_a_ed25519"*; server a ed25519          # an impostor: a new key under the old name
provision root@a.test; mitm_refused "existing login"
provision ops@a.test; mitm_refused "new login on a known host"
after "a refused ssh-new"
CASE="C: a host that presents an extra key besides the stored one is refused"
# a.test answers with the stored key, plus one more it never had.
awk '{print $2" "$3}' "$S/a.kh" > "$S/scan_a"; cp "$S/scan_a" "$S/remote_a/hostkey"
ssh-keygen -q -t ecdsa -N "" -f "$S/hk_a_ecdsa"; awk '{print $1" "$2}' "$S/hk_a_ecdsa.pub" >> "$S/scan_a"
provision root@a.test; mitm_refused "stored key plus an unknown one"

# --- W1: a partial scan ------------------------------------------------------------
CASE="W1: a scan with only some of the host's keys never makes a new host"
server w ed25519 ecdsa rsa
provision root@w.test; check "w.test provisioned" [ "$STATUS" -eq 0 ]
DW=$(host_dir w.test); cp "$DW/root/identity" "$S/w.id"
before=$(snapshot); hosts=$(find "$K/host-uuid" -mindepth 1 -maxdepth 1 | wc -l)
answers w rsa
provision root@w.test
check "ssh-new refuses" [ "$STATUS" -ne 0 ]
check "store unchanged" [ "$(snapshot)" = "$before" ]
check "no new host" [ "$(find "$K/host-uuid" -mindepth 1 -maxdepth 1 | wc -l)" -eq "$hosts" ]
check "the name still points at the same host" [ "$(host_dir w.test)" = "$DW" ]
check "the login keeps its key" cmp -s "$S/w.id" "$DW/root/identity"
answers w ed25519 ecdsa rsa
provision root@w.test; check "the full key set is accepted again" [ "$STATUS" -eq 0 ]
check "still the same host" [ "$(host_dir w.test)" = "$DW" ]

# --- D: the remaining operations ----------------------------------------------------
ssh-conf b.test port 2222 >"$S/last.out" 2>&1 </dev/null; check "ssh-conf works" [ "$?" -eq 0 ]
after "ssh-conf"
ssh-template create work >"$S/last.out" 2>&1 </dev/null; check "template created" [ "$?" -eq 0 ]
ssh-template generate-keys work >"$S/last.out" 2>&1 </dev/null; check "template keys generated" [ "$?" -eq 0 ]
after "ssh-template create and generate-keys"
server t ed25519
provision --template work root@t.test; check "provisioned with a template" [ "$STATUS" -eq 0 ]
provision --comment "Prod box" deploy@t.test; check "provisioned with a notice" [ "$STATUS" -eq 0 ]
after "ssh-new --template and --comment"
fp=$(ssh-keygen -l -f "$S/hk_b_ed25519.pub" | awk '{print $2}')
rm -f "$S/hk_b_ed25519"*; server b ed25519
newfp=$(ssh-keygen -l -f "$S/hk_b_ed25519.pub" | awk '{print $2}')
FAKE_SCAN="$S/scan_b" FAKE_REMOTE="$S/remote_b" ssh-host-rotate --expect "$newfp" b.test >"$S/last.out" 2>&1 </dev/null
check "ssh-host-rotate accepts the expected key ($fp -> $newfp)" [ "$?" -eq 0 ]
after "ssh-host-rotate"

[ "$rc" -eq 0 ] && echo "  threats: all cases pass"
exit "$rc"
