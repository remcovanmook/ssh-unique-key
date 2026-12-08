#!/bin/bash
# ssh-new end to end against real throwaway sshd servers: a host on a
# non-default port, and a host reachable only through a jump host. Checks the
# scan follows ssh's own route, the stored keys are the target's (not the
# jump host's), the unique key is installed and used, and the next plain
# `ssh` is pinned. Skips when no sshd can be started as the current user.
#
# SAFETY: the servers run as the current user on this machine, and ssh-copy-id
# writes to the remote account's ~/.ssh/authorized_keys. Each server therefore
# gets a sandbox HOME (sshd SetEnv) and the test refuses to run unless a login
# confirms the server really reports that sandbox home. Without that guard the
# test would add keys to the real ~/.ssh/authorized_keys (it did, once).
set -u
REPO_ROOT=${REPO_ROOT:-$(cd "$(dirname "$0")/../.." && pwd)}
REAL_HOME="$HOME"; REAL_PATH="$PATH"; ME=$(id -un)
SSHD=""
for c in "$(command -v sshd 2>/dev/null)" /usr/sbin/sshd /opt/homebrew/sbin/sshd /usr/local/sbin/sshd; do
    if [ -n "$c" ] && [ -x "$c" ]; then SSHD="$c"; break; fi
done
[ -n "$SSHD" ] || { echo "  [SKIP] no sshd binary found"; exit 0; }
S=$(mktemp -d /tmp/sshuk-r.XXXXXX)
# shellcheck disable=SC2154  # p is the trap's own loop variable
trap 'for p in "$S"/*.pid; do [ -f "$p" ] && kill "$(cat "$p")" 2>/dev/null; done; rm -rf "$S"' EXIT
unset SSH_AUTH_SOCK

rc=0; CASE=""
fail() { echo "  FAIL [$CASE] $*" >&2; rc=1; }
check() { local what="$1"; shift; "$@" >/dev/null 2>&1 || fail "$what"; }
refute() { local what="$1"; shift; if "$@" >/dev/null 2>&1; then fail "$what"; fi; }

export HOME="$S/home"; mkdir -p "$HOME/.ssh"; chmod 700 "$HOME/.ssh"
export PATH="$HOME/bin:$REAL_PATH"
K="$HOME/.ssh/unique_keys"
"$REPO_ROOT/install.sh" >"$S/install.out" 2>&1 || { echo "  FAIL install"; cat "$S/install.out"; exit 1; }
grep -q KnownHostsCommand "$HOME/.ssh/config" || { echo "  [SKIP] ssh without KnownHostsCommand"; exit 0; }
ssh-keygen -q -t ed25519 -N "" -f "$HOME/.ssh/id_ed25519"      # the user's ordinary key
fp() { ssh-keygen -l -f "$1" | awk '{print $2}'; }

free_port() { python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])'; }
start_sshd() { # NAME — accepts the user's ordinary key (as a fresh server would accept a password)
    local n="$1" port extra; port=$(free_port)
    ssh-keygen -q -t ed25519 -N "" -f "$S/hk_$n"
    (umask 077 && mkdir -p "$S/remote_$n/.ssh")
    cp "$HOME/.ssh/id_ed25519.pub" "$S/remote_$n/.ssh/authorized_keys"; chmod 600 "$S/remote_$n/.ssh/authorized_keys"
    ln -s "$S/remote_$n/.ssh/authorized_keys" "$S/auth_$n"
    for extra in "PerSourcePenalties no" ""; do
        cat > "$S/sshd_$n.conf" <<EOF
Port $port
ListenAddress 127.0.0.1
HostKey $S/hk_$n
PidFile $S/$n.pid
AuthorizedKeysFile $S/remote_$n/.ssh/authorized_keys
SetEnv HOME=$S/remote_$n
PasswordAuthentication no
KbdInteractiveAuthentication no
UsePAM no
StrictModes no
LogLevel VERBOSE
$extra
EOF
        "$SSHD" -f "$S/sshd_$n.conf" -E "$S/sshd_$n.log" 2>/dev/null; sleep 0.5
        [ -f "$S/$n.pid" ] && break
    done
    [ -f "$S/$n.pid" ] || return 1
    eval "PORT_$n=$port"
}
start_sshd J || { echo "  [SKIP] cannot start sshd as $ME"; exit 0; }
start_sshd T; start_sshd D; start_sshd M; start_sshd P
# P presents all three key types (W1: a later scan may see only some).
ssh-keygen -q -t ecdsa -N "" -f "$S/hk_P_ec"; ssh-keygen -q -t rsa -b 3072 -N "" -f "$S/hk_P_rsa"
restart_P() { # HOSTKEY... — P again, with exactly these host keys
    local hk
    kill "$(cat "$S/P.pid")" 2>/dev/null; sleep 0.5; rm -f "$S/P.pid"
    grep -v '^HostKey ' "$S/sshd_P.conf" > "$S/sshd_P.tmp"
    for hk in "$@"; do echo "HostKey $hk" >> "$S/sshd_P.tmp"; done
    mv "$S/sshd_P.tmp" "$S/sshd_P.conf"
    "$SSHD" -f "$S/sshd_P.conf" -E "$S/sshd_P.log" 2>/dev/null; sleep 0.5
}
restart_P "$S/hk_P" "$S/hk_P_ec" "$S/hk_P_rsa"

# The guard: every server must put remote sessions in its sandbox home.
for n in J T D M P; do
    eval "p=\$PORT_$n"
    h=$(ssh -F /dev/null -p "$p" -i "$HOME/.ssh/id_ed25519" -o IdentitiesOnly=yes -o IdentityAgent=none \
        -o UserKnownHostsFile=/dev/null -o StrictHostKeyChecking=no -o BatchMode=yes -o LogLevel=ERROR \
        "$ME@127.0.0.1" 'cd; pwd -P' 2>/dev/null </dev/null)
    if [ "$h" != "$(cd "$S/remote_$n" && pwd -P)" ]; then
        echo "  [SKIP] test sshd does not honour a sandbox HOME (got '$h'); refusing to let ssh-copy-id touch the real ~/.ssh"
        exit 0
    fi
done

cat >> "$HOME/.ssh/config" <<EOF

Host jump.test
    HostName 127.0.0.1
    Port $PORT_J
Host target.test
    HostName 127.0.0.1
    Port $PORT_T
    ProxyJump jump.test
Host direct.test
    HostName 127.0.0.1
    Port $PORT_D
Host manual.test
    HostName 127.0.0.1
    Port $PORT_M
Host partial.test partial2.test
    HostName 127.0.0.1
    Port $PORT_P
Host *.test
    UserKnownHostsFile $HOME/.ssh/known_hosts
EOF
# The user already trusts the jump host the ordinary way.
echo "[127.0.0.1]:$PORT_J $(awk '{print $1" "$2}' "$S/hk_J.pub")" > "$HOME/.ssh/known_hosts"

# What does this sshd accept? Does this client make the post-quantum hybrid?
SIGALGS=$(ssh -F /dev/null -v -p "$PORT_D" -o PreferredAuthentications=none -o BatchMode=yes \
    -o UserKnownHostsFile=/dev/null -o StrictHostKeyChecking=no "$ME@127.0.0.1" true 2>&1 </dev/null |
    sed -n 's/.*server-sig-algs=<\([^>]*\)>.*/\1/p' | head -1)
# This machine's only ssh, for the key types it may use (see local_ssh_clients):
# a second, older system ssh would rule the hybrid out.
export SSHUK_SSH_CLIENTS
SSHUK_SSH_CLIENTS=$(command -v ssh)
PQ_EXPECTED=0
if ssh -Q key 2>/dev/null | grep -qx ssh-mldsa44-ed25519; then
    case ",$SIGALGS," in *,ssh-mldsa44-ed25519,*) PQ_EXPECTED=1 ;; esac
fi
# Without the hybrid, OpenSSH's order: ECDSA P-384 when listed, else ed25519.
case ",$SIGALGS," in *,ecdsa-sha2-nistp384,*) FIRST_TYPE=ecdsa-sha2-nistp384 ;; *) FIRST_TYPE=ssh-ed25519 ;; esac
echo "  (post-quantum hybrid expected: $PQ_EXPECTED; otherwise $FIRST_TYPE)"

newstore() { # NAME -> the host directory ssh-new created for NAME
    cd "$K/by-host/$1" 2>/dev/null && pwd -P
}

for pair in "direct.test D" "target.test T"; do
    read -r NAME SRV <<< "$pair"
    CASE="ssh-new $NAME"
    out=$(ssh-new "$ME@$NAME" 2>&1 </dev/null); st=$?
    check "exit 0" [ "$st" -eq 0 ]
    [ "$st" -eq 0 ] || printf '%s\n' "$out" | tail -5 | sed 's/^/      /' >&2
    D=$(newstore "$NAME")
    check "host provisioned" [ -n "$D" ]
    check "host provisioned" [ -f "$D/$ME/identity" ]
    check "stored key is the target's own" grep -qF "$(awk '{print $2}' "$S/hk_$SRV.pub")" "$D/known_host_keys"
    refute "stored the jump host's key" grep -qF "$(awk '{print $2}' "$S/hk_J.pub")" "$D/known_host_keys"
    check "unique key installed on the target" grep -qF "$(awk '{print $2}' "$D/$ME/identity.pub")" "$S/auth_$SRV"
    if [ "$PQ_EXPECTED" -eq 1 ]; then
        check "moved to the post-quantum hybrid the server offers" [ "$(awk '{print $1}' "$D/$ME/identity.pub")" = "ssh-mldsa44-ed25519" ]
        check "only one unique key left on the target" [ "$(grep -vcF "$(awk '{print $2}' "$HOME/.ssh/id_ed25519.pub")" "$S/auth_$SRV")" -eq 1 ]
    else
        check "$FIRST_TYPE when the hybrid is not on offer" [ "$(awk '{print $1}' "$D/$ME/identity.pub")" = "$FIRST_TYPE" ]
    fi
    mark=$(wc -l < "$S/sshd_$SRV.log")
    out=$(ssh -F "$HOME/.ssh/config" -o BatchMode=yes "$ME@$NAME" 'echo LOGGED-IN' 2>&1 </dev/null)
    check "plain ssh logs in afterwards" grep -q '^LOGGED-IN' <<<"$out"
    sleep 0.3
    check "with the unique key" grep -qF "$(fp "$D/$ME/identity.pub")" <<<"$(tail -n +"$((mark + 1))" "$S/sshd_$SRV.log")"
    refute "the target was shown the ordinary key" grep -qF "$(fp "$HOME/.ssh/id_ed25519.pub")" <<<"$(tail -n +"$((mark + 1))" "$S/sshd_$SRV.log" | grep -i 'accepted\|offer\|key')"
done

CASE="ssh-new refuses a target that changed its key since provisioning"
kill "$(cat "$S/T.pid")"; sleep 0.5; rm -f "$S/T.pid" "$S/hk_T" "$S/hk_T.pub"
ssh-keygen -q -t ed25519 -N "" -f "$S/hk_T"
"$SSHD" -f "$S/sshd_T.conf" -E "$S/sshd_T.log" 2>/dev/null; sleep 0.5
out=$(ssh-new "$ME@target.test" 2>&1 </dev/null); st=$?
check "exit non-zero" [ "$st" -ne 0 ]
check "says the keys changed" grep -q "Host keys have changed" <<<"$out"
check "points at ssh-host-rotate" grep -q "ssh-host-rotate target.test" <<<"$out"

CASE="ssh-host-rotate accepts the new key through the jump host"
out=$(ssh-host-rotate --expect "$(fp "$S/hk_T.pub")" target.test 2>&1 </dev/null); st=$?
check "exit 0" [ "$st" -eq 0 ]
check "scanned via the jump host" grep -q "via proxyjump jump.test" <<<"$out"
out=$(ssh -F "$HOME/.ssh/config" -o BatchMode=yes "$ME@target.test" 'echo LOGGED-IN' 2>&1 </dev/null)
check "logs in again" grep -q '^LOGGED-IN' <<<"$out"

CASE="a copy that cannot work: instructions, manual install, re-run finishes"
: > "$S/remote_M/.ssh/authorized_keys"          # no key accepted, no password: ssh-copy-id must fail
out=$(ssh-new "$ME@manual.test" 2>&1 </dev/null); st=$?
check "exit non-zero" [ "$st" -ne 0 ]
check "says the key was not installed" grep -q "could not be installed" <<<"$out"
cmdline=$(grep -E "^    mkdir -p ~/.ssh && " <<<"$out")
check "prints the command to run on the server" [ -n "$cmdline" ]
# shellcheck disable=SC2012  # newest first; host directories are named by UUID
NEWEST=$(ls -td "$K"/host-uuid/*/ | head -1)       # the host ssh-new just created
check "with the new public key in it" grep -qF "$(awk '{print $1" "$2}' "$NEWEST/$ME/identity.pub")" <<<"$cmdline"
check "says how to finish" grep -qF "Then finish with: ssh-new $ME@manual.test" <<<"$out"
refute "the name was registered before the key worked" [ -e "$K/by-host/manual.test" ]
# Do what the instructions say, on the "server" (its sandbox home).
( cd "$S/remote_M" && HOME="$S/remote_M" sh -c "${cmdline#    }" )
check "the printed command installed exactly one key" [ "$(grep -c . "$S/remote_M/.ssh/authorized_keys")" -eq 1 ]
out=$(ssh-new "$ME@manual.test" 2>&1 </dev/null); st=$?
check "re-run exits 0" [ "$st" -eq 0 ]
check "re-run finds the key installed" grep -q "Key already installed" <<<"$out"
check "name registered now" [ -L "$K/by-host/manual.test" ]
out=$(ssh -F "$HOME/.ssh/config" -o BatchMode=yes "$ME@manual.test" 'echo LOGGED-IN' 2>&1 </dev/null)
check "plain ssh logs in" grep -q '^LOGGED-IN' <<<"$out"

CASE="ssh-new --comment / --no-comment"
DD=$(cd "$K/by-host/direct.test" && pwd -P)
# shellcheck disable=SC2016  # the $(...) must reach the command unexpanded
out=$(ssh-new --no-connect --comment 'Prod box: "be careful" $(nothing) #' "$ME@direct.test" 2>&1 </dev/null); st=$?
check "exit 0" [ "$st" -eq 0 ]
# shellcheck disable=SC2016  # the $(...) must reach the command unexpanded
check "notice stored as text" grep -qxF 'Note: Prod box: "be careful" $(nothing) #' "$DD/notice.txt"
err=$(ssh -F "$HOME/.ssh/config" -G "$ME@direct.test" 2>&1 >/dev/null </dev/null)
check "ssh shows it, once" [ "$(grep -cF 'Note: Prod box: "be careful"' <<<"$err")" -eq 1 ]
out=$(ssh-new --no-connect --comment $'two\nlines' "$ME@direct.test" 2>&1 </dev/null); st=$?
check "a multi-line comment is refused" [ "$st" -ne 0 ]
check "and the notice is unchanged" grep -qF 'Prod box' "$DD/notice.txt"
out=$(ssh-new --no-connect --no-comment "$ME@direct.test" 2>&1 </dev/null); st=$?
check "--no-comment: exit 0" [ "$st" -eq 0 ]
refute "--no-comment removed the notice" [ -e "$DD/notice.txt" ]

CASE="W1: a scan that sees only some of a host's keys never makes a new host"
out=$(ssh-new --no-connect "$ME@partial.test" 2>&1 </dev/null); st=$?
check "provisioned with all three keys" [ "$st" -eq 0 ]
check "provisioned with all three keys" [ "$(grep -c . "$K/by-host/partial.test/known_host_keys")" -eq 3 ]
PD=$(cd "$K/by-host/partial.test" && pwd -P)
check "its UUID is that of the ed25519 key" [ "$(basename "$PD")" = "$(printf '%s' "$(awk '{print $1" "$2}' "$S/hk_P.pub")" | shasum -a 256 | awk '{print $1}')" ]
restart_P "$S/hk_P_rsa"                          # now only the RSA key answers
hosts_before=$(printf '%s\n' "$K"/host-uuid/*); kh_before=$(cat "$PD/known_host_keys")
for name in partial.test partial2.test; do
    out=$(ssh-new --no-connect "$ME@$name" 2>&1 </dev/null); st=$?
    check "$name: refused" [ "$st" -ne 0 ]
    check "$name: says the keys changed" grep -q "Host keys have changed" <<<"$out"
done
check "no new host directory" [ "$(printf '%s\n' "$K"/host-uuid/*)" = "$hosts_before" ]
check "stored keys untouched" [ "$(cat "$PD/known_host_keys")" = "$kh_before" ]
# The connect helper may register the second name when the server shows a
# stored key (it then pins that name to the host's FULL key set): it must
# never point anywhere but the existing host.
if [ -e "$K/by-host/partial2.test" ]; then
    check "the second name can only lead to the existing host" [ "$(cd "$K/by-host/partial2.test" && pwd -P)" = "$PD" ]
fi
restart_P "$S/hk_P" "$S/hk_P_ec" "$S/hk_P_rsa"   # all keys again: verified as before
out=$(ssh-new --no-connect "$ME@partial2.test" 2>&1 </dev/null); st=$?
check "the full key set is the same host, under a new name" [ "$st" -eq 0 ]
check "the full key set is the same host, under a new name" [ "$(cd "$K/by-host/partial2.test" && pwd -P)" = "$PD" ]

CASE="ssh-new --json: events, the result last, no connection"
J="$REPO_ROOT/tests/bash/jsonl_check.py"
if [ "$PQ_EXPECTED" -eq 1 ]; then WANT=mldsa44-ed25519
else case "$FIRST_TYPE" in ecdsa-sha2-nistp384) WANT=ecdsa-384 ;; *) WANT=ed25519 ;; esac; fi
out=$(ssh-new --json "$ME@jump.test" 2>"$S/json.err" </dev/null); st=$?
check "new login: exit 0" [ "$st" -eq 0 ]
[ "$st" -eq 0 ] || tail -5 "$S/json.err" | sed 's/^/      /' >&2
check "new login: host and key events, then the result" python3 "$J" "$out" '[e["event"] for e in ev] == ["host", "key"] and ev[0]["new"] is True and ev[1]["source"] == "generated"'
check "new login: the result" python3 "$J" "$out" 'r["ok"] and r["user_host"] == "'"$ME"'@jump.test" and r["new_host"] is True and r["key_source"] == "generated" and r["installed"] == "copied" and r["key_type"] == "'"$WANT"'"'
check "new login: the name is registered" [ -L "$K/by-host/jump.test" ]
refute "new login: no session was opened" grep -q "LOGGED-IN\|Connecting" "$S/json.err"
out=$(ssh-new --json "$ME@jump.test" 2>/dev/null </dev/null); st=$?
check "again: existing key, already installed: exit status" [ "$st" -eq 0 ]
check "again: existing key, already installed" python3 "$J" "$out" 'r["new_host"] is False and r["key_source"] == "existing" and r["installed"] == "present"'
out=$(ssh-new --json "$ME@nothere.test" 2>/dev/null </dev/null); st=$?
check "unreachable: ok false, with the error: exit status" [ "$st" -ne 0 ]
check "unreachable: ok false, with the error" python3 "$J" "$out" 'r["ok"] is False and r["error"]'
out=$(ssh-new --json "$ME@-jump.test" 2>/dev/null </dev/null); st=$?
check "bad name: ok false: exit status" [ "$st" -ne 0 ]
check "bad name: ok false" python3 "$J" "$out" 'r["error"] == "Invalid user_host."'

CASE="no scan files left behind"
refute "scan or pin temp files" ls "$K"/tmp/scan.* "$K"/tmp/pin.*

export HOME="$REAL_HOME" PATH="$REAL_PATH"
exit "$rc"
