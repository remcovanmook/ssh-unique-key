#!/bin/bash
# ssh-del against a real throwaway sshd: the key is removed from the
# server's authorized_keys (and nothing else is), then deleted locally; the
# last login takes the host with it; an unreachable server is reported.
#
# SAFETY: the server runs as the current user, so it gets a sandbox HOME
# (sshd SetEnv) and the test skips unless a login confirms it — otherwise the
# remote authorized_keys would be the real ~/.ssh/authorized_keys.
set -u
REPO_ROOT=${REPO_ROOT:-$(cd "$(dirname "$0")/../.." && pwd)}
REAL_HOME="$HOME"; REAL_PATH="$PATH"; ME=$(id -un)
SSHD=""
for c in "$(command -v sshd 2>/dev/null)" /usr/sbin/sshd /opt/homebrew/sbin/sshd /usr/local/sbin/sshd; do
    if [ -n "$c" ] && [ -x "$c" ]; then SSHD="$c"; break; fi
done
[ -n "$SSHD" ] || { echo "  [SKIP] no sshd binary found"; exit 0; }
S=$(mktemp -d /tmp/sshuk-d.XXXXXX)
trap '[ -f "$S/A.pid" ] && kill "$(cat "$S/A.pid")" 2>/dev/null; rm -rf "$S"' EXIT
unset SSH_AUTH_SOCK

rc=0; CASE=""
exec 3>&2
fail() { echo "  FAIL [$CASE] $*" >&3; rc=1; }
check() { local what="$1"; shift; "$@" >/dev/null 2>&1 || fail "$what"; }
refute() { local what="$1"; shift; if "$@" >/dev/null 2>&1; then fail "$what"; fi; }
blob() { awk '{print $1" "$2}' "$1"; }
sha() { printf '%s' "$1" | shasum -a 256 | awk '{print $1}'; }

export HOME="$S/home"; mkdir -p "$HOME/.ssh"; chmod 700 "$HOME/.ssh"
export PATH="$HOME/bin:$REAL_PATH"
K="$HOME/.ssh/unique_keys"
"$REPO_ROOT/install.sh" >/dev/null 2>&1 || { echo "  FAIL install"; exit 1; }
port=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')
ssh-keygen -q -t ed25519 -N "" -f "$S/hk"
REMOTE="$S/remote"; (umask 077 && mkdir -p "$REMOTE/.ssh"); AK="$REMOTE/.ssh/authorized_keys"
ssh-keygen -q -t ed25519 -N "" -C someone-else -f "$S/other"
start() {
    for extra in "PerSourcePenalties no" ""; do
        cat > "$S/sshd.conf" <<EOF
Port $port
ListenAddress 127.0.0.1
HostKey $S/hk
PidFile $S/A.pid
AuthorizedKeysFile $AK
SetEnv HOME=$REMOTE
PasswordAuthentication no
KbdInteractiveAuthentication no
UsePAM no
StrictModes no
$extra
EOF
        "$SSHD" -f "$S/sshd.conf" -E "$S/sshd.log" 2>/dev/null; sleep 0.5
        [ -f "$S/A.pid" ] && return 0
    done
    return 1
}
start || { echo "  [SKIP] cannot start sshd as $ME"; exit 0; }
cat >> "$HOME/.ssh/config" <<EOF

Host alpha.test alias.test
    HostName 127.0.0.1
    Port $port
EOF

# A provisioned host with two logins, both authorized on the server, plus an
# unrelated key that must survive.
D="$K/host-uuid/$(sha "$(blob "$S/hk.pub")")"
(umask 077 && mkdir -p "$D/$ME" "$D/second")
echo "alpha.test $(blob "$S/hk.pub")" > "$D/known_host_keys"; : > "$D/config"
ssh-keygen -q -t ed25519 -N "" -C "$ME@alpha.test" -f "$D/$ME/identity"
ssh-keygen -q -t ed25519 -N "" -C second -f "$D/second/identity"
ln -s "$D" "$K/by-host/alpha.test"; ln -s "$D" "$K/by-host/alias.test"
( source "$K/bin/_ssh-unique-key.inc.sh"; write_host_pin "$D"; index_host_keys "$D" )
{ cat "$S/other.pub"; cat "$D/$ME/identity.pub"; cat "$D/second/identity.pub"; } > "$AK"; chmod 600 "$AK"

# The guard: the server must put sessions in its sandbox home.
h=$(ssh -F /dev/null -p "$port" -i "$D/$ME/identity" -o IdentitiesOnly=yes -o IdentityAgent=none \
    -o UserKnownHostsFile=/dev/null -o StrictHostKeyChecking=no -o BatchMode=yes -o LogLevel=ERROR \
    "$ME@127.0.0.1" 'cd; pwd -P' 2>/dev/null </dev/null)
[ "$h" = "$(cd "$REMOTE" && pwd -P)" ] || { echo "  [SKIP] test sshd does not honour a sandbox HOME (got '$h')"; exit 0; }

MY_BLOB=$(blob "$D/$ME/identity.pub")
SECOND_BLOB=$(blob "$D/second/identity.pub")

CASE="refuses without confirmation, hostile or unknown names"
out=$(ssh-del "$ME@alpha.test" 2>&1 </dev/null); st=$?
check "no terminal, no --yes: refused" [ "$st" -ne 0 ]
check "key still on the server" grep -qF "$MY_BLOB" "$AK"
check "key still local" [ -f "$D/$ME/identity" ]
for bad in "$ME@../alpha.test" "-oProxyCommand=x" "$ME@nothere.test" "nosuch@alpha.test"; do
    out=$(ssh-del --yes "$bad" 2>&1 </dev/null); st=$?
    check "refuses '$bad'" [ "$st" -ne 0 ]
done
check "server untouched" [ "$(grep -c . "$AK")" -eq 3 ]

CASE="one of two logins: removed on the server, then locally; host kept"
out=$(ssh-del --yes --json "$ME@alpha.test" 2>/dev/null </dev/null); st=$?
check "exit 0" [ "$st" -eq 0 ]
check "JSON result: removed remotely, host kept" python3 -c 'import json,sys; r=json.loads(sys.argv[1]); assert r["ok"] is True and r["remote"]=="removed" and r["host_forgotten"] is False and r["fingerprint"].startswith("SHA256:"), r' "$out"
refute "key still authorized on the server" grep -qF "$MY_BLOB" "$AK"
check "the other login's key kept on the server" grep -qF "$SECOND_BLOB" "$AK"
check "an unrelated key kept on the server" grep -qF "someone-else" "$AK"
refute "deleted locally" [ -e "$D/$ME" ]
check "host kept" [ -d "$D" ]
check "host kept" [ -L "$K/by-host/alpha.test" ]
check "history records the server removal" grep -q "\"action\":\"delete-user\",\"target\":\"$ME@alpha.test\".*removed from the server" "$K/history.jsonl"

CASE="last login, server unreachable: reported, deleted locally, host forgotten"
kill "$(cat "$S/A.pid")"; sleep 0.5
out=$(ssh-del --yes --json second@alias.test 2>"$S/err" </dev/null); st=$?
check "exit 0" [ "$st" -eq 0 ]
check "JSON result: remote failed, host forgotten" python3 -c 'import json,sys; r=json.loads(sys.argv[1]); assert r["remote"]=="failed" and r["remote_error"] and chr(13) not in r["remote_error"] and r["host_forgotten"] is True, r' "$out"
out=$(cat "$S/err")
check "says it could not reach the server" grep -q "Could not remove the key" <<<"$out"
check "names the fingerprint left behind" grep -qF "$(ssh-keygen -l -f "$S/hk.pub" >/dev/null; ssh-keygen -l -f /dev/stdin <<<"$SECOND_BLOB" | awk '{print $2}')" <<<"$out"
check "the key is still on the (unreachable) server, as reported" grep -qF "$SECOND_BLOB" "$AK"
refute "host directory left" [ -e "$D" ]
refute "names left" [ -e "$K/by-host/alpha.test" ]
refute "names left" [ -L "$K/by-host/alias.test" ]
check "index entry removed" [ -z "$(ls "$K/by-key")" ]
check "history records it was not removed remotely" grep -q "NOT removed from the server" "$K/history.jsonl"

export HOME="$REAL_HOME" PATH="$REAL_PATH"
exit "$rc"
