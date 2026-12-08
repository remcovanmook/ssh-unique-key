#!/bin/bash
# ssh-host-rotate --accept-added against a real throwaway sshd: a server that
# gained a host key, one that lost a stored key, one that was re-keyed.
# SAFETY: the server gets a sandbox HOME (sshd SetEnv) and the test skips
# unless a login confirms it.
set -u
REPO_ROOT=${REPO_ROOT:-$(cd "$(dirname "$0")/../.." && pwd)}
REAL_HOME="$HOME"; REAL_PATH="$PATH"; ME=$(id -un)
SSHD=""
for c in "$(command -v sshd 2>/dev/null)" /usr/sbin/sshd /opt/homebrew/sbin/sshd /usr/local/sbin/sshd; do
    if [ -n "$c" ] && [ -x "$c" ]; then SSHD="$c"; break; fi
done
[ -n "$SSHD" ] || { echo "  [SKIP] no sshd binary found"; exit 0; }
S=$(mktemp -d /tmp/sshuk-h.XXXXXX)
trap '[ -f "$S/A.pid" ] && kill "$(cat "$S/A.pid")" 2>/dev/null; rm -rf "$S"' EXIT
unset SSH_AUTH_SOCK

rc=0; CASE=""
exec 3>&2
fail() { echo "  FAIL [$CASE] $*" >&3; rc=1; }
check() { local what="$1"; shift; "$@" >/dev/null 2>&1 || fail "$what"; }
refute() { local what="$1"; shift; if "$@" >/dev/null 2>&1; then fail "$what"; fi; }
blob() { awk 'NR==1 {print $1" "$2}' "$1"; }
sha() { printf '%s' "$1" | shasum -a 256 | awk '{print $1}'; }

export HOME="$S/home"; mkdir -p "$HOME/.ssh"; chmod 700 "$HOME/.ssh"
export PATH="$HOME/bin:$REAL_PATH"
K="$HOME/.ssh/unique_keys"
"$REPO_ROOT/install.sh" >/dev/null 2>&1 || { echo "  FAIL install"; exit 1; }
GUARD_KEY="$S/guard"; ssh-keygen -q -t ed25519 -N "" -f "$GUARD_KEY"
ID="$S/id"; ssh-keygen -q -t ed25519 -N "" -f "$ID"
ssh-keygen -q -t ed25519 -N "" -f "$S/hk_ed"
ssh-keygen -q -t ecdsa -N "" -f "$S/hk_ec"
ssh-keygen -q -t ed25519 -N "" -f "$S/hk_other"
PORT=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')
(umask 077 && mkdir -p "$S/remote/.ssh")
{ cat "$ID.pub"; cat "$GUARD_KEY.pub"; } > "$S/remote/.ssh/authorized_keys"
chmod 600 "$S/remote/.ssh/authorized_keys"

serve() { # HOSTKEY... — (re)start the server with exactly these host keys
    local extra hk
    [ -f "$S/A.pid" ] && { kill "$(cat "$S/A.pid")" 2>/dev/null; sleep 0.5; rm -f "$S/A.pid"; }
    for extra in "PerSourcePenalties no" ""; do
        {
            echo "Port $PORT"; echo "ListenAddress 127.0.0.1"
            for hk in "$@"; do echo "HostKey $hk"; done
            echo "PidFile $S/A.pid"
            echo "AuthorizedKeysFile $S/remote/.ssh/authorized_keys"
            echo "SetEnv HOME=$S/remote"
            echo "PasswordAuthentication no"; echo "KbdInteractiveAuthentication no"
            echo "UsePAM no"; echo "StrictModes no"; echo "LogLevel VERBOSE"
            echo "$extra"
        } > "$S/sshd.conf"
        "$SSHD" -f "$S/sshd.conf" -E "$S/sshd.log" 2>/dev/null; sleep 0.5
        [ -f "$S/A.pid" ] && return 0
    done
    return 1
}
# provision KEYFILE... — store a.test with these host keys and our identity
provision() {
    local d f
    rm -rf "$K/host-uuid"/* "$K/by-host"/* "$K/by-key"/* "$K/rehost.journal"
    d="$K/host-uuid/$(sha "$(blob "$1")")"
    (umask 077 && mkdir -p "$d/$ME")
    : > "$d/known_host_keys"
    for f in "$@"; do echo "a.test $(blob "$f")" >> "$d/known_host_keys"; done
    : > "$d/config"
    cp "$ID" "$d/$ME/identity"; cp "$ID.pub" "$d/$ME/identity.pub"
    ln -s "$d" "$K/by-host/a.test"
    ( source "$K/bin/_ssh-unique-key.inc.sh"; write_host_pin "$d"; index_host_keys "$d" )
    DIR="$d"
}
snapshot() { (cd "$K" && find host-uuid by-host by-key -print0 | sort -z | xargs -0 ls -ld 2>/dev/null | awk '{print $1, $NF}'; cat host-uuid/*/known_host_keys) | shasum | awk '{print $1}'; }
# shellcheck disable=SC2329  # called through check/refute
logs_in() {
    ssh -F "$HOME/.ssh/config" -o BatchMode=yes -o ConnectTimeout=5 "$ME@a.test" 'echo LOGGED-IN' 2>/dev/null </dev/null | grep -q '^LOGGED-IN'
}
hr() { OUT=$(ssh-host-rotate "$@" 2>&1 </dev/null); STATUS=$?; }

serve "$S/hk_ed" || { echo "  [SKIP] cannot start sshd as $ME"; exit 0; }
h=$(ssh -F /dev/null -p "$PORT" -i "$GUARD_KEY" -o IdentitiesOnly=yes -o IdentityAgent=none \
    -o UserKnownHostsFile=/dev/null -o StrictHostKeyChecking=no -o BatchMode=yes -o LogLevel=ERROR \
    "$ME@127.0.0.1" 'cd; pwd -P' 2>/dev/null </dev/null)
[ "$h" = "$(cd "$S/remote" && pwd -P)" ] || { echo "  [SKIP] test sshd does not honour a sandbox HOME (got '$h')"; exit 0; }
cat >> "$HOME/.ssh/config" <<EOF

Host a.test
    HostName 127.0.0.1
    Port $PORT
EOF

CASE="the server gained a key: learned and proven, no prompt"
provision "$S/hk_ed.pub"
check "precondition: logs in" logs_in
serve "$S/hk_ed" "$S/hk_ec"
hr --accept-added a.test
check "exit 0" [ "$STATUS" -eq 0 ]
[ "$STATUS" -eq 0 ] || printf '%s\n' "$OUT" | sed 's/^/      | /' >&3
check "the new key is stored" grep -qF "$(blob "$S/hk_ec.pub")" "$DIR/known_host_keys"
check "the old key is kept" grep -qF "$(blob "$S/hk_ed.pub")" "$DIR/known_host_keys"
check "same directory (best key unchanged)" [ "$(readlink "$K/by-host/a.test")" = "$DIR" ]
check "new key indexed" [ -L "$K/by-key/$(sha "$(blob "$S/hk_ec.pub")")" ]
check "the new key is pinned" grep -qF "$(blob "$S/hk_ec.pub")" "$DIR/known_hosts.pin"
check "history records it" grep -qF '"action":"rehost-added","target":"a.test"' "$K/history.jsonl"
check "still logs in" logs_in

CASE="nothing new: nothing to do"
before=$(snapshot)
hr --accept-added a.test
check "exit 0" [ "$STATUS" -eq 0 ]
check "says nothing changed" grep -q "have not changed" <<<"$OUT"
check "store untouched" [ "$(snapshot)" = "$before" ]

CASE="a stored key is gone: refused"
serve "$S/hk_ed"
before=$(snapshot)
hr --accept-added a.test
check "exit non-zero" [ "$STATUS" -ne 0 ]
check "says it is a re-key" grep -q "re-key" <<<"$OUT"
check "store untouched" [ "$(snapshot)" = "$before" ]

CASE="re-keyed server: refused, not learned"
provision "$S/hk_ed.pub"
serve "$S/hk_other"
before=$(snapshot)
hr --accept-added a.test
check "exit non-zero" [ "$STATUS" -ne 0 ]
check "says it is not an addition" grep -q "not an addition" <<<"$OUT"
check "store untouched" [ "$(snapshot)" = "$before" ]
refute "the other key was stored" grep -qrF "$(blob "$S/hk_other.pub")" "$K/host-uuid"

CASE="no identity can log in: refused"
provision "$S/hk_ed.pub"
serve "$S/hk_ed" "$S/hk_ec"
ssh-keygen -q -t ed25519 -N "" -f "$S/stranger"
cp "$S/stranger" "$DIR/$ME/identity"; cp "$S/stranger.pub" "$DIR/$ME/identity.pub"
before=$(snapshot)
hr --accept-added a.test
check "exit non-zero" [ "$STATUS" -ne 0 ]
check "says it could not log in" grep -q "Could not log in" <<<"$OUT"
check "store untouched" [ "$(snapshot)" = "$before" ]

CASE="cannot be combined with --expect"
hr --accept-added --expect "SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU" a.test
check "exit non-zero" [ "$STATUS" -ne 0 ]

export HOME="$REAL_HOME" PATH="$REAL_PATH"
exit "$rc"
