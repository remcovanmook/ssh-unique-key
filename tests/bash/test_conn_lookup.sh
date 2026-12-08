#!/bin/bash
# End to end: the config block install.sh writes, the real ssh client, and
# throwaway sshd servers on 127.0.0.1. Checks that a provisioned host is
# recognised by its host key under any name, that every other host behaves
# like plain ssh (classical keys, agent), and — read from each server's own
# log — that a provisioned host is never shown any key but its own.
#
# Skips (exit 0) when no sshd can be started as the current user.
set -u
REPO_ROOT=${REPO_ROOT:-$(cd "$(dirname "$0")/../.." && pwd)}
REAL_HOME="$HOME"
ME=$(id -un)

SSHD=""
for c in "$(command -v sshd 2>/dev/null)" /usr/sbin/sshd /opt/homebrew/sbin/sshd /usr/local/sbin/sshd; do
    if [ -n "$c" ] && [ -x "$c" ]; then SSHD="$c"; break; fi
done
if [ -z "$SSHD" ]; then echo "  [SKIP] no sshd binary found"; exit 0; fi

S=$(mktemp -d /tmp/sshuk-e.XXXXXX)           # short: unix-socket paths are limited
AGENT_PID=""
# shellcheck disable=SC2329  # called by the EXIT trap
cleanup() {
    for p in "$S"/*.pid; do [ -f "$p" ] && kill "$(cat "$p")" 2>/dev/null; done
    [ -n "$AGENT_PID" ] && kill "$AGENT_PID" 2>/dev/null
    rm -rf "$S"
}
trap cleanup EXIT

rc=0
CASE=""
exec 3>&2      # failures reported from inside check/refute (which silence stderr)
fail() { echo "  FAIL [$CASE] $*" >&3; rc=1; }
check() { local what="$1"; shift; "$@" >/dev/null 2>&1 || fail "$what"; }
refute() { local what="$1"; shift; if "$@" >/dev/null 2>&1; then fail "$what"; fi; }

export HOME="$S/home"
mkdir -p "$HOME/.ssh"; chmod 700 "$HOME/.ssh"
K="$HOME/.ssh/unique_keys"
"$REPO_ROOT/install.sh" >"$S/install.out" 2>&1 || { echo "  FAIL install.sh failed"; cat "$S/install.out"; exit 1; }
if ! grep -q KnownHostsCommand "$HOME/.ssh/config"; then
    echo "  [SKIP] this ssh has no KnownHostsCommand; connect-time lookup is not installed"; exit 0
fi

# The user's ordinary key, where plain ssh would look for it.
ssh-keygen -q -t ed25519 -N "" -C classic -f "$HOME/.ssh/id_ed25519"
FP_CLASSIC=$(ssh-keygen -l -f "$HOME/.ssh/id_ed25519.pub" | awk '{print $2}')

free_port() { python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])'; }

# start_sshd NAME AUTHORIZED(unique|classic|none) — own host key and port.
start_sshd() {
    local n="$1" port extra
    port=$(free_port)
    ssh-keygen -q -t ed25519 -N "" -f "$S/hostkey_$n"
    ssh-keygen -q -t ed25519 -N "" -C "unique-$n" -f "$S/unique_$n"
    case "$2" in
        unique)  cp "$S/unique_$n.pub" "$S/auth_$n" ;;
        classic) cp "$HOME/.ssh/id_ed25519.pub" "$S/auth_$n" ;;
        none)    : > "$S/auth_$n" ;;
    esac
    chmod 600 "$S/auth_$n"
    for extra in "PerSourcePenalties no" ""; do      # option exists from OpenSSH 9.8
        cat > "$S/sshd_$n.conf" <<EOF
Port $port
ListenAddress 127.0.0.1
HostKey $S/hostkey_$n
PidFile $S/$n.pid
AuthorizedKeysFile $S/auth_$n
PasswordAuthentication no
KbdInteractiveAuthentication no
UsePAM no
StrictModes no
LogLevel VERBOSE
$extra
EOF
        "$SSHD" -f "$S/sshd_$n.conf" -E "$S/sshd_$n.log" 2>/dev/null
        sleep 0.5
        [ -f "$S/$n.pid" ] && break
    done
    [ -f "$S/$n.pid" ] || return 1
    eval "PORT_$n=$port"
}
# provision NAME-OF-SSHD REGISTERED-NAME... — what ssh-new leaves behind.
provision() {
    local n="$1"; shift
    local dir name
    dir="$K/host-uuid/$(printf '%064d' 0 | tr 0 "$(printf '%s' "$n" | LC_ALL=C tr '[:upper:]' '[:lower:]' | cut -c1)")"
    mkdir -p "$dir/$ME"
    cp "$S/unique_$n" "$dir/$ME/identity"; cp "$S/unique_$n.pub" "$dir/$ME/identity.pub"
    echo "x $(awk '{print $1" "$2}' "$S/hostkey_$n.pub")" > "$dir/known_host_keys"
    : > "$dir/config"
    ( source "$K/bin/_ssh-unique-key.inc.sh"; write_host_pin "$dir" && index_host_keys "$dir" )
    for name in "$@"; do ln -s "$dir" "$K/by-host/$name"; done
    eval "DIR_$n=\$dir"
}

if ! start_sshd A unique; then echo "  [SKIP] cannot start sshd as $ME ($(tail -1 "$S/sshd_A.log" 2>/dev/null))"; exit 0; fi
start_sshd B unique; start_sshd R none; start_sshd X classic; start_sshd V classic
provision A alpha.test
provision B beta.test swap.test
provision R rejected.test

# The user's own config, below the block: aliases for the test servers, and
# classical trust in X only (as if its key had been accepted once before).
cat >> "$HOME/.ssh/config" <<EOF

Host *.test
    HostName 127.0.0.1
    UserKnownHostsFile $HOME/.ssh/known_hosts
    GlobalKnownHostsFile /dev/null
Host alpha.test alpha2.test swap.test swap2.test moved.test
    Port $PORT_A
Host beta.test
    Port $PORT_B
Host rejected.test
    Port $PORT_R
Host plain.test
    Port $PORT_X
Host never.test
    Port $PORT_V
EOF
echo "[127.0.0.1]:$PORT_X $(awk '{print $1" "$2}' "$S/hostkey_X.pub")" > "$HOME/.ssh/known_hosts"

# shellcheck disable=SC2329  # called through check/refute
connect() { # connect NAME -> OUT, logged in?
    OUT=$(ssh -F "$HOME/.ssh/config" -o BatchMode=yes -o ConnectTimeout=5 "$ME@$1" 'echo LOGGED-IN' 2>&1 </dev/null)
    sleep 0.3
    # ssh reports every configured key file it tries that does not exist.
    # The helper fills its slots in order, so a login that succeeds never
    # reaches an empty one. (When every key is refused, ssh goes on into the
    # empty slots and says so; that is accepted, see ARCHITECTURE.md §6.)
    if grep -q '^LOGGED-IN' <<<"$OUT" && grep -q "no such identity" <<<"$OUT"; then
        fail "ssh printed 'no such identity' connecting to $1: $(grep -m1 'no such identity' <<<"$OUT")"
    fi
    printf '%s\n' "$OUT" | grep -q '^LOGGED-IN'
}
mark() { MARK=$(wc -l < "$S/sshd_$1.log" | tr -d ' '); }
# Did server N see this key fingerprint since the last mark?
# shellcheck disable=SC2329  # called through check/refute
saw() { tail -n +"$((MARK + 1))" "$S/sshd_$1.log" | grep -qF -- "$2"; }
fp_unique() { ssh-keygen -l -f "$S/unique_$1.pub" | awk '{print $2}'; }

run_suite() { # run_suite LABEL — the same expectations with and without an agent
    local label="$1"

    CASE="$label: provisioned host under its registered name"
    mark A; check "logs in" connect alpha.test
    check "with its own key" saw A "$(fp_unique A)"
    refute "server was shown the classical key" saw A "$FP_CLASSIC"

    CASE="$label: provisioned host, own key no longer accepted"
    mark R; refute "logs in" connect rejected.test
    check "its own key was tried" saw R "$(fp_unique R)"
    refute "server was shown the classical key" saw R "$FP_CLASSIC"

    CASE="$label: name registered to one host, another stored host answers"
    mark A; refute "logs in" connect swap.test
    check "refused at host-key verification" grep -q "Host key verification failed" <<<"$OUT"
    refute "server was shown any of our keys" saw A "SHA256:"

    CASE="$label: ordinary host already in known_hosts"
    mark X; check "logs in" connect plain.test
    check "with the classical key" saw X "$FP_CLASSIC"
    refute "got registered in the store" [ -e "$K/by-host/plain.test" ]

    CASE="$label: host never seen before"
    mark V; refute "logs in" connect never.test
    check "refused at host-key verification, as plain ssh would in batch mode" grep -q "Host key verification failed" <<<"$OUT"
    refute "server was shown any key" saw V "SHA256:"
}

run_suite "no agent"

CASE="an ordinary host when the user names their own key: no default keys added"
mkdir -p "$HOME/.ssh/keys"; ssh-keygen -q -t ed25519 -N "" -C own -f "$HOME/.ssh/keys/plain_only"
printf 'Host plain.test\n    IdentityFile %s\n' "$HOME/.ssh/keys/plain_only" > "$S/own.cfg"   # absolute: ssh's ~ is the account home, not the sandbox
cp "$HOME/.ssh/config" "$S/config.before-own"
cat "$S/own.cfg" >> "$HOME/.ssh/config"
mark X; refute "logs in (only the default key is authorized there)" connect plain.test
check "the server was shown the user's own key" saw X "$(ssh-keygen -l -f "$HOME/.ssh/keys/plain_only.pub" | awk '{print $2}')"
refute "the server was shown the default key, which plain ssh would not offer" saw X "$FP_CLASSIC"
cp "$S/config.before-own" "$HOME/.ssh/config"

CASE="provisioned host under a name that was never provisioned"
refute "precondition: name not registered" [ -e "$K/by-host/alpha2.test" ]
mark A; check "logs in, recognised by host key alone" connect alpha2.test
check "with its own key" saw A "$(fp_unique A)"
refute "server was shown the classical key" saw A "$FP_CLASSIC"
check "name is now registered to that host" [ "$(cd "$K/by-host/alpha2.test" && pwd -P)" = "$(cd "$DIR_A" && pwd -P)" ]
mark A; check "logs in again, now pinned by name" connect alpha2.test
refute "server was shown the classical key" saw A "$FP_CLASSIC"

CASE="a different stored host starts answering under a learned name"
check "first contact reaches host A" connect moved.test
sed -i.bak "s/^Host alpha.test alpha2.test swap.test swap2.test moved.test$/Host alpha.test alpha2.test swap.test swap2.test/" "$HOME/.ssh/config"
check "route for moved.test rewritten" grep -qx "Host alpha.test alpha2.test swap.test swap2.test" "$HOME/.ssh/config"
printf 'Host moved.test\n    Port %s\n' "$PORT_B" >> "$HOME/.ssh/config"
mark B; refute "logs in" connect moved.test
check "refused at host-key verification" grep -q "Host key verification failed" <<<"$OUT"
refute "host B was shown host A's key" saw B "$(fp_unique A)"

# --- with an agent holding the classical key --------------------------------
eval "$(ssh-agent -s)" >/dev/null; AGENT_PID="$SSH_AGENT_PID"
ssh-add -q "$HOME/.ssh/id_ed25519" 2>/dev/null
run_suite "classical key in ssh-agent"

CASE="classical key usable only through the agent"
ssh-keygen -q -p -N "a-passphrase" -P "" -f "$HOME/.ssh/id_ed25519" >/dev/null
mark X; check "ordinary host logs in through the agent" connect plain.test
check "with the classical key" saw X "$FP_CLASSIC"
mark A; check "provisioned host still logs in" connect alpha.test
refute "and is still not shown the classical key" saw A "$FP_CLASSIC"

# --- the server is re-keyed (reinstalled) -----------------------------------
CASE="re-keyed server: refused, accepted with ssh-host-rotate, same identity after"
kill "$(cat "$S/A.pid")" 2>/dev/null; sleep 0.5
rm -f "$S/A.pid" "$S/hostkey_A" "$S/hostkey_A.pub"
ssh-keygen -q -t ed25519 -N "" -f "$S/hostkey_A"
"$SSHD" -f "$S/sshd_A.conf" -E "$S/sshd_A.log" 2>/dev/null; sleep 0.5
NEW_FP_A=$(ssh-keygen -l -f "$S/hostkey_A.pub" | awk '{print $2}')
mark A; refute "logs in before the new key is accepted" connect alpha.test
check "refused at host-key verification" grep -q "Host key verification failed" <<<"$OUT"
refute "server was shown any key" saw A "SHA256:"
"$K/bin/ssh-host-rotate" --dry-run alpha.test >"$S/rotate.out" 2>&1 </dev/null
check "dry run shows the new fingerprint" grep -q "added.*$NEW_FP_A" "$S/rotate.out"
refute "dry run accepts it" connect alpha.test
"$K/bin/ssh-host-rotate" alpha.test >"$S/rotate.out" 2>&1 </dev/null
refute "accepted without confirmation" connect alpha.test
"$K/bin/ssh-host-rotate" --expect "$NEW_FP_A" alpha.test >"$S/rotate.out" 2>&1 </dev/null; ROT=$?
check "ssh-host-rotate accepts the verified key" [ "$ROT" -eq 0 ]
mark A; check "logs in again" connect alpha.test
check "with the same identity as before" saw A "$(fp_unique A)"
refute "server was shown the classical key" saw A "$FP_CLASSIC"
check "a name learned earlier follows the host" connect alpha2.test
CASE="re-keyed server: a never-provisioned name finds it by its new key"
check "logs in" connect swap2.test
mark A; check "logs in with the host's identity" connect swap2.test
check "own key" saw A "$(fp_unique A)"

CASE="per-connection state"
refute "scratch files left in conn/" ls "$K"/conn/*.c

export HOME="$REAL_HOME"
exit "$rc"
