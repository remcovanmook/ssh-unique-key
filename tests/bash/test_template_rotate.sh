#!/bin/bash
# ssh-template-rotate against two real throwaway sshd servers whose logins are
# linked to one template: success, all-or-nothing failure, and both kinds of
# interrupted run. SAFETY: each server gets a sandbox HOME (sshd SetEnv) and
# the test skips unless a login confirms it.
set -u
REPO_ROOT=${REPO_ROOT:-$(cd "$(dirname "$0")/../.." && pwd)}
REAL_HOME="$HOME"; REAL_PATH="$PATH"; ME=$(id -un)
SSHD=""
for c in "$(command -v sshd 2>/dev/null)" /usr/sbin/sshd /opt/homebrew/sbin/sshd /usr/local/sbin/sshd; do
    if [ -n "$c" ] && [ -x "$c" ]; then SSHD="$c"; break; fi
done
[ -n "$SSHD" ] || { echo "  [SKIP] no sshd binary found"; exit 0; }
S=$(mktemp -d /tmp/sshuk-t.XXXXXX)
# shellcheck disable=SC2154  # p is the trap's own loop variable
trap 'for p in "$S"/*.pid; do [ -f "$p" ] && kill "$(cat "$p")" 2>/dev/null; done; rm -rf "$S"' EXIT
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
TPL="$K/templates/work"; (umask 077 && mkdir -p "$TPL")
ssh-keygen -q -t ed25519 -N "" -C work -f "$TPL/id_ed25519"
ssh-keygen -q -t ed25519 -N "" -C someone-else -f "$S/other"
GUARD_KEY="$S/guard"; ssh-keygen -q -t ed25519 -N "" -f "$GUARD_KEY"

start() { # NAME — a server whose authorized_keys holds the template key, an unrelated key and the guard key
    local n="$1" port extra
    [ -n "$(eval "echo \${PORT_$n:-}")" ] || eval "PORT_$n=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')"
    port=$(eval "echo \$PORT_$n")
    [ -f "$S/hk_$n" ] || ssh-keygen -q -t ed25519 -N "" -f "$S/hk_$n"
    (umask 077 && mkdir -p "$S/remote_$n/.ssh")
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
        [ -f "$S/$n.pid" ] && return 0
    done
    return 1
}
stop() { kill "$(cat "$S/$1.pid")" 2>/dev/null; sleep 0.5; rm -f "$S/$1.pid"; }
reset_server() { # NAME — authorized_keys back to: template key, unrelated key, guard key
    { cat "$TPL/id_ed25519.pub"; cat "$S/other.pub"; cat "$GUARD_KEY.pub"; } > "$S/remote_$1/.ssh/authorized_keys"
    chmod 600 "$S/remote_$1/.ssh/authorized_keys"
}
provision() { # NAME HOSTNAME — a provisioned host whose login for $ME links to the template
    local n="$1" h="$2" d
    d="$K/host-uuid/$(sha "$(blob "$S/hk_$n.pub")")"
    (umask 077 && mkdir -p "$d/$ME")
    echo "$h $(blob "$S/hk_$n.pub")" > "$d/known_host_keys"; : > "$d/config"
    ln -s "../../../templates/work/id_ed25519" "$d/$ME/identity"
    ln -s "../../../templates/work/id_ed25519.pub" "$d/$ME/identity.pub"
    ln -s "$d" "$K/by-host/$h"
    ( source "$K/bin/_ssh-unique-key.inc.sh"; write_host_pin "$d"; index_host_keys "$d" )
    eval "DIR_$n=\$d"
}
start A || { echo "  [SKIP] cannot start sshd as $ME"; exit 0; }
start B
cat >> "$HOME/.ssh/config" <<EOF

Host a.test
    HostName 127.0.0.1
    Port $PORT_A
Host b.test
    HostName 127.0.0.1
    Port $PORT_B
EOF
reset_server A; reset_server B
for n in A B; do
    h=$(ssh -F /dev/null -p "$(eval "echo \$PORT_$n")" -i "$GUARD_KEY" -o IdentitiesOnly=yes -o IdentityAgent=none \
        -o UserKnownHostsFile=/dev/null -o StrictHostKeyChecking=no -o BatchMode=yes -o LogLevel=ERROR \
        "$ME@127.0.0.1" 'cd; pwd -P' 2>/dev/null </dev/null)
    [ "$h" = "$(cd "$S/remote_$n" && pwd -P)" ] || { echo "  [SKIP] test sshd does not honour a sandbox HOME (got '$h')"; exit 0; }
done
provision A a.test; provision B b.test

# shellcheck disable=SC2329  # called through check/refute
logs_in() { # HOSTNAME — a plain ssh with the store's config logs in
    ssh -F "$HOME/.ssh/config" -o BatchMode=yes -o ConnectTimeout=5 "$ME@$1" 'echo LOGGED-IN' 2>/dev/null </dev/null | grep -q '^LOGGED-IN'
}
# shellcheck disable=SC2329  # called through check/refute
has() { grep -qF "$(blob "$2")" "$S/remote_$1/.ssh/authorized_keys"; }
rot() { OUT=$(ssh-template-rotate "$@" 2>&1 </dev/null); STATUS=$?; }

CASE="dry run and confirmation"
OLD="$S/old.pub"; cp "$TPL/id_ed25519.pub" "$OLD"
rot --dry-run work
check "lists both logins" grep -q "a.test" <<<"$OUT"
check "lists both logins" grep -q "b.test" <<<"$OUT"
check "dry run changes nothing" cmp -s "$TPL/id_ed25519.pub" "$OLD"
rot work
check "no terminal, no --yes: refused" [ "$STATUS" -ne 0 ]
check "nothing changed" cmp -s "$TPL/id_ed25519.pub" "$OLD"
refute ".next left" [ -e "$TPL/.next" ]

CASE="all servers reachable: rotated everywhere"
check "precondition: logs in with the template key" logs_in a.test
rot --yes work
check "exit 0" [ "$STATUS" -eq 0 ]
[ "$STATUS" -eq 0 ] || printf '%s\n' "$OUT" | sed 's/^/      | /' >&3
refute "template key unchanged" cmp -s "$TPL/id_ed25519.pub" "$OLD"
for n in A B; do
    check "$n has the new key" has $n "$TPL/id_ed25519.pub"
    refute "$n still has the old key" has $n "$OLD"
    check "$n keeps an unrelated key" has $n "$S/other.pub"
done
check "a.test logs in with the new key, through the link" logs_in a.test
check "b.test logs in with the new key, through the link" logs_in b.test
refute ".next left" [ -e "$TPL/.next" ]
check "history records it" grep -qF '"action":"template-rotate","target":"work","details":"2 login' "$K/history.jsonl"

CASE="one server down: nothing changes anywhere"
CUR="$S/cur.pub"; cp "$TPL/id_ed25519.pub" "$CUR"
cp "$S/remote_A/.ssh/authorized_keys" "$S/ak_A.before"
stop B
rot --yes work
check "exit non-zero" [ "$STATUS" -ne 0 ]
check "names the failed login" grep -q "b.test" <<<"$OUT"
check "template unchanged" cmp -s "$TPL/id_ed25519.pub" "$CUR"
check "the reachable server is back as it was" cmp -s "$S/remote_A/.ssh/authorized_keys" "$S/ak_A.before"
check "a.test still logs in" logs_in a.test
refute ".next left" [ -e "$TPL/.next" ]
start B

CASE="interrupted while installing: rolled back, then rotated"
mkdir -m 700 "$TPL/.next" "$TPL/.next/old"; echo installed > "$TPL/.next/PHASE"
cp "$TPL/id_ed25519.pub" "$TPL/.next/old/id_ed25519.pub"
ssh-keygen -q -t ed25519 -N "" -C stale -f "$TPL/.next/id_ed25519"
cp "$TPL/.next/id_ed25519.pub" "$S/stale.pub"
cat "$S/stale.pub" >> "$S/remote_A/.ssh/authorized_keys"      # installed on A only, then the crash
rot --yes work
check "exit 0" [ "$STATUS" -eq 0 ]
check "says it undid the earlier run" grep -q "Undoing an interrupted rotation" <<<"$OUT"
refute "the half-installed key left on A" has A "$S/stale.pub"
refute "the half-installed key became the template key" cmp -s "$TPL/id_ed25519.pub" "$S/stale.pub"
check "a.test logs in" logs_in a.test
check "b.test logs in" logs_in b.test

CASE="interrupted while retiring: finished, never rolled back"
CUR="$S/cur2.pub"; cp "$TPL/id_ed25519.pub" "$CUR"
mkdir -m 700 "$TPL/.next" "$TPL/.next/old"; echo retiring > "$TPL/.next/PHASE"
cp "$CUR" "$TPL/.next/old/id_ed25519.pub"
ssh-keygen -q -t ed25519 -N "" -C next -f "$TPL/.next/id_ed25519"
cp "$TPL/.next/id_ed25519.pub" "$S/next.pub"
for n in A B; do cat "$S/next.pub" >> "$S/remote_$n/.ssh/authorized_keys"; done
# The crash came after A's old key was removed: A accepts only the new key now.
grep -vF "$(blob "$CUR")" "$S/remote_A/.ssh/authorized_keys" > "$S/ak.tmp"; cat "$S/ak.tmp" > "$S/remote_A/.ssh/authorized_keys"
rot --yes work
check "exit 0" [ "$STATUS" -eq 0 ]
check "says it finished the earlier run" grep -q "Finishing an interrupted rotation" <<<"$OUT"
check "the template now holds the new key" cmp -s "$TPL/id_ed25519.pub" "$S/next.pub"
refute "B still has the old key" has B "$CUR"
check "a.test logs in" logs_in a.test
check "b.test logs in" logs_in b.test

CASE="--json: an event per login and step, the result last"
J="$REPO_ROOT/tests/bash/jsonl_check.py"
jrot() { OUT=$(ssh-template-rotate --json "$@" 2>/dev/null </dev/null); STATUS=$?; }
jrot --dry-run work
check "dry run: result lists the logins" python3 "$J" "$OUT" 'r["ok"] and r["dry_run"] is True and sorted(r["logins"]) == ["'"$ME"'@a.test", "'"$ME"'@b.test"] and r["keys"] == ["id_ed25519"]'
check "dry run: a login event each" python3 "$J" "$OUT" 'sorted(e["host"] for e in ev if e["event"] == "login") == ["a.test", "b.test"]'
jrot work
check "no --yes: ok false, nothing changed: exit status" [ "$STATUS" -ne 0 ]
check "no --yes: ok false, nothing changed" python3 "$J" "$OUT" 'r["ok"] is False and "Confirmation needed" in r["error"]'
jrot --yes work
check "rotated: exit 0" [ "$STATUS" -eq 0 ]
check "rotated: installed and old-key-removed for each login" python3 "$J" "$OUT" 'r["ok"] and sorted(e["host"] for e in ev if e["event"] == "installed") == ["a.test", "b.test"] and sorted(e["host"] for e in ev if e["event"] == "old-key-removed") == ["a.test", "b.test"]'
stop B
jrot --yes work
check "one server down: ok false, the failure named: exit status" [ "$STATUS" -ne 0 ]
check "one server down: ok false, the failure named" python3 "$J" "$OUT" 'r["ok"] is False and "abandoned" in r["error"] and [e["host"] for e in ev if e["event"] == "install-failed"] == ["b.test"]'
start B
check "b.test logs in again" logs_in b.test

CASE="templates that cannot be rotated this way, hostile names"
(umask 077 && mkdir -p "$K/templates/opkt"); echo opk > "$K/templates/opkt/.type"
rot --yes opkt
check "OpenPubKey refused" [ "$STATUS" -ne 0 ]
check "OpenPubKey refused" grep -q "OpenPubKey" <<<"$OUT"
(umask 077 && mkdir -p "$K/templates/hw"); : > "$K/templates/hw/id_ed25519_sk"; : > "$K/templates/hw/id_ed25519_sk.pub"
rot --yes hw
check "hardware refused" [ "$STATUS" -ne 0 ]
check "hardware refused" grep -q "hardware" <<<"$OUT"
for bad in '../work' 'a/b' '-x' 'nothere'; do
    rot --yes "$bad"
    check "refuses '$bad'" [ "$STATUS" -ne 0 ]
done

export HOME="$REAL_HOME" PATH="$REAL_PATH"
exit "$rc"
