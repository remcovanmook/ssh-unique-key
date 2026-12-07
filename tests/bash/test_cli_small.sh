#!/bin/bash
# Smaller CLI behaviour: ssh-conf, ssh-history, and the -v/-V convention
# (verbose / version, as in ssh). Sandbox store; no network.
set -u
REPO_ROOT=${REPO_ROOT:-$(cd "$(dirname "$0")/../.." && pwd)}
REAL_HOME="$HOME"; REAL_PATH="$PATH"
SANDBOX=$(mktemp -d /tmp/sshuk-c.XXXXXX)
trap 'rm -rf "$SANDBOX"' EXIT
unset SSH_AUTH_SOCK

rc=0; CASE=""
exec 3>&2
fail() { echo "  FAIL [$CASE] $*" >&3; rc=1; }
check() { local what="$1"; shift; "$@" >/dev/null 2>&1 || fail "$what"; }
refute() { local what="$1"; shift; if "$@" >/dev/null 2>&1; then fail "$what"; fi; }

export HOME="$SANDBOX/home"; mkdir -p "$HOME/.ssh"; chmod 700 "$HOME/.ssh"
export PATH="$HOME/bin:$REAL_PATH"
K="$HOME/.ssh/unique_keys"
"$REPO_ROOT/install.sh" >/dev/null 2>&1 || { echo "  FAIL install"; exit 1; }
ssh-keygen -q -t ed25519 -N "" -f "$SANDBOX/hk"
D="$K/host-uuid/$(printf '%s' "$(awk '{print $1" "$2}' "$SANDBOX/hk.pub")" | shasum -a 256 | awk '{print $1}')"
mkdir -p -m 700 "$D/root"; ssh-keygen -q -t ed25519 -N "" -f "$D/root/identity"
echo "alpha.test $(awk '{print $1" "$2}' "$SANDBOX/hk.pub")" > "$D/known_host_keys"; : > "$D/config"
ln -s "$D" "$K/by-host/alpha.test"
( source "$K/bin/_ssh-unique-key.inc.sh"; write_host_pin "$D"; index_host_keys "$D" )
setting() { ssh -F "$HOME/.ssh/config" -G "$1" 2>/dev/null </dev/null | awk -v k="$2" '$1 == k {$1=""; sub(/^ /, ""); print}'; }
conf() { OUT=$(ssh-conf "$@" 2>&1 </dev/null); STATUS=$?; }

CASE="ssh-conf sets, replaces and removes options"
conf alpha.test port 2222
check "exit 0" [ "$STATUS" -eq 0 ]
conf alpha.test Port 2200
check "replaced, not added twice" [ "$(grep -ci '^port ' "$D/config")" -eq 1 ]
check "ssh uses it" [ "$(setting root@alpha.test port)" = "2200" ]
conf alpha.test LocalForward 8080 localhost:80
check "a value with spaces" grep -qx "LocalForward 8080 localhost:80" "$D/config"
check "ssh sees the whole value" grep -q "8080 \[localhost\]:80\|8080 localhost:80" <<<"$(setting root@alpha.test localforward)"
conf alpha.test --remove port
check "removed" [ "$(grep -ci '^port ' "$D/config")" -eq 0 ]
check "the other option kept" grep -q "^LocalForward " "$D/config"
conf alpha.test
check "shows the options" grep -q "LocalForward 8080 localhost:80" <<<"$OUT"

CASE="ssh-conf refuses what would break or bend the config"
cp "$D/config" "$SANDBOX/config.before"
for args in "alpha.test Port abc" "alpha.test Po.*rt 22" "alpha.test Host other" "alpha.test Match all" \
            "alpha.test Include /etc/passwd" "../x Port 22" "nothere.test Port 22"; do
    # shellcheck disable=SC2086
    conf $args
    check "refuses: $args" [ "$STATUS" -ne 0 ]
done
conf alpha.test User $'root\nProxyCommand evil'
check "refuses a multi-line value" [ "$STATUS" -ne 0 ]
check "config unchanged" cmp -s "$D/config" "$SANDBOX/config.before"
check "pin still first: ssh-conf cannot loosen it" grep -qxE 'yes|true' <<<"$(setting root@alpha.test stricthostkeychecking)"

CASE="ssh-history"
out=$(ssh-history 2>&1 </dev/null); st=$?
check "no command lists recent operations" [ "$st" -eq 0 ] && grep -q "conf-update" <<<"$out"
printf '%s\n' "2026-01-01T00:00:00Z|u|gen-key|root@alpha.test|x" "2026-01-01T00:00:01Z|u|gen-key|root@alphaXtest|y" >> "$K/history.log"
out=$(ssh-history keys alpha.test 2>&1 </dev/null)
check "keys <host> includes user@host entries" grep -q "root@alpha.test" <<<"$out"
refute "keys <host> treats the name as a pattern" grep -q "alphaXtest" <<<"$out"
out=$(ssh-history list -n x 2>&1 </dev/null); st=$?
check "-n needs a number" [ "$st" -ne 0 ]

CASE="--comment notice: the text is data, never part of a command (W2)"
PWNED="$SANDBOX/pwned"
EVIL='x" exec "touch '"$PWNED"' #'
notice_cfg() { printf 'Host alpha.test\n    Include "%s/config"\n' "$D" > "$SANDBOX/notice.cfg"; }
notice_cfg
# The old style, as an older ssh-new wrote it (quotes and backslashes were
# stripped, nothing else). Two things were wrong with it: "Match host %h"
# never matches (ssh does not expand %h in a host pattern), so the notice was
# never shown; and a double quote in the text breaks the line, after which
# ssh refuses every connection to the host.
printf 'Match host %%h exec "echo -e '"'"'\\033[1;33m[NOTE] %s\\033[0m'"'"' >&2"\n' "plain note" >> "$D/config"
err=$(ssh -F "$SANDBOX/notice.cfg" -G alpha.test 2>&1 >/dev/null </dev/null)
refute "precondition: the old line shows its notice" grep -q "plain note" <<<"$err"
cp "$D/config" "$SANDBOX/config.oldplain"
SAFE=$(printf '%s' 'x"; touch it; echo "' | tr -d "'\\")
printf 'Match host %%h exec "echo -e '"'"'\\033[1;33m[NOTE] %s\\033[0m'"'"' >&2"\n' "$SAFE" >> "$D/config"
refute "precondition: a quote in the old line breaks the host's config" ssh -F "$SANDBOX/notice.cfg" -G alpha.test
cp "$SANDBOX/config.oldplain" "$D/config"
out=$(ssh-doctor 2>&1 </dev/null)
check "ssh-doctor flags the old line" grep -q "notice is built into a shell command" <<<"$out"
( source "$K/bin/_ssh-unique-key.inc.sh"; convert_old_notice "$D" >/dev/null )
refute "old line left after conversion" grep -q 'echo -e' "$D/config"
check "the text moved into notice.txt" grep -qxF 'Note: plain note' "$D/notice.txt"
err=$(ssh -F "$SANDBOX/notice.cfg" -G alpha.test 2>&1 >/dev/null </dev/null)
check "ssh now shows the notice" grep -qxF 'Note: plain note' <<<"$err"
( source "$K/bin/_ssh-unique-key.inc.sh"; set_host_notice "$D" "$EVIL" )
check "set again: exactly one constant line pair" [ "$(grep -c '^Match !final exec "cat ' "$D/config")" -eq 1 ]
refute "user text in the config" grep -qF 'touch' "$D/config"
check "text with quotes and shell syntax: ssh still parses the config" ssh -F "$SANDBOX/notice.cfg" -G alpha.test
refute "and nothing in the text ran" [ -e "$PWNED" ]
check "the notice is shown verbatim" grep -qF "Note: $EVIL" <<<"$(ssh -F "$SANDBOX/notice.cfg" -G alpha.test 2>&1 >/dev/null </dev/null)"
check "other options kept" grep -q "^LocalForward " "$D/config"
check "notice.txt is private" [ "$(stat -c %a "$D/notice.txt" 2>/dev/null || stat -f %Lp "$D/notice.txt")" = "600" ]
( source "$K/bin/_ssh-unique-key.inc.sh"; set_host_notice "$D" "" )
refute "removal left the notice line" grep -q 'notice.txt' "$D/config"
refute "removal left notice.txt" [ -e "$D/notice.txt" ]
check "removal kept other options" grep -q "^LocalForward " "$D/config"
( source "$K/bin/_ssh-unique-key.inc.sh"; set_host_notice "$D" $'two\nlines' ) 2>/dev/null
check "a multi-line notice is refused" [ "$?" -ne 0 ] && [ ! -e "$D/notice.txt" ]

CASE="-V is version and -v is verbose, as in ssh"
for cmd in ssh-new ssh-del ssh-conf ssh-template ssh-rotate ssh-user-rotate ssh-list ssh-doctor ssh-history ssh-backup ssh-restore; do
    out=$("$cmd" -V 2>&1 </dev/null)
    check "$cmd -V prints the version" grep -q "ssh-unique-key version" <<<"$out"
done
out=$(ssh-list -v 2>&1 </dev/null); st=$?
check "ssh-list -v runs (verbose), not version" [ "$st" -eq 0 ] && ! grep -q "ssh-unique-key version" <<<"$out"

export HOME="$REAL_HOME" PATH="$REAL_PATH"
exit "$rc"
