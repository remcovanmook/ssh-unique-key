#!/bin/bash
# --legacy against a real sshd that speaks only old algorithms (SHA-1 key
# exchange, an ssh-rsa host key, CBC ciphers) and password login, like an old
# switch: the scan must get through, and ssh-new must stop before changing
# anything, naming what the server offers.
#
# SAFETY: nothing here authenticates (the server takes passwords only and
# BatchMode never sends one); the server still gets a sandbox HOME and its
# own authorized_keys file, as every sshd test does.
set -u
REPO_ROOT=${REPO_ROOT:-$(cd "$(dirname "$0")/../.." && pwd)}
REAL_HOME="$HOME"; REAL_PATH="$PATH"; ME=$(id -un)
SSHD=""
for c in "$(command -v sshd 2>/dev/null)" /usr/sbin/sshd /opt/homebrew/sbin/sshd /usr/local/sbin/sshd; do
    if [ -n "$c" ] && [ -x "$c" ]; then SSHD="$c"; break; fi
done
[ -n "$SSHD" ] || { echo "  [SKIP] no sshd binary found"; exit 0; }
for need in "kex diffie-hellman-group14-sha1" "cipher aes128-cbc" "key-sig ssh-rsa"; do
    read -r -a parts <<< "$need"; set -- "${parts[@]}"
    ssh -Q "$1" 2>/dev/null | grep -qx "$2" || { echo "  [SKIP] this ssh has no $2"; exit 0; }
done
S=$(mktemp -d /tmp/sshuk-l.XXXXXX)
trap '[ -f "$S/A.pid" ] && kill "$(cat "$S/A.pid")" 2>/dev/null; rm -rf "$S"' EXIT
unset SSH_AUTH_SOCK

rc=0; CASE=""
exec 3>&2
fail() { echo "  FAIL [$CASE] $*" >&3; rc=1; }
check() { local what="$1"; shift; "$@" >/dev/null 2>&1 || fail "$what"; }
refute() { local what="$1"; shift; if "$@" >/dev/null 2>&1; then fail "$what"; fi; }

export HOME="$S/home"; mkdir -p "$HOME/.ssh"; chmod 700 "$HOME/.ssh"
export PATH="$HOME/bin:$REAL_PATH"
K="$HOME/.ssh/unique_keys"
"$REPO_ROOT/install.sh" >/dev/null 2>&1 || { echo "  FAIL install"; exit 1; }
port=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')
ssh-keygen -q -t rsa -b 2048 -N "" -f "$S/hk"
(umask 077 && mkdir -p "$S/remote/.ssh")
started=0
for extra in "PerSourcePenalties no" ""; do
    cat > "$S/sshd.conf" <<EOF
Port $port
ListenAddress 127.0.0.1
HostKey $S/hk
HostKeyAlgorithms ssh-rsa
KexAlgorithms diffie-hellman-group14-sha1
Ciphers aes128-cbc
PidFile $S/A.pid
AuthorizedKeysFile $S/remote/.ssh/authorized_keys
SetEnv HOME=$S/remote
PubkeyAuthentication no
PasswordAuthentication yes
KbdInteractiveAuthentication no
UsePAM no
StrictModes no
$extra
EOF
    "$SSHD" -f "$S/sshd.conf" -E "$S/sshd.log" 2>/dev/null; sleep 0.5
    if [ -f "$S/A.pid" ]; then started=1; break; fi
done
[ "$started" -eq 1 ] || { echo "  [SKIP] cannot start a legacy-only sshd as $ME"; exit 0; }
cat >> "$HOME/.ssh/config" <<EOF

Host old.test
    HostName 127.0.0.1
    Port $port
EOF
HK_BLOB=$(awk '{print $2}' "$S/hk.pub")

CASE="the legacy options name only algorithms this ssh has"
opts=$( source "$K/bin/_ssh-unique-key.inc.sh"; get_legacy_options )
check "four lines" [ "$(grep -c . <<<"$opts")" -eq 4 ]
while read -r kw val; do
    case "$kw" in
        KexAlgorithms) q=kex ;; Ciphers) q=cipher ;; *) q=key-sig ;;
    esac
    for a in $(tr ',' ' ' <<<"${val#+}"); do
        check "$kw: ssh has $a" grep -qx -- "$a" <<<"$(ssh -Q "$q")"
    done
done <<<"$opts"
printf 'Host x\n%s\n' "$opts" > "$S/legacy.cfg"
check "ssh accepts them as a host config" ssh -F "$S/legacy.cfg" -G x

CASE="scan: the plain scan cannot reach it, the legacy scan can"
plain=$( source "$K/bin/_ssh-unique-key.inc.sh"; scan_host_keys old.test )
check "plain: no keys" [ -z "$plain" ]
legacy=$( source "$K/bin/_ssh-unique-key.inc.sh"; export SSHUK_LEGACY=1; scan_host_keys old.test )
check "legacy: the ssh-rsa host key" [ "$legacy" = "ssh-rsa $HK_BLOB" ]

CASE="ssh-new without --legacy suggests it"
out=$(ssh-new "$ME@old.test" 2>&1 </dev/null); st=$?
check "fails" [ "$st" -ne 0 ]
check "suggests --legacy" grep -q "try --legacy" <<<"$out"

CASE="ssh-new --legacy: gets through, stops at a password-only server, changes nothing"
before=$(cd "$K" && find . -path ./conn -prune -o -path ./tmp -prune -o -print | sort)
out=$(ssh-new --legacy "$ME@old.test" 2>&1 </dev/null); st=$?
check "stops" [ "$st" -ne 0 ]
refute "not the scan failure" grep -q "Scan failed" <<<"$out"
check "names what the server offers" grep -q "it offers: password" <<<"$out"
check "store unchanged" [ "$(cd "$K" && find . -path ./conn -prune -o -path ./tmp -prune -o -print | sort)" = "$before" ]

export HOME="$REAL_HOME" PATH="$REAL_PATH"
exit "$rc"
