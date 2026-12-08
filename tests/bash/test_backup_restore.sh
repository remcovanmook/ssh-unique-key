#!/bin/bash
# ssh-backup / ssh-restore: encryption by default, private output, a full
# round trip onto a different home directory, and hostile archives that must
# be refused without touching anything. Skips the encrypted cases without gpg.
set -u
REPO_ROOT=${REPO_ROOT:-$(cd "$(dirname "$0")/../.." && pwd)}
REAL_HOME="$HOME"; REAL_PATH="$PATH"
SANDBOX=$(mktemp -d /tmp/sshuk-br.XXXXXX)    # short: gpg-agent socket paths are limited
export GNUPGHOME="$SANDBOX/gnupg"; mkdir -m 700 "$GNUPGHOME"
# shellcheck disable=SC2329  # called by the EXIT trap
cleanup() { gpgconf --kill gpg-agent >/dev/null 2>&1; rm -rf "$SANDBOX"; }
trap cleanup EXIT
unset SSH_AUTH_SOCK

rc=0
CASE=""
fail() { echo "  FAIL [$CASE] $*" >&2; rc=1; }
check() { local what="$1"; shift; "$@" >/dev/null 2>&1 || fail "$what"; }
refute() { local what="$1"; shift; if "$@" >/dev/null 2>&1; then fail "$what"; fi; }
mode() { stat -c %a "$1" 2>/dev/null || stat -f %Lp "$1"; }
blob() { awk '{print $1" "$2}' "$1"; }
sha() { printf '%s' "$1" | shasum -a 256 | awk '{print $1}'; }
tree() { (cd "$1" && find . -print | sort; cat history.jsonl 2>/dev/null) | shasum | awk '{print $1}'; }
HAVE_GPG=0; gpg --version >/dev/null 2>&1 && HAVE_GPG=1
printf 'correct horse battery staple\n' > "$SANDBOX/pass"
printf 'wrong\n' > "$SANDBOX/badpass"

N=0
new_home() {
    N=$((N + 1))
    export HOME="$SANDBOX/h$N"
    mkdir -p "$HOME/.ssh"; chmod 700 "$HOME/.ssh"
    export PATH="$HOME/bin:$REAL_PATH"
    STORE="$HOME/.ssh/unique_keys"
    "$REPO_ROOT/install.sh" >/dev/null 2>&1 || fail "install failed"
}
# A store with one host (two names, an identity) and a template-linked login.
populate() {
    ssh-keygen -q -t ed25519 -N "" -f "$SANDBOX/hk$N"
    HDIR="$STORE/host-uuid/$(sha "$(blob "$SANDBOX/hk$N.pub")")"
    (umask 077 && mkdir -p "$HDIR/root" "$HDIR/deploy" "$STORE/templates/yubi")
    echo "alpha.test $(blob "$SANDBOX/hk$N.pub")" > "$HDIR/known_host_keys"; : > "$HDIR/config"
    ssh-keygen -q -t ed25519 -N "" -f "$HDIR/root/identity"
    ssh-keygen -q -t ed25519 -N "" -f "$STORE/templates/yubi/id_ed25519"
    ln -s "../../../templates/yubi/id_ed25519" "$HDIR/deploy/identity"
    ln -s "$HDIR" "$STORE/by-host/alpha.test"; ln -s "$HDIR" "$STORE/by-host/alias.test"
    ( source "$STORE/bin/_ssh-unique-key.inc.sh"; write_host_pin "$HDIR"; index_host_keys "$HDIR" )
    ID_SUM=$(shasum < "$HDIR/root/identity")
}
craft() { # craft OUT KIND — a hostile .tar.gz
    python3 - "$1" "$2" <<'PY'
import io, sys, tarfile
out, kind = sys.argv[1], sys.argv[2]
def add_file(t, name, data=b"x"):
    i = tarfile.TarInfo(name); i.size = len(data); t.addfile(i, io.BytesIO(data))
def add_dir(t, name):
    i = tarfile.TarInfo(name); i.type = tarfile.DIRTYPE; i.mode = 0o700; t.addfile(i)
with tarfile.open(out, "w:gz") as t:
    add_dir(t, "unique_keys"); add_dir(t, "unique_keys/host-uuid")
    if kind == "dotdot":   add_file(t, "unique_keys/../../escaped")
    if kind == "absolute": add_file(t, "/tmp/sshuk-escaped")
    if kind == "outside":  add_file(t, "other/file")
    if kind == "symlink":
        i = tarfile.TarInfo("unique_keys/by-host"); i.type = tarfile.SYMTYPE; i.linkname = "/etc"; t.addfile(i)
    if kind == "relsymlink":
        i = tarfile.TarInfo("unique_keys/escape"); i.type = tarfile.SYMTYPE; i.linkname = "../../.."; t.addfile(i)
    if kind == "hardlink":
        add_file(t, "unique_keys/a")
        i = tarfile.TarInfo("unique_keys/b"); i.type = tarfile.LNKTYPE; i.linkname = "unique_keys/a"; t.addfile(i)
    if kind == "fifo":
        i = tarfile.TarInfo("unique_keys/pipe"); i.type = tarfile.FIFOTYPE; t.addfile(i)
PY
}

# ---------------------------------------------------------------------------
CASE="plaintext backup only on request, private, without installed code"
new_home; populate
out=$(ssh-backup --no-encrypt -o "$SANDBOX/plain.tgz" 2>&1 </dev/null); st=$?
check "exit 0" [ "$st" -eq 0 ]
check "warns that it is plaintext" grep -q "PLAINTEXT" <<<"$out"
check "mode 600" [ "$(mode "$SANDBOX/plain.tgz")" = "600" ]
list=$(tar -tzf "$SANDBOX/plain.tgz")
check "contains the hosts" grep -q "^unique_keys/host-uuid/" <<<"$list"
refute "contains installed code" grep -qE "^unique_keys/(bin|lib)/" <<<"$list"
refute "contains transient state" grep -qE "^unique_keys/(conn|by-key|tmp)/" <<<"$list"
out=$(ssh-backup --no-encrypt -o "$SANDBOX/plain.tgz" 2>&1 </dev/null); st=$?
check "refuses to overwrite" [ "$st" -ne 0 ]

CASE="encrypted unless told otherwise; no gpg means no backup"
mkdir -p "$SANDBOX/nogpg"; printf '#!/bin/sh\nexit 127\n' > "$SANDBOX/nogpg/gpg"; chmod +x "$SANDBOX/nogpg/gpg"
out=$(PATH="$SANDBOX/nogpg:$PATH" ssh-backup -o "$SANDBOX/x.gpg" 2>&1 </dev/null); st=$?
check "exit non-zero" [ "$st" -ne 0 ]
check "explains" grep -q "GnuPG" <<<"$out"
refute "wrote a file" [ -e "$SANDBOX/x.gpg" ]

if [ "$HAVE_GPG" -eq 1 ]; then
    CASE="encrypted backup"
    out=$(ssh-backup --passphrase-file "$SANDBOX/pass" -o "$SANDBOX/enc.gpg" 2>&1 </dev/null); st=$?
    check "exit 0" [ "$st" -eq 0 ]
    check "mode 600" [ "$(mode "$SANDBOX/enc.gpg")" = "600" ]
    refute "readable as a plain archive" tar -tzf "$SANDBOX/enc.gpg"
    refute "a private key is visible in it" grep -q "OPENSSH PRIVATE KEY" "$SANDBOX/enc.gpg"
    ENC_FROM_SUM=$ID_SUM

    CASE="restore onto a different home directory"
    new_home
    before=$(tree "$STORE")
    out=$(ssh-restore --passphrase-file "$SANDBOX/badpass" --yes "$SANDBOX/enc.gpg" 2>&1 </dev/null); st=$?
    check "wrong passphrase refused" [ "$st" -ne 0 ]
    check "store untouched after a wrong passphrase" [ "$(tree "$STORE")" = "$before" ]
    out=$(ssh-restore --passphrase-file "$SANDBOX/pass" --yes "$SANDBOX/enc.gpg" 2>&1 </dev/null); st=$?
    check "exit 0" [ "$st" -eq 0 ]
    H=$(cd "$STORE/by-host/alpha.test" 2>/dev/null && pwd -P)
    check "names point into this store" [ "$(readlink "$STORE/by-host/alpha.test")" = "$STORE/host-uuid/$(basename "$H")" ]
    check "identity restored" [ "$(shasum < "$H/root/identity")" = "$ENC_FROM_SUM" ]
    check "private key 600" [ "$(mode "$H/root/identity")" = "600" ]
    check "template link works" [ -f "$H/deploy/identity" ]
    check "pin regenerated for this location" grep -qF "$STORE/host-uuid/$(basename "$H")/known_hosts.pin" "$H/pinned.conf"
    check "host-key index rebuilt" [ -n "$(ls "$STORE/by-key")" ]
    check "installed code carried over" [ -x "$STORE/bin/ssh-new" ]
    check "previous store kept" ls -d "$STORE".pre-restore-*
    out=$(ssh-doctor </dev/null 2>&1); st=$?
    check "ssh-doctor finds no problem" [ "$st" -eq 0 ]
else
    echo "  [SKIP] gpg not installed: encrypted backup and round trip not tested"
fi

CASE="plaintext round trip"
new_home
out=$(ssh-restore --yes "$SANDBOX/plain.tgz" 2>&1 </dev/null); st=$?
check "exit 0" [ "$st" -eq 0 ]
check "identity restored" [ -f "$(cd "$STORE/by-host/alias.test" && pwd -P)/root/identity" ]

CASE="--json: one result, failures included"
J="$REPO_ROOT/tests/bash/jsonl_check.py"
out=$(ssh-backup --json --no-encrypt -o "$SANDBOX/j.tgz" 2>/dev/null </dev/null); st=$?
check "backup: exit 0" [ "$st" -eq 0 ]
check "backup: the file, not encrypted" python3 "$J" "$out" 'r == {"event":"result","ok":True,"file":"'"$SANDBOX/j.tgz"'","encrypted":False}'
out=$(ssh-backup --json --no-encrypt -o "$SANDBOX/j.tgz" 2>/dev/null </dev/null); st=$?
check "backup over an existing file: exit status" [ "$st" -ne 0 ]
check "backup over an existing file: ok false" python3 "$J" "$out" 'r["ok"] is False and "already exists" in r["error"]'
new_home
out=$(ssh-restore --json --yes "$SANDBOX/j.tgz" 2>/dev/null </dev/null); st=$?
check "restore: exit 0" [ "$st" -eq 0 ]
check "restore: the host count" python3 "$J" "$out" 'r["ok"] and r["file"] == "'"$SANDBOX/j.tgz"'" and r["hosts"] >= 1 and r["previous"].startswith("'"$STORE"'.pre-restore-")'
out=$(ssh-restore --json "$SANDBOX/j.tgz" 2>/dev/null </dev/null); st=$?
check "restore without --yes: exit status" [ "$st" -ne 0 ]
check "restore without --yes: ok false" python3 "$J" "$out" 'r["ok"] is False and "confirmation needed" in r["error"]'

CASE="no confirmation without a terminal"
new_home
before=$(tree "$STORE")
out=$(ssh-restore "$SANDBOX/plain.tgz" 2>&1 </dev/null); st=$?
check "exit non-zero" [ "$st" -ne 0 ]
check "store untouched" [ "$(tree "$STORE")" = "$before" ]

for kind in dotdot absolute outside symlink relsymlink hardlink fifo; do
    CASE="hostile archive: $kind"
    new_home
    craft "$SANDBOX/evil-$kind.tgz" "$kind"
    before=$(tree "$STORE")
    out=$(ssh-restore --yes "$SANDBOX/evil-$kind.tgz" 2>&1 </dev/null); st=$?
    check "refused" [ "$st" -ne 0 ]
    check "says nothing was changed" grep -q "Nothing was changed" <<<"$out"
    check "store untouched" [ "$(tree "$STORE")" = "$before" ]
    refute "wrote outside" [ -e "$SANDBOX/escaped" ]
    refute "wrote outside" [ -e /tmp/sshuk-escaped ]
    refute "staging left behind" ls -d "$HOME"/.ssh/.sshuk-restore.*
done

export HOME="$REAL_HOME" PATH="$REAL_PATH"
exit "$rc"
