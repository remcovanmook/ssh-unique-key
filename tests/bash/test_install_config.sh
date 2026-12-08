#!/bin/bash
# install.sh and the ~/.ssh/config block. Runs the real installer against a
# throwaway $HOME and asks the real ssh on PATH to parse the result (ssh -G:
# no network). Regression cover for the old block, whose %K lines made every
# ssh command fail with "unknown key %K".
set -u
REPO_ROOT=${REPO_ROOT:-$(cd "$(dirname "$0")/../.." && pwd)}
REAL_HOME="$HOME"
SANDBOX=$(mktemp -d "${TMPDIR:-/tmp}/sshuk-install.XXXXXX")
trap 'rm -rf "$SANDBOX"' EXIT

rc=0
CASE=""
fail() { echo "  FAIL [$CASE] $*" >&2; rc=1; }
check() { local what="$1"; shift; "$@" >/dev/null 2>&1 || fail "$what"; }
refute() { local what="$1"; shift; if "$@" >/dev/null 2>&1; then fail "$what"; fi; }

N=0
new_case() {
    CASE="$1"; N=$((N + 1))
    export HOME="$SANDBOX/$N/home dir"          # space on purpose
    mkdir -p "$HOME/.ssh"
    CFG="$HOME/.ssh/config"
    STORE="$HOME/.ssh/unique_keys"
}
install() { "$REPO_ROOT/install.sh" >"$SANDBOX/$N/out" 2>&1; STATUS=$?; }
setting() { ssh -F "$CFG" -G "$1" 2>/dev/null | awk -v k="$2" '$1 == k {$1=""; sub(/^ /, ""); print}'; }
count() { grep -c -- "$1" "$2"; }

OLD_BLOCK() {
    cat <<EOF
# --- SSH-UNIQUE-KEY START ---
Include $STORE/config-top.d/*
Include $STORE/by-key/%K/trusted.conf
IdentityFile $STORE/by-key/%K/%r/identity
Include $STORE/by-host/%h/config
IdentityFile $STORE/by-host/%h/%r/identity
Include $STORE/config-bottom.d/*
# --- SSH-UNIQUE-KEY END ---
EOF
}

# add_host NAME — a provisioned host as the previous version left it.
add_host() {
    UUID_PATH="$STORE/host-uuid/$(printf '%064d' 0 | tr 0 a)"
    mkdir -p "$UUID_PATH/root" "$STORE/by-host"
    ssh-keygen -q -t ed25519 -N "" -f "$SANDBOX/$N/hostkey"
    echo "$1 $(awk '{print $1" "$2}' "$SANDBOX/$N/hostkey.pub")" > "$UUID_PATH/known_host_keys"
    ssh-keygen -q -t ed25519 -N "" -f "$UUID_PATH/root/identity"
    printf 'StrictHostKeyChecking no\nUserKnownHostsFile /dev/null\n' > "$UUID_PATH/trusted.conf"
    echo "Port 2222" > "$UUID_PATH/config"
    ln -s "$UUID_PATH" "$STORE/by-host/$1"
}

# ---------------------------------------------------------------------------
new_case "fresh install writes a block ssh accepts"
printf 'Host keepme\n    User someone\n' > "$CFG"
cp "$CFG" "$SANDBOX/$N/original"
install
check "installer exit 0" [ "$STATUS" -eq 0 ]
check "ssh parses the resulting config" ssh -F "$CFG" -G probe.invalid
refute "config uses %K in Include or IdentityFile" grep -qE '^[[:space:]]*(Include|IdentityFile).*%K' "$CFG"
check "block is at the top" [ "$(head -1 "$CFG")" = "# --- SSH-UNIQUE-KEY START ---" ]
check "pre-existing config kept" [ "$(setting keepme user)" = "someone" ]
check "backup equals the original" cmp -s "$SANDBOX/$N/original" "$(find "$(dirname "$CFG")" -maxdepth 1 -name "$(basename "$CFG").sshuk-backup-*" | head -1)"
check "an unprovisioned host is not pinned" [ "$(setting other.test stricthostkeychecking)" = "ask" ]
echo "Port 2299" > "$STORE/config-top.d/ports"
check "quoted config-top.d glob still expands" [ "$(setting other.test port)" = "2299" ]

new_case "installing twice changes nothing"
install
cp "$CFG" "$SANDBOX/$N/first"
install
check "installer exit 0" [ "$STATUS" -eq 0 ]
check "config unchanged" cmp -s "$CFG" "$SANDBOX/$N/first"
check "exactly one block" [ "$(count 'SSH-UNIQUE-KEY START' "$CFG")" -eq 1 ]
check "no second backup" [ "$(find "$(dirname "$CFG")" -maxdepth 1 -name "$(basename "$CFG").sshuk-backup-*" | wc -l)" -eq 1 ]

new_case "old %K block is replaced and existing hosts are pinned"
mkdir -p "$STORE"
{ printf '# my notes\n'; OLD_BLOCK; printf '\nHost keepme\n    User someone\n'; } > "$CFG"
add_host alpha.test
refute "precondition: ssh rejects the old block" ssh -F "$CFG" -G probe.invalid
install
check "installer exit 0" [ "$STATUS" -eq 0 ]
check "ssh parses the resulting config" ssh -F "$CFG" -G probe.invalid
refute "config uses %K in Include or IdentityFile" grep -qE '^[[:space:]]*(Include|IdentityFile).*%K' "$CFG"
check "exactly one block" [ "$(count 'SSH-UNIQUE-KEY START' "$CFG")" -eq 1 ]
check "text before the old block kept" grep -qx '# my notes' "$CFG"
check "text after the old block kept" [ "$(setting keepme user)" = "someone" ]
check "pin file generated" [ "$(awk '{print $1}' "$UUID_PATH/known_hosts.pin")" = "*" ]
check "pin holds the stored host key" grep -qF -- "$(awk '{print $2}' "$SANDBOX/$N/hostkey.pub")" "$UUID_PATH/known_hosts.pin"
check "pin files are private" [ -n "$(find "$UUID_PATH/pinned.conf" -prune -type f -perm 0600)" ]
refute "trusted.conf (checking disabled) left behind" [ -e "$UUID_PATH/trusted.conf" ]
check "host verifies strictly" grep -qxE 'yes|true' <<<"$(setting root@alpha.test stricthostkeychecking)"
check "host verifies against its pin only" [ "$(setting root@alpha.test userknownhostsfile)" = "$UUID_PATH/known_hosts.pin" ]
check "system-wide known hosts ignored" [ "$(setting root@alpha.test globalknownhostsfile)" = "/dev/null" ]
check "ssh will not rewrite the pin" grep -qxE 'no|false' <<<"$(setting root@alpha.test updatehostkeys)"
check "identity comes from this host's directory" grep -qF -- "$UUID_PATH/%r/identity" <<<"$(setting root@alpha.test identityfile)"
check "host's own options still apply" [ "$(setting root@alpha.test port)" = "2222" ]

new_case "host options cannot loosen the pin"
install
add_host alpha.test
printf 'StrictHostKeyChecking no\nUserKnownHostsFile /dev/null\nPort 2222\n' > "$UUID_PATH/config"
install
check "still strict" grep -qxE 'yes|true' <<<"$(setting root@alpha.test stricthostkeychecking)"
check "still the pin file" [ "$(setting root@alpha.test userknownhostsfile)" = "$UUID_PATH/known_hosts.pin" ]

new_case "a damaged block is left alone"
printf '# --- SSH-UNIQUE-KEY START ---\nInclude x\nHost keepme\n' > "$CFG"
cp "$CFG" "$SANDBOX/$N/before"
install
check "installer exit non-zero" [ "$STATUS" -ne 0 ]
check "config unchanged" cmp -s "$CFG" "$SANDBOX/$N/before"

new_case "an ssh that rejects the block stops the install before any change"
printf 'Host keepme\n' > "$CFG"
cp "$CFG" "$SANDBOX/$N/before"
mkdir -p "$SANDBOX/$N/fakebin"
printf '#!/bin/sh\necho "vdollar_percent_expand: unknown key" >&2\nexit 255\n' > "$SANDBOX/$N/fakebin/ssh"
chmod +x "$SANDBOX/$N/fakebin/ssh"
PATH="$SANDBOX/$N/fakebin:$PATH" "$REPO_ROOT/install.sh" >"$SANDBOX/$N/out" 2>&1; STATUS=$?
check "installer exit non-zero" [ "$STATUS" -ne 0 ]
check "config unchanged" cmp -s "$CFG" "$SANDBOX/$N/before"
refute "commands were installed anyway" [ -e "$HOME/bin/ssh-new" ]

new_case "a symlinked config stays a symlink"
mkdir -p "$SANDBOX/$N/dotfiles"
printf 'Host keepme\n' > "$SANDBOX/$N/dotfiles/ssh_config"
ln -s "$SANDBOX/$N/dotfiles/ssh_config" "$CFG"
install
check "installer exit 0" [ "$STATUS" -eq 0 ]
check "still a symlink" [ -L "$CFG" ]
check "target received the block" grep -q 'SSH-UNIQUE-KEY START' "$SANDBOX/$N/dotfiles/ssh_config"

new_case "an unusable host-key file never replaces a good pin"
install
add_host alpha.test
install
cp "$UUID_PATH/known_hosts.pin" "$SANDBOX/$N/good.pin"
echo "garbage" > "$UUID_PATH/known_host_keys"
install
check "good pin kept" cmp -s "$UUID_PATH/known_hosts.pin" "$SANDBOX/$N/good.pin"

new_case "a hand-made by-host directory without stored host keys keeps its identity"
install
mkdir -p "$STORE/by-host/router.test/admin"
ssh-keygen -q -t ed25519 -N "" -f "$STORE/by-host/router.test/admin/identity"
install
check "installer exit 0" [ "$STATUS" -eq 0 ]
# The helper puts its key in slot 1 at connect time (test_conn_helper.sh);
# here: the name is not pinned, so the helper's slots apply to it.
check "its key can be offered (helper slots apply)" grep -qF -- "$STORE/conn/%C/1" <<<"$(setting admin@router.test identityfile)"
check "it is not pinned (no stored keys to pin to)" [ "$(setting admin@router.test stricthostkeychecking)" = "ask" ]

new_case "replacing the block does not grow the file"
{ OLD_BLOCK; printf '\nHost keepme\n    User someone\n'; } > "$CFG"
install
check "exactly one blank line after the block" [ "$(awk '/SSH-UNIQUE-KEY END/ {p=1; next} p && $0 == "" {n++; next} p {exit} END {print n+0}' "$CFG")" -eq 1 ]
check "text after the block kept" [ "$(setting keepme user)" = "someone" ]

new_case "provisioned hosts are kept away from the agent and indexed by key hash"
mkdir -p "$STORE/by-key/AAAAoldbase64/nested"          # an entry from the base64-named index
install
add_host alpha.test
install
check "no agent for a provisioned host" [ "$(setting root@alpha.test identityagent)" = "none" ]
check "only configured identities are offered" grep -qxE 'yes|true' <<<"$(setting root@alpha.test identitiesonly)"
HASH=$(printf '%s' "$(awk '{print $1" "$2}' "$SANDBOX/$N/hostkey.pub")" | shasum -a 256 | awk '{print $1}')
check "host key indexed under its sha256" [ "$(cd "$STORE/by-key/$HASH" && pwd -P)" = "$(cd "$UUID_PATH" && pwd -P)" ]
check "index names are one 64-hex component" [ "$(cd "$STORE/by-key" && find . -mindepth 1 -maxdepth 1 | grep -cvE '^\./[0-9a-f]{64}$')" -eq 0 ]
refute "old base64-named index entry left behind" [ -e "$STORE/by-key/AAAAoldbase64" ]
refute "helper linked onto PATH" [ -e "$HOME/bin/ssh-unique-key-conn" ]
refute "include file linked onto PATH" [ -e "$HOME/bin/_ssh-unique-key.inc.sh" ]
check "user commands linked onto PATH" [ -L "$HOME/bin/ssh-new" ]
check "an ordinary host can still reach an agent path" grep -qF "$STORE/conn/" <<<"$(setting other.test identityagent)"

new_case "a pinned name skips the connect-time helper entirely"
install
add_host alpha.test
install
rm -rf "$STORE/conn"
check "pinned.conf tags the host" grep -qx "Tag ssh-unique-key-pinned" "$UUID_PATH/pinned.conf"
check "block tests the tag before running the helper" grep -q '^Match final !tagged ssh-unique-key-pinned exec ' "$CFG"
setting root@alpha.test port >/dev/null
refute "helper ran for the pinned name" [ -d "$STORE/conn" ]
check "no host-key command for the pinned name" [ -z "$(setting root@alpha.test knownhostscommand | grep ssh-unique-key-conn)" ]
refute "per-connection identity paths listed for the pinned name" grep -qF "$STORE/conn/" <<<"$(setting root@alpha.test identityfile)"
check "still pinned" [ "$(setting root@alpha.test userknownhostsfile)" = "$UUID_PATH/known_hosts.pin" ]
setting other.test port >/dev/null
check "helper runs for a name that is not pinned" [ -d "$STORE/conn" ]
check "host-key command set for a name that is not pinned" grep -q ssh-unique-key-conn <<<"$(setting other.test knownhostscommand)"

new_case "the installer says what to do next, and how to fix PATH"
printf 'Host keepme\n' > "$CFG"
PATH="/usr/bin:/bin:/usr/sbin:/sbin:$(dirname "$(command -v ssh)")" SHELL=/bin/zsh "$REPO_ROOT/install.sh" >"$SANDBOX/$N/out" 2>&1; STATUS=$?
check "installer exit 0" [ "$STATUS" -eq 0 ]
check "says ~/bin is not on PATH" grep -q "is not on your PATH" "$SANDBOX/$N/out"
check "gives the exact line for the shell" grep -qF "export PATH=\"$HOME/bin:\$PATH\"" "$SANDBOX/$N/out"
# shellcheck disable=SC2088  # the output names the file with a literal ~
check "names the right file for zsh" grep -qF "~/.zshrc" "$SANDBOX/$N/out"
check "runs the health check" grep -q "Health check (ssh-doctor)" "$SANDBOX/$N/out"
check "lists next steps" grep -q "ssh-new user@host" "$SANDBOX/$N/out"
refute "touched the shell's startup file" [ -e "$HOME/.zshrc" ]
PATH="$HOME/bin:$PATH" "$REPO_ROOT/install.sh" >"$SANDBOX/$N/out" 2>&1
refute "PATH hint when ~/bin is on PATH" grep -q "is not on your PATH" "$SANDBOX/$N/out"

new_case "commands that no longer exist are removed on reinstall"
install
printf '#!/bin/sh\necho old\n' > "$STORE/bin/ssh-oldname"; chmod +x "$STORE/bin/ssh-oldname"
ln -s "$STORE/bin/ssh-oldname" "$HOME/bin/ssh-oldname"
ln -s "/somewhere/else/ssh-mine" "$HOME/bin/ssh-mine"          # not ours: must stay
install
refute "old command left in the store" [ -e "$STORE/bin/ssh-oldname" ]
refute "dangling link left on PATH" [ -L "$HOME/bin/ssh-oldname" ]
check "a link that is not ours is kept" [ -L "$HOME/bin/ssh-mine" ]
check "current commands still installed" [ -x "$STORE/bin/ssh-host-rotate" ]
check "current commands still installed" [ -L "$HOME/bin/ssh-host-rotate" ]

new_case "every command works when started through its link in ~/bin"
install
for cmd in "$HOME"/bin/ssh-*; do
    name=$(basename "$cmd")
    [ "$name" = "ssh-ui" ] && continue          # starts a server; its path logic is separate
    out=$("$cmd" --help 2>&1 </dev/null)
    refute "$name cannot find its include files" grep -q "No such file or directory" <<<"$out"
    check "$name prints its usage" grep -qi "usage" <<<"$out"
done
refute "include files linked onto PATH" ls "$HOME"/bin/_*

new_case "an ssh without Tag support still gets the lookup, for every connection"
printf 'Host keepme\n    User someone\n' > "$CFG"
mkdir -p "$SANDBOX/$N/oldbin"
REAL_SSH=$(command -v ssh)
cat > "$SANDBOX/$N/oldbin/ssh" <<EOF
#!/bin/sh
# Stand-in for an OpenSSH older than 9.4: no Tag, no Match tagged.
prev=""
for a in "\$@"; do
    case "\$a" in Tag=*) echo "command-line: line 0: Bad configuration option: tag" >&2; exit 255 ;; esac
    if [ "\$prev" = "-F" ] && grep -qiE '^Tag |tagged' "\$a" 2>/dev/null; then
        echo "\$a: Bad configuration option: tag" >&2
        exit 255
    fi
    prev="\$a"
done
exec "$REAL_SSH" "\$@"
EOF
chmod +x "$SANDBOX/$N/oldbin/ssh"
mkdir -p "$STORE"; add_host alpha.test
PATH="$SANDBOX/$N/oldbin:$PATH" "$REPO_ROOT/install.sh" >"$SANDBOX/$N/out" 2>&1; STATUS=$?
check "installer exit 0" [ "$STATUS" -eq 0 ]
check "lookup installed" grep -q '^Match final exec ' "$CFG"
refute "block uses tagged" grep -q tagged "$CFG"
refute "pinned.conf uses Tag" grep -q '^Tag ' "$UUID_PATH/pinned.conf"
check "that ssh parses the result for a pinned host" env PATH="$SANDBOX/$N/oldbin:$PATH" ssh -F "$CFG" -G root@alpha.test

new_case "an ssh without KnownHostsCommand gets the name-only block"
printf 'Host keepme\n    User someone\n' > "$CFG"
mkdir -p "$SANDBOX/$N/oldbin"
REAL_SSH=$(command -v ssh)
cat > "$SANDBOX/$N/oldbin/ssh" <<EOF
#!/bin/sh
# Stand-in for an OpenSSH older than 8.5: rejects KnownHostsCommand.
prev=""
for a in "\$@"; do
    if [ "\$prev" = "-F" ] && grep -q KnownHostsCommand "\$a" 2>/dev/null; then
        echo "\$a: line 5: Bad configuration option: knownhostscommand" >&2
        exit 255
    fi
    prev="\$a"
done
exec "$REAL_SSH" "\$@"
EOF
chmod +x "$SANDBOX/$N/oldbin/ssh"
PATH="$SANDBOX/$N/oldbin:$PATH" "$REPO_ROOT/install.sh" >"$SANDBOX/$N/out" 2>&1; STATUS=$?
check "installer exit 0" [ "$STATUS" -eq 0 ]
check "says what is missing" grep -q "found by name only" "$SANDBOX/$N/out"
refute "block uses KnownHostsCommand" grep -q KnownHostsCommand "$CFG"
check "name-based pinning is still installed" grep -qF 'by-host/%h/pinned.conf' "$CFG"
check "ssh parses the resulting config" ssh -F "$CFG" -G probe.invalid

new_case "uninstall removes the block and keeps the keys"
printf 'Host keepme\n    User someone\n' > "$CFG"
install
add_host alpha.test
"$REPO_ROOT/install.sh" uninstall >"$SANDBOX/$N/out" 2>&1; STATUS=$?
check "uninstall exit 0" [ "$STATUS" -eq 0 ]
refute "block left in config" grep -q 'SSH-UNIQUE-KEY' "$CFG"
check "the rest of the config kept" [ "$(setting keepme user)" = "someone" ]
check "ssh parses the config without complaint" [ -z "$(ssh -F "$CFG" -G probe.invalid 2>&1 >/dev/null </dev/null | grep -v 'Pseudo-terminal')" ]
check "keys kept" [ -f "$UUID_PATH/root/identity" ]
refute "commands left on PATH" [ -e "$HOME/bin/ssh-new" ]

new_case "keys the user lists for every host are pointed out"
install
add_host alpha.test
printf '\nIdentityFile ~/.ssh/id_shared\n' >> "$CFG"
install
check "installer names the shared key" grep -q "id_shared" "$SANDBOX/$N/out"
check "and says how to keep it for ordinary hosts only" grep -qF "Match !tagged ssh-unique-key-pinned" "$SANDBOX/$N/out"

new_case "a per-host key path is not flagged as shared"
install
add_host alpha.test
printf '\nHost *\n    IdentityFile ~/.ssh/keys/%%r@%%h\n' >> "$CFG"
install
check "installer exit 0" [ "$STATUS" -eq 0 ]
refute "installer warns about the per-host path" grep -q "also lists these keys" "$SANDBOX/$N/out"
check "the line is left in the config" grep -qF 'IdentityFile ~/.ssh/keys/%r@%h' "$CFG"

new_case "a host-key file without a host column (early versions) is still pinned"
install
add_host alpha.test
awk '{print $2" "$3}' "$UUID_PATH/known_host_keys" > "$SANDBOX/$N/two-col"
cp "$SANDBOX/$N/two-col" "$UUID_PATH/known_host_keys"
install
check "installer exit 0" [ "$STATUS" -eq 0 ]
refute "installer warned about this host" grep -q "Could not write pin files" "$SANDBOX/$N/out"
check "pin holds the stored host key" [ "$(cat "$UUID_PATH/known_hosts.pin")" = "* $(cat "$SANDBOX/$N/two-col")" ]
check "host verifies against its pin" [ "$(setting root@alpha.test userknownhostsfile)" = "$UUID_PATH/known_hosts.pin" ]
check "identity comes from this host's directory" grep -qF -- "$UUID_PATH/%r/identity" <<<"$(setting root@alpha.test identityfile)"
refute "trusted.conf left behind" [ -e "$UUID_PATH/trusted.conf" ]

new_case "a config that cannot be written: the install says so and stops"
printf 'Host example\n    User me\n' > "$CFG"
cp "$CFG" "$SANDBOX/$N/cfg.before"
chmod 400 "$CFG"
install
chmod 600 "$CFG"
if [ "$(id -u)" -ne 0 ]; then                 # root writes a 0400 file anyway
    check "installer exit non-zero" [ "$STATUS" -ne 0 ]
    check "says writing failed and where the backup is" grep -q "Writing .* failed; restore it from" "$SANDBOX/$N/out"
    refute "says the config was updated" grep -q "Config updated" "$SANDBOX/$N/out"
    check "config unchanged" cmp -s "$CFG" "$SANDBOX/$N/cfg.before"
fi

new_case "a command that cannot be copied: the install says so and stops"
mkdir -p "$STORE/bin"
mkdir "$STORE/bin/ssh-list"                   # a directory where a command goes
install
check "installer exit non-zero" [ "$STATUS" -ne 0 ]
check "says the copy failed" grep -q "Copying the commands to .* failed" "$SANDBOX/$N/out"
refute "says the install completed" grep -q "Installation complete" "$SANDBOX/$N/out"

new_case "index_host_keys reports a link it could not make"
install
add_host alpha.test
chmod 500 "$STORE/by-key"
( source "$STORE/bin/_ssh-unique-key.inc.sh"; rm -f "${KEY_DIR:?}"/* 2>/dev/null; index_host_keys "$UUID_PATH" ) 2>/dev/null; st=$?
chmod 700 "$STORE/by-key"
if [ "$(id -u)" -ne 0 ]; then
    check "non-zero when a link fails" [ "$st" -ne 0 ]
fi
( source "$STORE/bin/_ssh-unique-key.inc.sh"; index_host_keys "$UUID_PATH" ); st=$?
check "zero when every link is made" [ "$st" -eq 0 ]

export HOME="$REAL_HOME"
exit "$rc"
