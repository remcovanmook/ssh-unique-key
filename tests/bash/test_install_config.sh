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
refute "config mentions %K" grep -q '%K' "$CFG"
check "block is at the top" [ "$(head -1 "$CFG")" = "# --- SSH-UNIQUE-KEY START ---" ]
check "pre-existing config kept" [ "$(setting keepme user)" = "someone" ]
check "backup equals the original" cmp -s "$SANDBOX/$N/original" "$(ls "$CFG".sshuk-backup-* | head -1)"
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
check "no second backup" [ "$(ls "$CFG".sshuk-backup-* | wc -l)" -eq 1 ]

new_case "old %K block is replaced and existing hosts are pinned"
mkdir -p "$STORE"
{ printf '# my notes\n'; OLD_BLOCK; printf '\nHost keepme\n    User someone\n'; } > "$CFG"
add_host alpha.test
refute "precondition: ssh rejects the old block" ssh -F "$CFG" -G probe.invalid
install
check "installer exit 0" [ "$STATUS" -eq 0 ]
check "ssh parses the resulting config" ssh -F "$CFG" -G probe.invalid
refute "config mentions %K" grep -q '%K' "$CFG"
check "exactly one block" [ "$(count 'SSH-UNIQUE-KEY START' "$CFG")" -eq 1 ]
check "text before the old block kept" grep -qx '# my notes' "$CFG"
check "text after the old block kept" [ "$(setting keepme user)" = "someone" ]
check "pin file generated" [ "$(awk '{print $1}' "$UUID_PATH/known_hosts.pin")" = "*" ]
check "pin holds the stored host key" grep -qF -- "$(awk '{print $2}' "$SANDBOX/$N/hostkey.pub")" "$UUID_PATH/known_hosts.pin"
check "pin files are private" [ "$(ls -l "$UUID_PATH/pinned.conf" | cut -c1-10)" = "-rw-------" ]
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

export HOME="$REAL_HOME"
exit "$rc"
