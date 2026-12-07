#!/bin/bash
# tests/fixtures/build.sh STATE HOME_DIR — build a key store in a known state
# under HOME_DIR/.ssh/unique_keys, using the real commands wherever they need
# no network (the test doubles in tests/bash/stubs* stand in for the server).
# scripts/check fixtures runs ssh-doctor against each state.
#
# States, each building on the one before:
#   clean       installed, nothing provisioned
#   provisioned two hosts as ssh-new leaves them: one with two names and two
#               logins, the other with one; a per-host option (ssh-conf)
#   rotated     provisioned, then one host's host key changed and accepted
#               (ssh-host-rotate) and one login's key rotated (ssh-user-rotate)
#   template    rotated, plus a standard template (ssh-template) with a login
#               linked to it
#   deleted     template, then a login removed (ssh-del)
#
# Generated, not committed: a fixture tree holds private keys and absolute
# links, neither of which belongs in the repository.
set -eu
STATE="$1"
export HOME="$2"
REPO_ROOT=$(cd "$(dirname "$0")/../.." && pwd)
STUBS="$REPO_ROOT/tests/bash/stubs"
KEYSCAN_STUB="$REPO_ROOT/tests/bash/stubs-keyscan"
unset SSH_AUTH_SOCK
mkdir -p "$HOME/.ssh"; chmod 700 "$HOME/.ssh"
export PATH="$HOME/bin:$PATH"
K="$HOME/.ssh/unique_keys"
W="$HOME/work"; mkdir -p "$W"

blob() { awk '{print $1" "$2}' "$1"; }
sha() { printf '%s' "$1" | shasum -a 256 | awk '{print $1}'; }

# provision HOSTKEY NAME... ; USERS — what ssh-new leaves (no network here).
provision() {
    local hk="$1" d n; shift
    d="$K/host-uuid/$(sha "$(blob "$hk.pub")")"
    mkdir -p -m 700 "$d"
    : > "$d/known_host_keys"; : > "$d/config"
    for n in "$@"; do echo "$n $(blob "$hk.pub")" >> "$d/known_host_keys"; ln -s "$d" "$K/by-host/$n"; done
    ( source "$K/bin/_ssh-unique-key.inc.sh"; write_host_pin "$d"; index_host_keys "$d" )
    PDIR="$d"
}
login() { # DIR USER TYPE
    mkdir -p -m 700 "$1/$2"
    ssh-keygen -q -t "$3" -N "" -C "$2" -f "$1/$2/identity"
}

"$REPO_ROOT/install.sh" >"$W/install.log" 2>&1
[ "$STATE" = clean ] && exit 0

ssh-keygen -q -t ed25519 -N "" -f "$W/hk_alpha"
ssh-keygen -q -t ed25519 -N "" -f "$W/hk_beta"
provision "$W/hk_alpha" alpha.test alias.test; ALPHA="$PDIR"
login "$ALPHA" root ed25519; login "$ALPHA" deploy rsa
provision "$W/hk_beta" beta.test; BETA="$PDIR"
login "$BETA" admin ed25519
ssh-conf alpha.test Port 2222 >/dev/null
[ "$STATE" = provisioned ] && exit 0

# The host key of beta.test changed; accepted with --expect (keyscan double).
ssh-keygen -q -t ed25519 -N "" -f "$W/hk_beta2"
FAKE_SCAN="$W/scan"; blob "$W/hk_beta2.pub" > "$FAKE_SCAN"; export FAKE_SCAN
PATH="$KEYSCAN_STUB:$PATH" ssh-host-rotate --expect "$(ssh-keygen -l -f "$W/hk_beta2.pub" | awk '{print $2}')" beta.test >/dev/null 2>&1
# deploy@alpha.test's RSA key rotated up (ssh double as the server).
export FAKE_REMOTE="$W/remote"; mkdir -p "$FAKE_REMOTE/home/.ssh"; : > "$FAKE_REMOTE/log"
blob "$W/hk_alpha.pub" > "$FAKE_REMOTE/hostkey"
echo "ssh-ed25519,ecdsa-sha2-nistp256,rsa-sha2-512" > "$FAKE_REMOTE/sigalgs"
cat "$ALPHA/deploy/identity.pub" > "$FAKE_REMOTE/home/.ssh/authorized_keys"
PATH="$STUBS:$PATH" ssh-user-rotate deploy@alpha.test >/dev/null 2>&1
[ "$STATE" = rotated ] && exit 0

ssh-template create work >/dev/null
ssh-template generate-keys work >/dev/null 2>&1
mkdir -p -m 700 "$ALPHA/ci"
ln -s "../../../templates/work/id_ed25519" "$ALPHA/ci/identity"
ln -s "../../../templates/work/id_ed25519.pub" "$ALPHA/ci/identity.pub"
[ "$STATE" = template ] && exit 0

ssh-del --yes --keep-remote admin@beta.test >/dev/null 2>&1
[ "$STATE" = deleted ] && exit 0

echo "unknown fixture state: $STATE" >&2
exit 64
