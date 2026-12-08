#!/bin/bash
# Stage: fixtures — build the store in each known state (tests/fixtures/
# build.sh) and require ssh-doctor to find nothing wrong with it: the current
# layout, every link inside the store, keys private, pins current.
set -u
cd "$REPO_ROOT" || exit 1

rc=0
for state in clean provisioned rotated template deleted; do
    home=$(mktemp -d "${TMPDIR:-/tmp}/sshuk-fx.XXXXXX")
    if ! bash tests/fixtures/build.sh "$state" "$home" >"$home.build" 2>&1; then
        echo "  FAIL $state: could not build it" >&2
        sed 's/^/      | /' "$home.build" >&2
        rc=1
    elif ! out=$(HOME="$home" PATH="$home/bin:$PATH" "$home/bin/ssh-doctor" </dev/null 2>&1); then
        echo "  FAIL $state: ssh-doctor reports problems" >&2
        printf '%s\n' "$out" | grep -E '\[FAIL\]|->' | sed 's/^/      | /' >&2
        rc=1
    elif ! grep -q "store layout: schema 2" <<<"$out"; then
        echo "  FAIL $state: not at the current schema" >&2
        rc=1
    else
        echo "  ok  $state"
    fi
    rm -rf "$home" "$home.build"
done
exit "$rc"
