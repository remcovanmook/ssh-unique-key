#!/bin/bash
# Every change made through the web UI lands in ssh-history (REFACTOR.md
# Phase 4 exit gate). Starts the real UI server in a sandboxed HOME, calls
# each mutating endpoint the way the page does, and checks that the history
# gained exactly the entries that change should write.
#
# No network and no sshd: ssh and ssh-keyscan are the test doubles in
# tests/bash/stubs and tests/bash/stubs-keyscan; one fake server, a.test.
set -u
REPO_ROOT=${REPO_ROOT:-$(cd "$(dirname "$0")/../.." && pwd)}
REAL_PATH="$PATH"
S=$(mktemp -d /tmp/sshuk-uih.XXXXXX) && S=$(cd "$S" && pwd -P)
UI_PID=""
trap '[ -z "$UI_PID" ] || kill "$UI_PID" 2>/dev/null; rm -rf "$S"' EXIT
unset SSH_AUTH_SOCK

rc=0; CASE=""
fail() { echo "  FAIL [$CASE] $*" >&2; rc=1; }

export HOME="$S/home"; mkdir -p "$HOME/.ssh"; chmod 700 "$HOME/.ssh"
export PATH="$HOME/bin:$REAL_PATH"
K="$HOME/.ssh/unique_keys"
"$REPO_ROOT/install.sh" >"$S/install.out" 2>&1 || { echo "  FAIL install"; cat "$S/install.out"; exit 1; }
# From here on ssh and ssh-keyscan are the test doubles.
export PATH="$REPO_ROOT/tests/bash/stubs:$REPO_ROOT/tests/bash/stubs-keyscan:$HOME/bin:$REAL_PATH"

# The fake server a.test: one ed25519 host key; it accepts ecdsa P-384 user
# keys too, so the bulk upgrade has something to do.
mkdir -p "$S/remote/home/.ssh"
ssh-keygen -q -t ed25519 -N "" -f "$S/hostkey"
awk '{print $1" "$2}' "$S/hostkey.pub" > "$S/scan"
cp "$S/scan" "$S/remote/hostkey"
export FAKE_SCAN="$S/scan" FAKE_REMOTE="$S/remote"

for d in root@a.test deploy@a.test root@alias.test; do
    ssh-new --no-connect "$d" >"$S/new.out" 2>&1 </dev/null ||
        { echo "  FAIL setup: ssh-new $d"; cat "$S/new.out"; exit 1; }
done
UUID=$(basename "$(readlink "$K/by-host/a.test")")
[ "$(basename "$(readlink "$K/by-host/alias.test")")" = "$UUID" ] ||
    { echo "  FAIL setup: alias.test is not a second name of a.test"; exit 1; }
cat "$K/host-uuid/$UUID"/*/identity.pub > "$S/remote/home/.ssh/authorized_keys"
echo "ecdsa-sha2-nistp384,ssh-ed25519" > "$S/remote/sigalgs"

# actions — the history's action names, one per line, oldest first.
actions() {
    ssh-history --json 2>/dev/null | python3 -c '
import json, sys
for line in sys.stdin:
    try:
        o = json.loads(line)
    except ValueError:
        continue
    if o.get("event") == "entry":
        print(o["action"])'
}

# The UI on a free port; its first line carries the one-time token.
python3 -u "$REPO_ROOT/lib/ssh-ui.py" --no-browser --port 0 >"$S/ui.out" 2>&1 &
UI_PID=$!
for _ in $(seq 100); do grep -q 'token=' "$S/ui.out" && break; sleep 0.1; done
URL=$(grep -oE 'http://[^ ]+token=[A-Za-z0-9_-]+' "$S/ui.out" | head -1)
[ -n "$URL" ] || { echo "  FAIL the UI did not start"; cat "$S/ui.out"; exit 1; }
ORIGIN=$(sed -E 's|^(http://[^/]+).*|\1|' <<<"$URL")
TOKEN=${URL##*token=}

# call METHOD PATH [FORM] — a request as the page makes it (cookie, Origin,
# form body); prints the HTTP status, then the body on the next line.
call() {
    python3 - "$ORIGIN" "$TOKEN" "$1" "$2" "${3:-}" <<'EOF'
import http.client, sys, urllib.parse
origin, token, method, path, form = sys.argv[1:]
u = urllib.parse.urlsplit(origin)
c = http.client.HTTPConnection(u.hostname, u.port, timeout=300)
c.request(method, path, body=form.encode(), headers={
    "Cookie": "auth_token=" + token, "Origin": origin,
    "Content-Type": "application/x-www-form-urlencoded"})
r = c.getresponse()
print(r.status)
print(r.read().decode(errors="replace").replace("\n", " "))
EOF
}

# op LABEL "EXPECTED ACTIONS" METHOD PATH [FORM] — the call succeeds and the
# history gains exactly these entries, in this order.
op() {
    local label="$1" want="$2" before out status got; shift 2
    CASE="$label"
    before=$(actions | grep -c .)
    out=$(call "$@"); status=$(head -1 <<<"$out")
    [ "$status" = 200 ] || fail "HTTP $status: $(sed -n 2p <<<"$out" | cut -c1-300)"
    grep -q '"ok": *true' <<<"$(sed -n 2p <<<"$out")" || fail "response is not ok: $(sed -n 2p <<<"$out" | cut -c1-300)"
    got=$(actions | tail -n +"$((before + 1))" | paste -sd' ' -)
    [ "$got" = "$want" ] || fail "history gained '${got}', expected '$want'"
}

op "create a standard template" "template-create template-genkeys" POST /api/templates "name=t1&type=standard"
op "delete a template"          "template-delete"                  DELETE /api/templates/t1
op "create a hardware-key template" "template-create"              POST /api/templates "name=t2&type=sk"
op "rotate one login"           "rotate-key"                       POST /api/user/rotate "uuid=$UUID&user=root"
op "bulk upgrade"               "rotate-key"                       POST /api/rotate/upgrade ""
op "remove a host name"         "unlink-name"                      POST /api/name/delete "uuid=$UUID&name=alias.test"
op "delete a login"             "delete-user"                      POST /api/user/delete "uuid=$UUID&user=deploy"

# A refused change writes nothing: deleting a login that does not exist.
CASE="a refused delete writes no history"
before=$(actions | grep -c .)
out=$(call POST /api/user/delete "uuid=$UUID&user=nobody")
[ "$(head -1 <<<"$out")" != 200 ] || fail "deleting a missing login succeeded"
[ "$(actions | grep -c .)" = "$before" ] || fail "history changed"

exit "$rc"
