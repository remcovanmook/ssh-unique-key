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
(umask 077 && mkdir -p "$D/root"); ssh-keygen -q -t ed25519 -N "" -f "$D/root/identity"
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

CASE="ssh-conf --json: one result, failures included"
J="$REPO_ROOT/tests/bash/jsonl_check.py"
jconf() { OUT=$(ssh-conf --json "$@" 2>"$SANDBOX/err" </dev/null); STATUS=$?; }
jconf alpha.test Compression yes
check "set: exit 0" [ "$STATUS" -eq 0 ]
check "set: result" python3 "$J" "$OUT" 'r == {"event":"result","ok":True,"host":"alpha.test","action":"set","option":"Compression","value":"yes","changed":True}'
check "human text on stderr" grep -q "Set 'Compression'" "$SANDBOX/err"
jconf alpha.test
check "show: the options as a list" python3 "$J" "$OUT" 'r["ok"] and "Compression yes" in r["options"]'
jconf alpha.test --remove Compression
check "remove: changed" python3 "$J" "$OUT" 'r["action"] == "remove" and r["changed"] is True'
jconf alpha.test --remove Compression
check "remove again: unchanged: exit status" [ "$STATUS" -eq 0 ]
check "remove again: unchanged" python3 "$J" "$OUT" 'r["changed"] is False'
jconf nothere.test Port 22
check "err: exit 1" [ "$STATUS" -eq 1 ]
check "err: ok false with the message" python3 "$J" "$OUT" 'r["ok"] is False and r["error"] == "nothere.test is not a provisioned host." and r["exit"] == 1'
jconf ../x Port 22
check "a validator's error (in a subshell) is the result's error" python3 "$J" "$OUT" 'r["error"] == "Invalid hostname."'
jconf alpha.test Port abc
check "ssh's refusal reaches the result: exit status" [ "$STATUS" -ne 0 ]
check "ssh's refusal reaches the result" python3 "$J" "$OUT" 'r["error"].startswith("ssh rejects that")'
OUT=$(ssh-conf alpha.test -- --json 2>/dev/null </dev/null)
check "after --, --json is not an option" [ "${OUT:0:1}" != "{" ]

CASE="json_result: fields, numbers, lists and escaping"
jr() { ( source "$K/bin/_ssh-unique-key.inc.sh"; _JSON_CHILD=1; json_result "$@" 3>&1 ); }
check "strings are escaped" python3 -c 'import json,sys; assert json.loads(sys.argv[1]) == {"event":"result","ok":True,"s":"a \"q\" \\ b\tc"}' "$(jr true s $'a "q" \\ b\tc')"
check "%: numbers and literals" python3 -c 'import json,sys; assert json.loads(sys.argv[1]) == {"event":"result","ok":False,"n":42,"m":-3,"t":True,"z":None}' "$(jr false %n 42 %m -3 %t true %z null)"
for v in 4-2 '' 1.5 - --1 007 1e3; do
    check "%: '$v' is a string" python3 -c 'import json,sys; assert json.loads(sys.argv[1])["n"] == sys.argv[2]' "$(jr true %n "$v")" "$v"
done
check "%: 0 is a number" python3 -c 'import json,sys; assert json.loads(sys.argv[1])["n"] == 0' "$(jr true %n 0)"
check "@: a list, empty lines skipped" python3 -c 'import json,sys; assert json.loads(sys.argv[1])["l"] == ["a b", "c"]' "$(jr true @l $'a b\n\nc\n')"
check "@: an empty list" python3 -c 'import json,sys; assert json.loads(sys.argv[1])["l"] == []' "$(jr true @l "")"
check "ok is true or false, nothing else" python3 -c 'import json,sys; assert json.loads(sys.argv[1])["ok"] is False' "$(jr yes)"
check "a control character is dropped" python3 -c 'import json,sys; assert json.loads(sys.argv[1])["s"] == "ab"' "$(jr true s $'a\x01b')"

CASE="ssh-history"
out=$(ssh-history 2>&1 </dev/null); st=$?
check "no command lists recent operations" [ "$st" -eq 0 ]
check "no command lists recent operations" grep -q "conf-update" <<<"$out"
printf '%s\n' '{"ts":"2026-01-01T00:00:00Z","user":"u","action":"gen-key","target":"root@alpha.test","details":"x"}' \
    '{"ts":"2026-01-01T00:00:01Z","user":"u","action":"gen-key","target":"root@alphaXtest","details":"y"}' >> "$K/history.jsonl"
out=$(ssh-history keys alpha.test 2>&1 </dev/null)
check "keys <host> includes user@host entries" grep -q "root@alpha.test" <<<"$out"
refute "keys <host> treats the name as a pattern" grep -q "alphaXtest" <<<"$out"
out=$(ssh-history list -n x 2>&1 </dev/null); st=$?
check "-n needs a number" [ "$st" -ne 0 ]
J="$REPO_ROOT/tests/bash/jsonl_check.py"
out=$(ssh-history --json keys alpha.test 2>/dev/null </dev/null); st=$?
check "--json: exit 0" [ "$st" -eq 0 ]
check "--json: one entry per row, the count last" python3 "$J" "$out" 'r["ok"] and r["count"] == len(ev) and all(e["event"] == "entry" for e in ev) and {"ts":"2026-01-01T00:00:00Z","user":"u","action":"gen-key","target":"root@alpha.test","details":"x","event":"entry"} in ev'
check "--json: the name is not a pattern" python3 "$J" "$out" 'all(e["target"] != "root@alphaXtest" for e in ev)'
out=$(ssh-history --json list -n x 2>/dev/null </dev/null)
check "--json: a bad -n is a failed result" python3 "$J" "$out" 'r["ok"] is False and r["error"] == "-n takes a number."'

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
check "a multi-line notice is refused" [ "$?" -ne 0 ]
check "a multi-line notice is refused" [ ! -e "$D/notice.txt" ]

CASE="hostile CLI input is refused before anything happens"
MARK="$SANDBOX/injected"
before=$(cd "$K" && find . | sort | shasum)
# shellcheck disable=SC2016  # the $(...) must reach the command unexpanded
for arg in 'root@$(touch '"$MARK"')' '$(touch '"$MARK"')@host' 'root@host;touch '"$MARK" \
           '-oProxyCommand=touch '"$MARK" 'root@-oProxyCommand=x' 'root@../../etc' 'ro ot@host' $'root@host\nx'; do
    out=$(ssh-new --no-connect "$arg" 2>&1 </dev/null); st=$?
    check "ssh-new refuses: $arg" [ "$st" -ne 0 ]
    check "  ...as invalid input or an unknown option, before scanning" grep -qE "Invalid|Unknown option" <<<"$out"
    refute "  ...after trying the network" grep -q "Checking host" <<<"$out"
done
out=$(ssh-new --no-connect --template '../../x' root@alpha.test 2>&1 </dev/null)
check "ssh-new refuses a path-like template name" [ "$?" -ne 0 ]
# shellcheck disable=SC2016  # the $(...) must reach the command unexpanded
out=$(ssh-new --no-connect --key-comment 'a$(touch '"$MARK"')' root@alpha.test 2>&1 </dev/null)
check "ssh-new refuses a key comment with shell syntax" [ "$?" -ne 0 ]
# shellcheck disable=SC2016  # the $(...) must reach the command unexpanded
for name in '../escape' '../../x' 'a/b' '-x' '..' 'x$(touch '"$MARK"')'; do
    out=$(ssh-template create "$name" 2>&1 </dev/null); st=$?
    check "ssh-template refuses: $name" [ "$st" -ne 0 ]
done
refute "a template directory escaped the store" [ -e "$K/escape" ]
refute "a template directory escaped the store" [ -e "$HOME/.ssh/x" ]
refute "any injected command ran" [ -e "$MARK" ]
check "store unchanged" [ "$(cd "$K" && find . | sort | shasum)" = "$before" ]

CASE="ssh-template generate-opk: the issuer is validated and passed as one argument"
mkdir -p "$SANDBOX/opkbin"
printf '#!/bin/sh\nprintf "%%s\\n" "$@" > "%s"\nexit 0\n' "$SANDBOX/opk.args" > "$SANDBOX/opkbin/opkssh"
chmod +x "$SANDBOX/opkbin/opkssh"
ssh-template create opk1 >/dev/null 2>&1 </dev/null
out=$(printf 'https://evil.example --insecure\n' | PATH="$SANDBOX/opkbin:$PATH" ssh-template generate-opk opk1 2>&1); st=$?
check "an issuer with an extra argument is refused" [ "$st" -ne 0 ]
refute "opkssh was run with it" [ -e "$SANDBOX/opk.args" ]
out=$(printf 'https://idp.example.com/realms/x\n/nonexistent\n' | PATH="$SANDBOX/opkbin:$PATH" ssh-template generate-opk opk1 2>&1)
check "a valid issuer reaches opkssh as exactly one argument" [ "$(cat "$SANDBOX/opk.args" 2>/dev/null)" = "$(printf 'login\n--issuer\nhttps://idp.example.com/realms/x')" ]

CASE="host key selection compares the key type exactly"
pick() { ( source "$K/bin/_ssh-unique-key.inc.sh"; get_host_uuid_from_scan_data "$1" ) 2>/dev/null; }
ktype() { ( source "$K/bin/_ssh-unique-key.inc.sh"; get_best_key_type_from_scan_data "$1" ) 2>/dev/null; }
h() { printf '%s' "$1" | shasum -a 256 | awk '{print $1}'; }
SCAN=$(printf '%s\n' "h sk-ssh-ed25519@openssh.com AAAAsk" "h ssh-mldsa44-ed25519 AAAAhybrid" "h sk-ecdsa-sha2-nistp256@openssh.com AAAAske" "h ecdsa-sha2-nistp256 AAAAec")
check "other types containing ed25519/ecdsa are not 'the' ed25519/ecdsa key" [ "$(pick "$SCAN")" = "$(h "ecdsa-sha2-nistp256 AAAAec")" ]
check "and the type to generate follows" [ "$(ktype "$SCAN")" = "ecdsa" ]
SCAN2=$(printf '%s\n' "$SCAN" "h ssh-ed25519 AAAAed")
check "plain ed25519 wins when present" [ "$(pick "$SCAN2")" = "$(h "ssh-ed25519 AAAAed")" ]
check "rsa-only host whose key data happens to contain 'ecdsa'" [ "$(ktype "h ssh-rsa AAAAxecdsax")" = "rsa" ]

CASE="-V is version and -v is verbose, as in ssh"
for cmd in ssh-new ssh-del ssh-conf ssh-template ssh-host-rotate ssh-user-rotate ssh-list ssh-doctor ssh-history ssh-backup ssh-restore; do
    out=$("$cmd" -V 2>&1 </dev/null)
    check "$cmd -V prints the version" grep -q "ssh-unique-key version" <<<"$out"
done
out=$(ssh-list -v 2>&1 </dev/null); st=$?
check "ssh-list -v runs (verbose), not version" [ "$st" -eq 0 ]
refute "ssh-list -v runs (verbose), not version" grep -q "ssh-unique-key version" <<<"$out"

CASE="ssh-new refuses a name that is a hand-made entry, before scanning"
(umask 077 && mkdir -p "$K/by-host/hand.test/admin")
ssh-keygen -q -t ed25519 -N "" -f "$K/by-host/hand.test/admin/identity"
hosts_before=$(printf '%s\n' "$K"/host-uuid/*)
export FAKE_SCAN="$SANDBOX/scan"; : > "$FAKE_SCAN"
out=$(PATH="$REPO_ROOT/tests/bash/stubs-keyscan:$PATH" ssh-new --no-connect admin@hand.test 2>&1 </dev/null); st=$?
check "refused" [ "$st" -ne 0 ]
check "says it is a hand-made entry and how to proceed" grep -q "made by hand" <<<"$out"
check "says it is a hand-made entry and how to proceed" grep -q "mv '" <<<"$out"
refute "scanned the host" [ -s "$FAKE_SCAN.args" ]
check "no new host" [ "$(printf '%s\n' "$K"/host-uuid/*)" = "$hosts_before" ]
check "the hand-made entry is untouched" [ -d "$K/by-host/hand.test" ]
check "the hand-made entry is untouched" [ ! -L "$K/by-host/hand.test" ]
check "the hand-made entry is untouched" [ "$(ls "$K/by-host/hand.test")" = "admin" ]
rm -rf "$K/by-host/hand.test"

CASE="ssh-del --name removes one name and nothing else"
ln -s "$D" "$K/by-host/alias.test"; ln -s "$D" "$K/by-host/third.test"
cp -p "$D/known_host_keys" "$SANDBOX/khk.before"; cp -p "$D/known_hosts.pin" "$SANDBOX/pin.before"
index_before=$(ls "$K/by-key")
out=$(ssh-del --name alias.test 2>&1 </dev/null); st=$?
check "no terminal, no --yes: refused" [ "$st" -ne 0 ]
check "name kept when refused" [ -L "$K/by-host/alias.test" ]
out=$(ssh-del --yes --json --name alias.test 2>/dev/null </dev/null); st=$?
check "exit 0" [ "$st" -eq 0 ]
refute "name removed" [ -e "$K/by-host/alias.test" ]
check "the other names kept" [ -L "$K/by-host/alpha.test" ]
check "the other names kept" [ -L "$K/by-host/third.test" ]
check "the login kept" [ -f "$D/root/identity" ]
check "stored host keys unchanged" cmp -s "$D/known_host_keys" "$SANDBOX/khk.before"
check "pin unchanged" cmp -s "$D/known_hosts.pin" "$SANDBOX/pin.before"
check "index unchanged" [ "$(ls "$K/by-key")" = "$index_before" ]
check "JSON result on stdout" python3 -c 'import json,sys; r=json.loads(sys.argv[1]); assert r["ok"] is True and r["action"]=="unlink-name" and r["name"]=="alias.test" and r["remaining"]=="alpha.test third.test", r' "$out"
check "history records it" grep -q '"action":"unlink-name","target":"alias.test"' "$K/history.jsonl"
out=$(ssh-del --yes --name third.test 2>&1 </dev/null)
out=$(ssh-del --yes --name alpha.test 2>&1 </dev/null); st=$?
check "the last name is refused" [ "$st" -ne 0 ]
check "the last name is refused" grep -q "last name" <<<"$out"
check "the last name kept" [ -L "$K/by-host/alpha.test" ]
for bad in nothere.test "root@alpha.test" "../alpha.test" "-oProxyCommand=x"; do
    out=$(ssh-del --yes --name "$bad" 2>&1 </dev/null); st=$?
    check "refuses '$bad'" [ "$st" -ne 0 ]
done
(umask 077 && mkdir -p "$K/by-host/hand.test/admin")
out=$(ssh-del --yes --name hand.test 2>&1 </dev/null); st=$?
check "refuses a hand-made entry" [ "$st" -ne 0 ]
check "refuses a hand-made entry" [ -d "$K/by-host/hand.test/admin" ]
rm -rf "$K/by-host/hand.test"
ln -s "$K/host-uuid/$(printf '%064d' 0)" "$K/by-host/gone.test"
out=$(ssh-del --yes --name gone.test 2>&1 </dev/null); st=$?
check "a name of a host that is gone is removed" [ "$st" -eq 0 ]
check "a name of a host that is gone is removed" [ ! -L "$K/by-host/gone.test" ]
check "the real host untouched" [ -L "$K/by-host/alpha.test" ]
check "the real host untouched" [ -f "$D/root/identity" ]

CASE="ssh-del --expect-host: refuses a name that leads to another host"
ln -s "$D" "$K/by-host/beta.test"
out=$(ssh-del --yes --expect-host "$(printf '%064d' 1)" --name beta.test 2>&1 </dev/null); st=$?
check "name mode: refused" [ "$st" -ne 0 ]
check "name mode: refused" grep -q "expected host" <<<"$out"
check "name kept" [ -L "$K/by-host/beta.test" ]
out=$(ssh-del --yes --keep-remote --expect-host "$(printf '%064d' 1)" root@beta.test 2>&1 </dev/null); st=$?
check "login mode: refused" [ "$st" -ne 0 ]
check "login mode: refused" grep -q "expected host" <<<"$out"
check "login kept" [ -f "$D/root/identity" ]
out=$(ssh-del --yes --expect-host "../x" --name beta.test 2>&1 </dev/null); st=$?
check "a malformed host id is refused" [ "$st" -ne 0 ]
check "a malformed host id is refused" [ -L "$K/by-host/beta.test" ]
out=$(ssh-del --yes --expect-host "$(basename "$D")" --name beta.test 2>&1 </dev/null); st=$?
check "the right host: removed" [ "$st" -eq 0 ]
check "the right host: removed" [ ! -e "$K/by-host/beta.test" ]

CASE="ssh-template --json: create and generate-keys, all or nothing"
T="$K/templates"
out=$(ssh-template --json create fleet 2>/dev/null </dev/null); st=$?
check "create: exit 0" [ "$st" -eq 0 ]
check "create: one JSON object on stdout" python3 -c 'import json,sys; r=json.loads(sys.argv[1]); assert r=={"ok":True,"action":"template-create","name":"fleet"}, r' "$out"
out=$(ssh-template --json generate-keys fleet 2>/dev/null </dev/null); st=$?
check "generate-keys: exit 0" [ "$st" -eq 0 ]
check "generate-keys: JSON names the keys" python3 -c 'import json,sys; r=json.loads(sys.argv[1]); assert r["ok"] and r["keys"]=="ed25519 ecdsa-384 rsa-4096", r' "$out"
check "ecdsa is P-384" [ "$(ssh-keygen -l -f "$T/fleet/id_ecdsa.pub" | awk '{print $1}')" = 384 ]
check "rsa is 4096" [ "$(ssh-keygen -l -f "$T/fleet/id_rsa.pub" | awk '{print $1}')" = 4096 ]
# GNU stat first: there `stat -f` means file-system status and "succeeds".
check "private keys 600" [ "$(stat -c %a "$T/fleet/id_ed25519" 2>/dev/null || stat -f %Lp "$T/fleet/id_ed25519")" = 600 ]
refute "no temporary folder left" ls -d "$T/fleet"/.gen.*
check "history records it" grep -q '"action":"template-genkeys","target":"fleet"' "$K/history.jsonl"
fp=$(ssh-keygen -l -f "$T/fleet/id_ed25519.pub")
out=$(ssh-template generate-keys fleet 2>&1 </dev/null); st=$?
check "again: refused" [ "$st" -ne 0 ]
check "again: refused" grep -q "already has keys" <<<"$out"
check "again: keys unchanged" [ "$(ssh-keygen -l -f "$T/fleet/id_ed25519.pub")" = "$fp" ]
# ssh-keygen fails on the third key: nothing is left behind.
mkdir -p "$SANDBOX/failkg"
cat > "$SANDBOX/failkg/ssh-keygen" <<EOF
#!/bin/sh
case " \$* " in *" -t rsa "*) echo "simulated failure" >&2; exit 1 ;; esac
exec "$(command -v ssh-keygen)" "\$@"
EOF
chmod +x "$SANDBOX/failkg/ssh-keygen"
ssh-template create half >/dev/null 2>&1 </dev/null
out=$(PATH="$SANDBOX/failkg:$PATH" ssh-template generate-keys half 2>&1 </dev/null); st=$?
check "a failing ssh-keygen: refused" [ "$st" -ne 0 ]
check "a failing ssh-keygen: refused" grep -q "nothing was changed" <<<"$out"
refute "no key left behind" ls "$T/half"/id_*
refute "no temporary folder left" ls -d "$T/half"/.gen.*

CASE="ssh-template --json list"
ssh-template create plain >/dev/null 2>&1 </dev/null
(umask 077 && mkdir -p "$T/opkt"); echo opk > "$T/opkt/.type"; echo https://issuer.test > "$T/opkt/.issuer"
(umask 077 && mkdir -p "$T/hw"); : > "$T/hw/id_ed25519_sk"
out=$(ssh-template --json list 2>/dev/null </dev/null); st=$?
check "exit 0" [ "$st" -eq 0 ]
check "every template, with its type" python3 -c 'import json,sys; r=json.loads(sys.argv[1]); t={x["name"]:x for x in r["templates"]}; assert r["ok"] and r["action"]=="template-list", r; assert t["plain"]["type"]=="standard" and t["opkt"]["type"]=="opk" and t["opkt"]["issuer"]=="https://issuer.test" and t["hw"]["type"]=="hardware", t' "$out"
out=$(ssh-template list 2>/dev/null </dev/null)
check "the plain list shows them too" grep -q "opkt (opk) \[https://issuer.test\]" <<<"$out"
rm -rf "$T/opkt" "$T/hw" "$T/plain"

CASE="ssh-new: an option without its value is refused, not read as unset"
out=$(ssh-new --template 2>&1 </dev/null); st=$?
check "exit non-zero" [ "$st" -ne 0 ]
check "says what is missing" grep -q -- "--template needs a name" <<<"$out"
refute "no bash error" grep -q "unbound variable" <<<"$out"

CASE="ssh-template remove: refused while logins use the template"
(umask 077 && mkdir -p "$D/ci")
ln -s "../../../templates/fleet/id_ed25519" "$D/ci/identity"
ln -s "../../../templates/fleet/id_ed25519.pub" "$D/ci/identity.pub"
out=$(ssh-template --yes remove fleet 2>&1 </dev/null); st=$?
check "refused, naming the login" [ "$st" -ne 0 ]
check "refused, naming the login" grep -q "used by: ci@alpha.test" <<<"$out"
check "template kept" [ -f "$T/fleet/id_ed25519" ]
rm -rf "$D/ci"
out=$(ssh-template remove fleet 2>&1 </dev/null); st=$?
check "no terminal, no --yes: refused" [ "$st" -ne 0 ]
check "no terminal, no --yes: refused" [ -d "$T/fleet" ]
out=$(ssh-template --yes --json remove fleet 2>/dev/null </dev/null); st=$?
check "unused: removed" [ "$st" -eq 0 ]
check "unused: removed" [ ! -e "$T/fleet" ]
check "JSON result" python3 -c 'import json,sys; assert json.loads(sys.argv[1])["action"]=="template-delete"' "$out"
check "history records it" grep -q '"action":"template-delete","target":"fleet"' "$K/history.jsonl"

export HOME="$REAL_HOME" PATH="$REAL_PATH"
exit "$rc"
