#!/bin/bash

# --- Script Execution Guard ---
if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
    echo "Error: This is an include file and should not be executed directly." >&2
    exit 1
fi

# --- Validators (the twin of lib/ssh_ui/validators.py) ---
# shellcheck source=./_validators.inc.sh
source "$(dirname "${BASH_SOURCE[0]}")/_validators.inc.sh"

# --- Version ---
SSHK_VERSION="260108-01"

# --- Configuration Variables ---
BASE_DIR="${HOME}/.ssh/unique_keys"
UUID_DIR="${BASE_DIR}/host-uuid"
KEY_DIR="${BASE_DIR}/by-key"
HOST_DIR="${BASE_DIR}/by-host"
TEMPLATE_DIR="${BASE_DIR}/templates"
CONF_TOP_DIR="${BASE_DIR}/config-top.d"
CONF_BOT_DIR="${BASE_DIR}/config-bottom.d"
LOG_FILE="${BASE_DIR}/history.jsonl"
LEGACY_LOG_FILE="${BASE_DIR}/history.log"     # schema 1; converted by migrate_store
SCHEMA_FILE="${BASE_DIR}/SCHEMA"
# The on-disk layout this version reads and writes (ARCHITECTURE.md §4).
#   1  no SCHEMA file; history in history.log as "ts|user|action|target|details"
#   2  SCHEMA holds "2"; history in history.jsonl, one JSON object per line
SSHK_SCHEMA=2

# Default Verbosity
VERBOSE=0

# --- Utility Functions ---
err() {
    echo -e "\033[0;31m[ERROR]\033[0m $*" >&2
    # Under --json, the wrapper reports the last error in the result object.
    if [ "$_JSON_CHILD" -eq 1 ]; then printf '%s\n' "$*" >&4; fi 2>/dev/null
    exit 1
}

warn() {
    echo -e "\033[0;33m[WARN]\033[0m $*" >&2
}

info() {
    echo -e "\033[0;32m[INFO]\033[0m $*" >&2
}

debug() {
    if [ "$VERBOSE" -eq 1 ]; then
        echo -e "\033[0;36m[DEBUG]\033[0m $*" >&2
    fi
}

show_version() {
    echo "ssh-unique-key version $SSHK_VERSION"
    exit 0
}

# history_json TS USER ACTION TARGET DETAILS -> one history.jsonl line.
history_json() {
    printf '{"ts":"%s","user":"%s","action":"%s","target":"%s","details":"%s"}\n' \
        "$(json_str "$1")" "$(json_str "$2")" "$(json_str "$3")" "$(json_str "$4")" "$(json_str "$5")"
}

log_event() {
    local ACTION="$1"
    local TARGET="$2"
    local DETAILS="$3"
    local TS
    TS=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
    if [ ! -f "$LOG_FILE" ]; then
        touch "$LOG_FILE" && chmod 600 "$LOG_FILE"
    fi
    # One line, one write: appends from concurrent commands do not interleave.
    history_json "$TS" "${USER:-}" "$ACTION" "$TARGET" "$DETAILS" >> "$LOG_FILE"
    debug "Logged event: $ACTION $TARGET"
}

# mkdir_private DIR... — mkdir -p, with every directory it creates private
# (700). `mkdir -p -m 700 a/b` would give that mode to b only.
mkdir_private() { (umask 077 && mkdir -p -- "$@"); }

ensure_base_dirs() {
    mkdir_private "$BASE_DIR" "$UUID_DIR" "$KEY_DIR" "$HOST_DIR" "$TEMPLATE_DIR" "$CONF_TOP_DIR" "$CONF_BOT_DIR" ||
        err "Cannot create the key store in $BASE_DIR."
    require_schema
    if [ ! -f "$LOG_FILE" ]; then
        { touch "$LOG_FILE" && chmod 600 "$LOG_FILE"; } || err "Cannot create $LOG_FILE."
    fi
}

# --- Schema ---
# store_schema -> the store's schema number: the contents of SCHEMA; "1" for
# a store with content but no SCHEMA (written before schema 2); "0" for no
# store or an empty one; "?" if SCHEMA is not a plain number.
store_schema() {
    local v
    if [ -f "$SCHEMA_FILE" ]; then
        v=$(head -c 16 "$SCHEMA_FILE" 2>/dev/null | tr -d ' \n')
        case "$v" in ''|*[!0-9]*) echo "?" ;; *) echo "$v" ;; esac
        return 0
    fi
    if [ -e "$LEGACY_LOG_FILE" ] || [ -s "$LOG_FILE" ] ||
        [ -n "$(ls -A "$UUID_DIR" 2>/dev/null)" ] || [ -n "$(ls -A "$TEMPLATE_DIR" 2>/dev/null)" ]; then
        echo 1
    else
        echo 0
    fi
}

write_schema() {
    printf '%s\n' "$SSHK_SCHEMA" > "$SCHEMA_FILE.tmp" && chmod 600 "$SCHEMA_FILE.tmp" &&
        mv -f "$SCHEMA_FILE.tmp" "$SCHEMA_FILE"
}

# require_schema — for every command that changes the store: the store must
# be in the layout this version writes. A new, empty store gets SCHEMA now.
require_schema() {
    local v
    v=$(store_schema)
    case "$v" in
        "$SSHK_SCHEMA") return 0 ;;
        0) [ -d "$BASE_DIR" ] || return 0; write_schema || err "Cannot write $SCHEMA_FILE." ;;
        1) err "This key store is from an older version (schema 1). Upgrade it by running ./install.sh from the ssh-unique-key checkout; nothing was changed." ;;
        "?") err "$SCHEMA_FILE is damaged (not a number); inspect it by hand. Nothing was changed." ;;
        *) err "This key store was written by a newer version (schema $v; this one understands $SSHK_SCHEMA). Update ssh-unique-key; nothing was changed." ;;
    esac
}

# migrate_history -> converts a schema-1 history.log into history.jsonl
# (put before any entries already there: they are older), then removes it.
# Every line is kept; a line with fewer fields gets empty ones, extra "|"
# stay in the details.
migrate_history() {
    local tmp ts user action target details
    [ -f "$LEGACY_LOG_FILE" ] || return 0
    tmp=$(mktemp "$BASE_DIR/.history.XXXXXX") || return 1
    while IFS='|' read -r ts user action target details || [ -n "$ts" ]; do
        [ -n "$ts$user$action$target$details" ] || continue
        history_json "$ts" "$user" "$action" "$target" "$details"
    done < "$LEGACY_LOG_FILE" > "$tmp" || { rm -f "$tmp"; return 1; }
    if [ -f "$LOG_FILE" ]; then cat "$LOG_FILE" >> "$tmp" || { rm -f "$tmp"; return 1; }; fi
    chmod 600 "$tmp" && mv -f "$tmp" "$LOG_FILE" && rm -f "$LEGACY_LOG_FILE"
}

# migrate_store -> brings a store up to SSHK_SCHEMA (install.sh, ssh-restore).
# Returns 2 for a store from a newer version or with a damaged SCHEMA, which
# it leaves alone.
migrate_store() {
    local v
    [ -d "$BASE_DIR" ] || return 0
    v=$(store_schema)
    case "$v" in
        "$SSHK_SCHEMA") migrate_history ;;
        0|1) migrate_history && write_schema ;;
        *) return 2 ;;
    esac
}

# --- Stored host keys ---
# stored_host_keys FILE -> one "<type> <base64>" line per stored key.
#
# Lines are "<host> <type> <base64>"; stores written by early versions have
# "<type> <base64>" with no host column. Accept both, keyed on where the
# base64 blob ("AAAA…") sits, and nothing else.
stored_host_keys() {
    awk '$1 ~ /^#/ { next }
         NF >= 3 && $3 ~ /^AAAA/ { print $2" "$3; next }
         NF == 2 && $2 ~ /^AAAA/ { print $1" "$2 }' "$1"
}

# --- Host-key index (by-key/) ---
# One symlink per stored host key, named sha256("<type> <base64>") — the
# same derivation as the host UUID. 64 hex characters: a single path
# component of fixed length for every key type. (The raw base64 was used
# before; it can end in "/" or exceed 255 characters, so not every key could
# be indexed.) ssh-unique-key-conn looks a server's key up here at connect
# time and computes the name the same way.
index_host_keys() {
    local dir="$1" type b64 rc=0
    [ -s "$dir/known_host_keys" ] || return 1
    mkdir_private "$KEY_DIR" || return 1
    # Read from a redirect, not a pipe: a failed link must reach rc.
    while read -r type b64; do
        [ -n "$type" ] || continue
        ln -sfn "$dir" "$KEY_DIR/$(get_key_hash "$type $b64")" || rc=1
    done < <(stored_host_keys "$dir/known_host_keys")
    return "$rc"
}

unindex_host_keys() {
    local dir="$1" type b64 rc=0
    [ -f "$dir/known_host_keys" ] || return 0
    while read -r type b64; do
        [ -n "$type" ] || continue
        rm -f "$KEY_DIR/$(get_key_hash "$type $b64")" || rc=1
    done < <(stored_host_keys "$dir/known_host_keys")
    return "$rc"
}

# --- Host pinning ---
# The tag pinned.conf sets, and install.sh's block tests, to skip the
# connect-time helper for names that are already pinned.
PINNED_TAG="ssh-unique-key-pinned"
ssh_supports_tag() { ssh -o "Tag=$PINNED_TAG" -G localhost >/dev/null 2>&1 </dev/null; }

# write_host_pin UUID_PATH
#
# (Re)generates the two tool-owned files that make a plain `ssh host` verify
# the server against the keys stored at provisioning time:
#
#   known_hosts.pin  the stored host keys under the host pattern "*", so the
#                    pin holds for every alias, address and port of this host
#   pinned.conf      the ssh_config snippet ~/.ssh/config includes through
#                    by-host/<name>/pinned.conf
#
# ssh uses the first value it sees for a setting, so the pin lines come before
# the Include of the user-editable `config`: ssh-conf cannot loosen them.
# Paths are quoted so a home directory containing spaces still works.
#
# The same file keeps every other key away from a provisioned host:
# IdentityAgent none + IdentitiesOnly yes mean ssh offers this host its own
# identity and nothing an agent holds.
write_host_pin() {
    local dir="$1"
    local keys="$dir/known_host_keys"
    [ -s "$keys" ] || return 1
    (
        umask 077
        stored_host_keys "$keys" | sed 's/^/* /' > "$dir/known_hosts.pin.tmp" || exit 1
        # Never install an empty pin over a good one.
        [ -s "$dir/known_hosts.pin.tmp" ] || { rm -f "$dir/known_hosts.pin.tmp"; exit 1; }
        # A name that reaches this file is fully handled here, so the config
        # block skips its connect-time helper for it (Match !tagged …): no
        # process is started for a host/name pair we already know. Tag needs
        # OpenSSH 9.4; an older ssh would reject the line, so only write it
        # for an ssh that accepts it.
        tag_line=""
        if ssh_supports_tag; then tag_line="Tag $PINNED_TAG"; fi
        cat > "$dir/pinned.conf.tmp" <<EOF || exit 1
# Generated by ssh-unique-key. Do not edit: use ssh-conf for host options.
$tag_line
UserKnownHostsFile "$dir/known_hosts.pin"
GlobalKnownHostsFile /dev/null
StrictHostKeyChecking yes
UpdateHostKeys no
IdentityAgent none
IdentitiesOnly yes
IdentityFile "$dir/%r/identity"
Include "$dir/config"
EOF
        mv -f "$dir/known_hosts.pin.tmp" "$dir/known_hosts.pin" || exit 1
        mv -f "$dir/pinned.conf.tmp" "$dir/pinned.conf" || exit 1
    ) || return 1
    # Left over from the old %K design; it disabled host-key checking and
    # must never be included by anything.
    rm -f "$dir/trusted.conf"
    return 0
}

# --- Scan & Auth Functions ---

get_host_uuid_from_scan_data() {
    local DATA="$1"
    local BEST_KEY
    # Hash "<type> <base64>" — hostname column excluded so the identity is
    # derived purely from key material (stable across hostname/IP changes).
    # The key-type field is compared exactly: a pattern match anywhere in the
    # line also hits other types that contain these names (sk-ssh-ed25519@…,
    # sk-ecdsa-…, a future hybrid) and even the base64 data.
    BEST_KEY=$(echo "$DATA" | awk '
        $2 == "ssh-ed25519" { e = $2" "$3 }
        $2 ~ /^ecdsa-sha2-nistp(256|384|521)$/ { if (!c) c = $2" "$3 }
        $2 == "ssh-rsa" { if (!r) r = $2" "$3 }
        END { print (e ? e : (c ? c : r)) }')
    if [ -z "$BEST_KEY" ]; then err "No usable key found in scan data."; fi
    
    local HASH
    if command -v shasum >/dev/null; then
        HASH=$(echo -n "$BEST_KEY" | shasum -a 256 | awk '{print $1}')
    else
        HASH=$(echo -n "$BEST_KEY" | sha256sum | awk '{print $1}')
    fi
    debug "Derived Host UUID: $HASH"
    echo "$HASH"
}

get_key_hash() {
    local KEY_DATA="$1"
    local HASH
    if command -v shasum >/dev/null; then
        HASH=$(echo -n "$KEY_DATA" | shasum -a 256 | awk '{print $1}')
    else
        HASH=$(echo -n "$KEY_DATA" | sha256sum | awk '{print $1}')
    fi
    echo "$HASH"
}

get_best_key_type_from_scan_data() {
    local TYPE
    TYPE=$(echo "$1" | awk '
        $2 == "ssh-ed25519" { e = 1 }
        $2 ~ /^ecdsa-sha2-nistp(256|384|521)$/ { c = 1 }
        $2 == "ssh-rsa" { r = 1 }
        END { if (e) print "ed25519"; else if (c) print "ecdsa"; else print "rsa" }')
    debug "Best key type selected: $TYPE"
    echo "$TYPE"
}

# scan_host_keys NAME -> one "<type> <base64>" line per host key the server
# presents, sorted; reached the way ssh reaches NAME (HostName, Port,
# ProxyJump / ProxyCommand from the user's config). Exit 2 when NAME needs a
# proxy and this ssh has no KnownHostsCommand (OpenSSH < 8.5).
#
# Direct hosts are scanned with ssh-keyscan. ssh-keyscan cannot follow a
# jump host or proxy command, so for those ssh itself connects, once per key
# type, and ssh-unique-key-conn records the key it is shown while verifying
# (KnownHostsCommand). Verification is made to fail on purpose
# (UserKnownHostsFile=/dev/null, StrictHostKeyChecking=yes), so nothing is
# ever authenticated or trusted by these connections.
scan_host_keys() {
    local name="$1" g hn port proxy out alg helper
    ssh_config_args
    g=$(ssh ${SSH_CFG[@]+"${SSH_CFG[@]}"} -G -- "$name" 2>/dev/null </dev/null) || return 1
    hn=$(printf '%s\n' "$g" | awk '$1 == "hostname" {print $2; exit}')
    port=$(printf '%s\n' "$g" | awk '$1 == "port" {print $2; exit}')
    proxy=$(printf '%s\n' "$g" | awk '($1 == "proxyjump" || $1 == "proxycommand") && $2 != "none" {print $1; exit}')
    case "$port" in ''|*[!0-9]*) return 1 ;; esac
    # ssh-keyscan offers only the default algorithms and takes no options, so
    # a --legacy host is scanned through ssh, which carries them (SSH_CFG).
    if [ -z "$proxy" ] && [ "${SSHUK_LEGACY:-0}" != 1 ]; then
        case "$hn" in ''|-*|*[!a-zA-Z0-9.:-]*) return 1 ;; esac
        debug "Scanning $hn port $port with ssh-keyscan..."
        ssh-keyscan -T 10 -p "$port" -- "$hn" 2>/dev/null |
            awk '$1 !~ /^#/ && NF >= 3 && $3 ~ /^AAAA/ {print $2" "$3}' | sort -u
        return 0
    fi
    ssh -o KnownHostsCommand=none -G sshuk-probe.invalid >/dev/null 2>&1 </dev/null || return 2
    helper="$BASE_DIR/bin/ssh-unique-key-conn"
    [ -x "$helper" ] || helper="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/ssh-unique-key-conn"
    [ -x "$helper" ] || return 1
    mkdir_private "$BASE_DIR/tmp" || return 1
    out=$(mktemp "$BASE_DIR/tmp/scan.XXXXXX") || return 1
    debug "Scanning $name through ${proxy:+its $proxy}${proxy:-ssh (legacy algorithms)}..."
    local algs="ssh-ed25519 ecdsa-sha2-nistp256 ecdsa-sha2-nistp384 ecdsa-sha2-nistp521 rsa-sha2-512"
    [ "${SSHUK_LEGACY:-0}" = 1 ] && algs="$algs ssh-rsa"
    for alg in $algs; do
        # HostKeyAlgorithms first: ssh keeps the first value, and SSH_CFG
        # may carry the --legacy "+ssh-rsa".
        SSHUK_CAPTURE="$out" ssh -o HostKeyAlgorithms="$alg" ${SSH_CFG[@]+"${SSH_CFG[@]}"} \
            -o "KnownHostsCommand=\"$helper\" capture %I %t %K" \
            -o UserKnownHostsFile=/dev/null -o GlobalKnownHostsFile=/dev/null \
            -o StrictHostKeyChecking=yes -o UpdateHostKeys=no \
            -o BatchMode=yes -o PreferredAuthentications=none -o ControlMaster=no \
            -o ControlPath=none -o ConnectTimeout=10 -o LogLevel=QUIET \
            -- "$name" true </dev/null >/dev/null 2>&1
    done
    sort -u "$out"
    rm -f "$out"
    return 0
}

# write_scan_pin FILE KEYS -> a known_hosts file pinning KEYS ("<type>
# <base64>" lines) under the host pattern "*" (see write_host_pin), for
# connections made before the host's own pin files exist.
write_scan_pin() {
    printf '%s\n' "$2" | awk 'NF == 2 {print "* "$1" "$2}' > "$1"
}

# check_key_auth_support USER@HOST PINFILE — does the server offer publickey
# authentication? Asks it without authenticating, verified against PINFILE,
# never prompting. Also sets SERVER_SIG_ALGS to the signature algorithms the
# server says it accepts for user keys (server-sig-algs; empty if it did not
# say). Both are hints from the server, only pattern-matched.
SERVER_SIG_ALGS=""
SERVER_AUTH_METHODS=""
check_key_auth_support() {
    local HOST="$1"
    debug "Checking publickey auth support for $HOST..."
    local OUTPUT
    OUTPUT=$(ssh ${SSH_CFG[@]+"${SSH_CFG[@]}"} -v -o PreferredAuthentications=none -o ConnectTimeout=10 -o BatchMode=yes \
        -o UserKnownHostsFile="$2" -o GlobalKnownHostsFile=/dev/null -o StrictHostKeyChecking=yes \
        -o ControlMaster=no -o ControlPath=none -- "$HOST" true 2>&1 </dev/null || true)
    SERVER_SIG_ALGS=$(printf '%s\n' "$OUTPUT" | sed -n 's/.*server-sig-algs=<\([a-zA-Z0-9@.,_-]*\)>.*/\1/p' | head -1)
    # shellcheck disable=SC2034  # used by the commands that source this file
    SERVER_AUTH_METHODS=$(printf '%s\n' "$OUTPUT" | sed -n 's/.*Authentications that can continue: *\([a-z,-]*\).*/\1/p' | head -1)
    # Only the server's list of methods counts: verbose output mentions
    # "publickey" elsewhere too (e.g. the publickey-hostbound extension).
    if printf '%s\n' "$OUTPUT" | grep -qE 'Authentications that can continue: ?([a-z-]+,)*publickey|Permission denied \(([a-z-]+,)*publickey'; then
        debug "Host supports publickey auth."
        return 0
    else
        debug "Host does NOT support publickey auth. Output: $OUTPUT"
        return 1
    fi
}

# local_ssh_clients — every ssh this machine may run as the user, one per
# line: SSHUK_SSH_CLIENTS (colon-separated paths) when set, else each `ssh` on
# PATH plus /usr/bin/ssh, which tools that ignore PATH run. A key type counts
# as usable here only when ALL of them can load it: a key only the newest
# client understands locks the others out. Seen on macOS: Homebrew's
# OpenSSH 10.6 made ML-DSA keys that Apple's /usr/bin/ssh (10.3) cannot load.
local_ssh_clients() {
    local c
    if [ -n "${SSHUK_SSH_CLIENTS:-}" ]; then
        tr ':' '\n' <<< "$SSHUK_SSH_CLIENTS"
    else
        type -ap ssh
        [ -x /usr/bin/ssh ] && echo /usr/bin/ssh
    fi | awk 'NF && !seen[$0]++' | while IFS= read -r c; do
        [ -x "$c" ] && printf '%s\n' "$c"
    done
}

# local_key_types — the `ssh -Q key` names every local ssh client lists.
# Empty when there is no client at all.
_LOCAL_KEY_TYPES=""; _LOCAL_KEY_TYPES_DONE=0
local_key_types() {
    if [ "$_LOCAL_KEY_TYPES_DONE" -eq 0 ]; then
        local c q list="" first=1
        while IFS= read -r c; do
            q=$("$c" -Q key 2>/dev/null | LC_ALL=C sort -u)
            if [ "$first" -eq 1 ]; then
                list="$q"; first=0
            else
                list=$(LC_ALL=C comm -12 <(printf '%s\n' "$list") <(printf '%s\n' "$q"))
            fi
        done < <(local_ssh_clients)
        _LOCAL_KEY_TYPES="$list"; _LOCAL_KEY_TYPES_DONE=1
    fi
    [ -n "$_LOCAL_KEY_TYPES" ] && printf '%s\n' "$_LOCAL_KEY_TYPES"
    return 0
}

# ssh_has_key_type TYPE — every local ssh client can use keys of TYPE (as
# `ssh -Q key` names them, e.g. ssh-mldsa44-ed25519). See local_ssh_clients.
ssh_has_key_type() { [ -n "$1" ] && local_key_types | grep -qxF -- "$1"; }

# key_type_missing_from TYPE — prints each local ssh client that cannot use
# keys of TYPE (an `ssh -Q key` name), one per line. A client that lists the
# type under another name, TYPE@openssh.com, gets that name after a tab: the
# two are different key types, and neither ssh loads the other's keys.
key_type_missing_from() {
    local t="$1" c q
    [ -n "$t" ] || return 0
    while IFS= read -r c; do
        q=$("$c" -Q key 2>/dev/null)
        printf '%s\n' "$q" | grep -qxF -- "$t" && continue
        if printf '%s\n' "$q" | grep -qxF -- "$t@openssh.com"; then
            printf '%s\t%s\n' "$c" "$t@openssh.com"
        else
            printf '%s\n' "$c"
        fi
    done < <(local_ssh_clients)
}

# key_type_why_not TYPE — one sentence on which local ssh clients cannot use
# keys of TYPE and why; nothing when every client can.
key_type_why_not() {
    local c alt out=""
    while IFS=$'\t' read -r c alt; do
        if [ -n "$alt" ]; then
            out="${out:+$out; }$c cannot load it (it has only $alt, a different key type)"
        else
            out="${out:+$out; }$c cannot load it"
        fi
    done < <(key_type_missing_from "$1")
    [ -z "$out" ] || printf '%s\n' "$out"
}

# key_type_unusable_by FILE.pub — prints each local ssh client that cannot
# load that key's type (nothing when all can).
key_type_unusable_by() {
    local t
    t=$(awk 'NR == 1 {print $1}' "$1" 2>/dev/null)
    key_type_missing_from "$t" | cut -f1
}

# pq_upgrade_available — the post-quantum hybrid key type is usable here
# and the last check_key_auth_support found the server accepting it.
pq_upgrade_available() {
    case ",$SERVER_SIG_ALGS," in *,ssh-mldsa44-ed25519,*) ;; *) return 1 ;; esac
    ssh_has_key_type ssh-mldsa44-ed25519
}

# get_legacy_options -> the ssh_config lines --legacy adds for one host:
# old key exchange, ssh-rsa (SHA-1) host and user keys, CBC ciphers. Only the
# algorithms this ssh still has are named: one it has removed (ssh-dss since
# OpenSSH 10) makes the whole line, and every connection to the host, fail.
_legacy_line() { # KEYWORD QUERY ALG... -> "KEYWORD +a,b" for the ALGs `ssh -Q QUERY` lists
    local kw="$1" q="$2" have list="" a; shift 2
    have=$(ssh -Q "$q" 2>/dev/null) || return 0
    for a in "$@"; do
        printf '%s\n' "$have" | grep -qxF -- "$a" && list="${list:+$list,}$a"
    done
    [ -z "$list" ] || echo "$kw +$list"
}
get_legacy_options() {
    _legacy_line KexAlgorithms kex diffie-hellman-group14-sha1 diffie-hellman-group-exchange-sha1 diffie-hellman-group1-sha1
    _legacy_line HostKeyAlgorithms key-sig ssh-rsa ssh-dss
    _legacy_line Ciphers cipher aes128-cbc aes256-cbc 3des-cbc
    _legacy_line PubkeyAcceptedAlgorithms key-sig ssh-rsa
}

check_cert_validity() {
    local CERT_FILE="$1"
    if [ ! -f "$CERT_FILE" ]; then return 1; fi
    local VALIDITY_LINE
    VALIDITY_LINE=$(ssh-keygen -L -f "$CERT_FILE" | grep "Valid:")
    if [ -z "$VALIDITY_LINE" ]; then return 1; fi
    
    local EXPIRY_STR
    EXPIRY_STR=${VALIDITY_LINE##*to }
    local EXPIRY_EPOCH
    local CURRENT_EPOCH
    CURRENT_EPOCH=$(date +%s)

    if date -d "2024-01-01" >/dev/null 2>&1; then
        EXPIRY_EPOCH=$(date -d "$EXPIRY_STR" +%s 2>/dev/null)
    else
        EXPIRY_EPOCH=$(date -j -f "%Y-%m-%dT%H:%M:%S" "$EXPIRY_STR" +%s 2>/dev/null)
    fi

    if [ -z "$EXPIRY_EPOCH" ]; then return 1; fi
    if [ "$CURRENT_EPOCH" -ge "$((EXPIRY_EPOCH - 60))" ]; then
        debug "Certificate expired. Current: $CURRENT_EPOCH, Expiry: $EXPIRY_EPOCH"
        return 1 
    fi
    return 0
}

# --- --json output -----------------------------------------------------------
# A command that offers --json calls `json_wrap "$@"` before reading its
# options. With --json among them, json_wrap runs the command again as a
# child and never returns. The child prints only JSON lines on stdout: one
# object per event ({"event":"..."}) and, last, the result object
# ({"event":"result","ok":true|false,...}). Everything a human would read
# goes to stderr. If the child ends without a result (err, a failed
# command, a signal), the wrapper writes one for it, with ok false, the
# child's last error message and its exit status. The exit status is the
# child's either way.
#
#   json_event NAME FIELD...   one event line          (no-op without --json)
#   json_result OK FIELD...    the result line, OK true|false
#
# A FIELD is KEY VALUE: a string. %KEY VALUE is a JSON number or literal
# (true, false, null, or a whole number; anything else is sent as a
# string). @KEY VALUE is a list of strings, one per line of VALUE.
_JSON_CHILD=0
JSON=0
json_wrap() {
    if [ "${SSHUK_JSON_CHILD:-}" = 1 ]; then
        # This is the child: fd 3 is the JSON stream, fd 4 the error channel.
        # Commands this one runs are not children of the wrapper.
        unset SSHUK_JSON_CHILD
        _JSON_CHILD=1
        # shellcheck disable=SC2034  # used by the commands that source this file
        JSON=1
        return 0
    fi
    local a
    for a in "$@"; do
        case "$a" in
            --) return 0 ;;
            --json) _json_run "$@" ;;
        esac
    done
    return 0
}

_json_run() {
    local work rc
    work=$(mktemp -d "${TMPDIR:-/tmp}/sshuk-json.XXXXXX") || {
        printf '{"event":"result","ok":false,"error":"Cannot create a temporary directory.","exit":1}\n'
        exit 1
    }
    : > "$work/err"
    # The child's stdout goes to stderr, its fd 3 into the pipe; the reader
    # passes each line on and remembers the last one.
    # (set -e in the command must not stop either side early.)
    rc=0
    {
        local crc=0
        SSHUK_JSON_CHILD=1 "${BASH:-bash}" "$0" "$@" 3>&1 1>&2 4>"$work/err" || crc=$?
        echo "$crc" > "$work/rc"
    } | {
        local line last=""
        while IFS= read -r line; do
            printf '%s\n' "$line"
            last=$line
        done
        rc=$(cat "$work/rc" 2>/dev/null) || rc=1
        case "$rc" in ''|*[!0-9]*) rc=1 ;; esac
        case "$last" in
            '{"event":"result",'*) ;;
            *)
                local msg
                msg=$(tail -n 1 "$work/err")
                [ -n "$msg" ] || msg="Stopped (exit status $rc)."
                [ "$rc" -ne 0 ] || rc=1
                printf '{"event":"result","ok":false,"error":"%s","exit":%d}\n' "$(json_str "$msg")" "$rc"
                ;;
        esac
        exit "$rc"
    } || rc=$?
    rm -rf "$work"
    exit "$rc"
}

# _json_fields FIELD... -> the fields as ',"key":value' pairs.
_json_fields() {
    local k v out=""
    while [ "$#" -ge 2 ]; do
        k="$1"; v="$2"; shift 2
        case "$k" in
            %*) k=${k#%}
                # A JSON number has no leading zeros (007 is not one).
                local num='^-?(0|[1-9][0-9]*)$'
                case "$v" in
                    true|false|null) ;;
                    *) [[ "$v" =~ $num ]] || v="\"$(json_str "$v")\"" ;;
                esac
                out="$out,\"$(json_str "$k")\":$v" ;;
            @*) k=${k#@}
                local item list="" sep=""
                while IFS= read -r item; do
                    [ -n "$item" ] || continue
                    list="$list$sep\"$(json_str "$item")\""; sep=","
                done <<< "$v"
                out="$out,\"$(json_str "$k")\":[$list]" ;;
            *)  out="$out,\"$(json_str "$k")\":\"$(json_str "$v")\"" ;;
        esac
    done
    printf '%s' "$out"
}

json_event() {
    [ "$_JSON_CHILD" -eq 1 ] || return 0
    local name="$1"; shift
    printf '{"event":"%s"%s}\n' "$(json_str "$name")" "$(_json_fields "$@")" >&3
}

json_result() {
    [ "$_JSON_CHILD" -eq 1 ] || return 0
    local ok="$1"; shift
    [ "$ok" = true ] || ok=false
    printf '{"event":"result","ok":%s%s}\n' "$ok" "$(_json_fields "$@")" >&3
}

# --- Shared inspection helpers ---------------------------------------------

# json_str STRING -> STRING escaped for use inside a JSON string literal.
# Control characters other than \n \t \r are dropped (names on disk are not
# trusted to be clean).
json_str() {
    local s="$1"
    s=${s//\\/\\\\}
    s=${s//\"/\\\"}
    s=${s//$'\n'/\\n}
    s=${s//$'\t'/\\t}
    s=${s//$'\r'/\\r}
    printf '%s' "$s" | LC_ALL=C tr -d '\000-\010\013\014\016-\037\177'
}

# key_info PUBFILE -> KI_BITS, KI_FP, KI_FAMILY, KI_RANK, KI_LABEL
# KI_RANK is the strength ladder ssh-user-rotate and ssh-list share. It
# follows OpenSSH's own signature-algorithm preference (myproposal.h, since
# December 2026: ML-DSA-44/Ed25519, then ECDSA P-384, then Ed25519, then
# ECDSA P-256, then P-521):
#   mldsa87-p384 55 > mldsa44-ed25519 50 > ecdsa-384 45 > ed25519 40 >
#   ecdsa-256 30 > ecdsa-521 28 > rsa >= 3072 20 > rsa < 3072 10 > dsa 0;
# -1 for hardware-backed and unknown keys. Below 20 is "weak"; 50 and up is
# post-quantum. mldsa87-p384 is ranked so it is shown correctly, but nothing
# here generates it while OpenSSH does not enable it by default.
# For ECDSA the family is the curve (ecdsa-256, ecdsa-384, ecdsa-521).
key_info() {
    local line type
    line=$(ssh-keygen -l -f "$1" 2>/dev/null) || return 1
    KI_BITS=${line%% *}
    case "$KI_BITS" in ''|*[!0-9]*) return 1 ;; esac
    KI_FP=$(printf '%s\n' "$line" | awk '{print $2}')
    case "$KI_FP" in SHA256:?*) ;; *) return 1 ;; esac
    type=$(printf '%s\n' "$line" | sed -n 's/.*(\([A-Z0-9-]*\))$/\1/p')
    # shellcheck disable=SC2034  # used by the commands that source this file
    case "$type" in
        # Post-quantum hybrid: ML-DSA-44 and Ed25519 in one key (OpenSSH 10.6+).
        MLDSA87-P384) KI_FAMILY="mldsa87-p384"; KI_RANK=55; KI_LABEL="mldsa87-p384" ;;
        MLDSA44-ED25519) KI_FAMILY="mldsa44-ed25519"; KI_RANK=50; KI_LABEL="mldsa44-ed25519" ;;
        ED25519) KI_FAMILY="ed25519"; KI_RANK=40; KI_LABEL="ed25519" ;;
        ECDSA)   KI_FAMILY="ecdsa-$KI_BITS"; KI_LABEL="ecdsa-$KI_BITS"
                 case "$KI_BITS" in 384) KI_RANK=45 ;; 256) KI_RANK=30 ;; 521) KI_RANK=28 ;; *) KI_RANK=-1 ;; esac ;;
        RSA)     KI_FAMILY="rsa";     KI_LABEL="rsa-$KI_BITS"
                 if [ "$KI_BITS" -ge 3072 ]; then KI_RANK=20; else KI_RANK=10; fi ;;
        DSA)     KI_FAMILY="dsa";     KI_RANK=0;  KI_LABEL="dsa-$KI_BITS" ;;
        *-SK)    KI_FAMILY="sk";      KI_RANK=-1; KI_LABEL="hardware" ;;
        *)       KI_FAMILY="unknown"; KI_RANK=-1; KI_LABEL="unknown" ;;
    esac
    return 0
}

# file_mtime FILE -> seconds since the epoch (macOS and GNU stat).
# GNU first: there `stat -f` means file-system status and "succeeds" with
# the wrong answer, while BSD stat rejects -c outright.
file_mtime() {
    stat -c %Y "$1" 2>/dev/null || stat -f %m "$1" 2>/dev/null
}

# ssh_config_args -> sets SSH_CFG (an array) for `ssh -G`.
# ssh reads ~/.ssh/config from the account's home directory, not from $HOME.
# The store (and the config block install.sh wrote) follow $HOME, so when the
# two differ, point ssh at the config that belongs to this store.
ssh_config_args() {
    local acct acct_home="" k v
    SSH_CFG=()
    # SSHUK_LEGACY=1 (ssh-new --legacy): every connection also offers the
    # old algorithms, before the host's own config holds them.
    if [ "${SSHUK_LEGACY:-0}" = 1 ]; then
        while read -r k v; do
            [ -n "$k" ] && SSH_CFG+=(-o "$k=$v")
        done <<< "$(get_legacy_options)"
    fi
    acct=$(id -un)
    case "$acct" in ''|-*|*[!a-zA-Z0-9._-]*) return 0 ;; esac
    eval "acct_home=~$acct"      # safe: the name is checked just above
    if [ -f "$HOME/.ssh/config" ] &&
        [ "$(cd "$HOME" 2>/dev/null && pwd -P)" != "$(cd "$acct_home" 2>/dev/null && pwd -P)" ]; then
        SSH_CFG+=(-F "$HOME/.ssh/config")
    fi
    return 0
}

# shared_identity_files CONFIG USER@NAME -> one path per line: the identity
# files the user's own config lists for that login that are SHARED between
# hosts. Ours (under the store) and per-host paths (containing %h, %n, %k or
# %C, e.g. ~/.ssh/keys/%r@%h) are left out: a host can only be shown a key
# made for that same host through those.
shared_identity_files() {
    ssh -F "$1" -G -- "$2" 2>/dev/null </dev/null |
        awk -v k="$BASE_DIR/" '$1 == "identityfile" {
                path = $0; sub(/^identityfile /, "", path)     # whole path: it may contain spaces
                if (index(path, k) != 1 && path !~ /%[hnkC]/) print path
            }'
}

# file_mode PATH -> permission bits in octal, e.g. 600 (macOS and GNU stat).
file_mode() {
    stat -c %a "$1" 2>/dev/null || stat -f %Lp "$1" 2>/dev/null    # GNU first; see file_mtime
}

# template_logins TEMPLATE_DIR -> one "user@name" (or "user@host <uuid>" for
# a host without a name) per login whose identity links into that template.
template_logins() {
    local tp d ud u t tdir name
    tp=$(cd "$1" 2>/dev/null && pwd -P) || return 0
    for d in "$UUID_DIR"/*/; do
        d=${d%/}; is_valid_uuid "$(basename "$d")" || continue
        for ud in "$d"/*/; do
            [ -d "$ud" ] && [ ! -L "${ud%/}" ] || continue
            ud=${ud%/}; u=$(basename "$ud"); is_valid_user "$u" || continue
            [ -L "$ud/identity" ] || continue
            t=$(readlink "$ud/identity")
            tdir=$(cd "$ud" && cd "$(dirname "$t")" 2>/dev/null && pwd -P) || continue
            [ "$tdir" = "$tp" ] || continue
            name=$(host_names "$(basename "$d")" | head -1)
            echo "$u@${name:-host $(basename "$d")}"
        done
    done
}

# host_names UUID -> the by-host names that point at host-uuid/UUID, sorted.
host_names() {
    local l
    for l in "$HOST_DIR"/*; do
        [ -L "$l" ] || continue
        [ "$(basename "$(readlink "$l")")" = "$1" ] && basename "$l"
    done | sort
}

# host_pin_current DIR -> success if DIR's generated pin files exist, point at
# DIR, and hold exactly the stored host keys (see write_host_pin).
host_pin_current() {
    local dir="$1"
    [ -f "$dir/pinned.conf" ] && [ -f "$dir/known_hosts.pin" ] || return 1
    grep -qF -- "UserKnownHostsFile \"$dir/known_hosts.pin\"" "$dir/pinned.conf" || return 1
    grep -qF -- "IdentityFile \"$dir/%r/identity\"" "$dir/pinned.conf" || return 1
    [ "$(stored_host_keys "$dir/known_host_keys" | sed 's/^/* /' | sort)" = "$(sort "$dir/known_hosts.pin")" ]
}

# nested_host_links DIR -> links directly inside host directory DIR that are
# named like a host UUID and point at a host directory. Versions of ssh-new
# before 2026-12 ran `ln -sf <host dir> by-host/<name>` without -n; when the
# name already existed, that created a link INSIDE the host directory
# instead of replacing the name. They are not users and are safe to remove.
nested_host_links() {
    local l n
    for l in "$1"/*; do
        [ -L "$l" ] || continue
        n=$(basename "$l")
        case "$n" in *[!0-9a-f]*) continue ;; esac
        [ "${#n}" -eq 64 ] || continue
        [ "$(basename "$(readlink "$l")")" = "$n" ] && printf '%s\n' "$l"
    done
}

# --- Host notice (ssh-new --comment) ----------------------------------------
# The notice text is data: it lives in <host dir>/notice.txt and is shown by
# a CONSTANT line in the host's config, which names that file and nothing
# else. No user text is ever written into a config line (W2).
NOTICE_MARK="# ssh-unique-key notice: shows notice.txt before connecting (ssh-new --comment)"


# remove_host_notice_lines FILE — drop our notice lines (current and the old
# interpolated style) from a host config, keeping everything else.
remove_host_notice_lines() {
    local f="$1" tmp
    [ -f "$f" ] || return 0
    tmp=$(mktemp "$f.XXXXXX") || return 1
    awk -v m="$NOTICE_MARK" '
        $0 == m { skip = 1; next }
        skip && /^Match !final exec "cat / { skip = 0; next }
        { skip = 0 }
        /^Match host %h exec "echo -e / { next }
        { print }
    ' "$f" > "$tmp" && chmod 600 "$tmp" && mv -f "$tmp" "$f"
}

# set_host_notice DIR TEXT — TEXT empty: remove the notice.
set_host_notice() {
    local dir="$1" text="$2"
    remove_host_notice_lines "$dir/config" || return 1
    if [ -z "$text" ]; then
        rm -f "$dir/notice.txt"
        return 0
    fi
    is_valid_notice_text "$text" || { warn "The notice must be one line of at most 300 characters."; return 1; }
    # ssh expands %-tokens in an exec command, and the path is quoted below.
    case "$dir" in *%*|*\'*|*\"*) warn "The store path contains % or a quote; cannot add a notice."; return 1 ;; esac
    ( umask 077; printf 'Note: %s\n' "$text" > "$dir/notice.txt" ) || return 1
    {
        echo "$NOTICE_MARK"
        # !final: shown once, on ssh's first pass. (A final pass may not read
        # this file again: there, %h in the Include is already the HostName.)
        echo "Match !final exec \"cat '$dir/notice.txt' >&2\""
    } >> "$dir/config"
    chmod 600 "$dir/config"
}

# convert_old_notice DIR — a config written by an older ssh-new has the text
# inside a shell command (Match host %h exec "echo -e '...[NOTE] TEXT...'").
# Move the text into notice.txt and replace the line. Prints 1 if converted.
convert_old_notice() {
    local dir="$1" line text
    line=$(grep -m1 '^Match host %h exec "echo -e ' "$dir/config" 2>/dev/null) || return 0
    text=$(printf '%s\n' "$line" | sed -n 's/.*\[NOTE\] \(.*\)\\033\[0m'"'"' >&2"$/\1/p')
    if [ -n "$text" ] && is_valid_notice_text "$text"; then
        set_host_notice "$dir" "$text" && echo 1
    else
        remove_host_notice_lines "$dir/config" && echo 1
    fi
}

# --- Remote authorized_keys edits ---------------------------------------------
# Constants, run on the server as: exec sh -c '<script>'. Single line and free
# of single quotes so they survive any login shell; input arrives on stdin
# only, so nothing is ever interpolated into a remote command.
#
# REMOTE_ADD: stdin = one authorized_keys line. Idempotent.
# shellcheck disable=SC2016  # expanded by the remote sh, never here
# shellcheck disable=SC2034  # used by the commands that source this file
REMOTE_ADD='umask 077; d="$HOME/.ssh"; f="$d/authorized_keys"; mkdir -p "$d" || exit 2; IFS= read -r k; [ -n "$k" ] || exit 2; touch "$f" || exit 2; if grep -qxF -- "$k" "$f"; then exit 0; fi; if [ -s "$f" ] && [ -n "$(tail -c 1 "$f")" ]; then echo >> "$f" || exit 2; fi; printf "%s\n" "$k" >> "$f" || exit 2'
# REMOTE_REMOVE: stdin line 1 = "<type> <base64>" to remove, line 2 = one that
# MUST still be present afterwards. Exits 3 and changes nothing if the result
# would not contain the key to keep.
# shellcheck disable=SC2016  # expanded by the remote sh, never here
# shellcheck disable=SC2034  # used by the commands that source this file
REMOTE_REMOVE='umask 077; f="$HOME/.ssh/authorized_keys"; IFS= read -r old; IFS= read -r keep; [ -n "$old" ] || exit 2; [ -n "$keep" ] || exit 2; [ -f "$f" ] || exit 2; t="$f.rotate.$$"; grep -vF -- "$old" "$f" > "$t"; [ "$?" -le 1 ] || { rm -f "$t"; exit 2; }; grep -qF -- "$keep" "$t" || { rm -f "$t"; exit 3; }; if [ -L "$f" ]; then cat "$t" > "$f" && rm -f "$t"; else mv -f "$t" "$f"; fi'
# REMOTE_DEL: stdin = "<type> <base64>" to remove. Exits 0 when the key is gone
# (or was not there), 2 on failure.
# shellcheck disable=SC2016  # expanded by the remote sh, never here
# shellcheck disable=SC2034  # used by the commands that source this file
REMOTE_DEL='umask 077; f="$HOME/.ssh/authorized_keys"; IFS= read -r k; [ -n "$k" ] || exit 2; [ -f "$f" ] || exit 0; grep -qF -- "$k" "$f" || exit 0; t="$f.del.$$"; grep -vF -- "$k" "$f" > "$t"; [ "$?" -le 1 ] || { rm -f "$t"; exit 2; }; if [ -L "$f" ]; then cat "$t" > "$f" && rm -f "$t"; else mv -f "$t" "$f"; fi'
