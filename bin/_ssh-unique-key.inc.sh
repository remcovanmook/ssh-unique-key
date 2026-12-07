#!/bin/bash

# --- Script Execution Guard ---
if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
    echo "Error: This is an include file and should not be executed directly." >&2
    exit 1
fi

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
LOG_FILE="${BASE_DIR}/history.log"

# Default Verbosity
VERBOSE=0

# --- Utility Functions ---
err() {
    echo -e "\033[0;31m[ERROR]\033[0m $*" >&2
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

log_event() {
    local ACTION="$1"
    local TARGET="$2"
    local DETAILS="$3"
    local TS
    TS=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
    
    if [ ! -f "$LOG_FILE" ]; then
        touch "$LOG_FILE" && chmod 600 "$LOG_FILE"
    fi
    echo "$TS|$USER|$ACTION|$TARGET|$DETAILS" >> "$LOG_FILE"
    debug "Logged event: $ACTION $TARGET"
}

ensure_base_dirs() {
    mkdir -p -m 700 "$BASE_DIR" "$UUID_DIR" "$KEY_DIR" "$HOST_DIR" "$TEMPLATE_DIR" "$CONF_TOP_DIR" "$CONF_BOT_DIR"
    if [ ! -f "$LOG_FILE" ]; then
        touch "$LOG_FILE" && chmod 600 "$LOG_FILE"
    fi
}

get_host_from_arg() { echo "$1" | sed 's/.*@//'; }
get_user_from_arg() { if [[ "$1" == *"@"* ]]; then echo "$1" | sed 's/@.*//'; else echo "$USER"; fi; }

get_uuid_path_from_host() {
    local LINK_PATH="$HOST_DIR/$1"
    if [ ! -L "$LINK_PATH" ]; then return 1; fi
    local REAL_PATH
    REAL_PATH=$(cd "$HOST_DIR" && readlink -f "$LINK_PATH")
    if [ ! -d "$REAL_PATH" ]; then err "Symlink broken for '$1'."; fi
    echo "$REAL_PATH"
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
    local dir="$1" type b64
    [ -s "$dir/known_host_keys" ] || return 1
    mkdir -p -m 700 "$KEY_DIR" || return 1
    stored_host_keys "$dir/known_host_keys" | while read -r type b64; do
        ln -sfn "$dir" "$KEY_DIR/$(get_key_hash "$type $b64")"
    done
}

unindex_host_keys() {
    local dir="$1" type b64
    [ -f "$dir/known_host_keys" ] || return 0
    stored_host_keys "$dir/known_host_keys" | while read -r type b64; do
        rm -f "$KEY_DIR/$(get_key_hash "$type $b64")"
    done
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
get_full_host_scan() {
    local DATA
    debug "Running ssh-keyscan on $1..."
    DATA=$(ssh-keyscan "$1" 2>/dev/null | grep -v "^#")
    if [ -z "$DATA" ]; then return 1; fi
    echo "$DATA"
}

get_host_uuid_from_scan_data() {
    local DATA="$1"
    local BEST_KEY
    # Hash "<type> <base64>" — hostname column excluded so the identity is
    # derived purely from key material (stable across hostname/IP changes).
    BEST_KEY=$(echo "$DATA" | awk '/ssh-ed25519/{k=$2" "$3} /ecdsa/{if(!k)k=$2" "$3} /ssh-rsa/{if(!k)k=$2" "$3} END{print k}')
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
    TYPE=$(echo "$1" | awk '/ssh-ed25519/{e=1} /ecdsa/{c=1} /ssh-rsa/{r=1} END{if(e)print "ed25519"; else if(c)print "ecdsa"; else if(r)print "rsa"; else print "rsa"}')
    debug "Best key type selected: $TYPE"
    echo "$TYPE"
}

check_key_auth_support() {
    local HOST="$1"
    debug "Checking publickey auth support for $HOST..."
    local OUTPUT
    OUTPUT=$(ssh -o PreferredAuthentications=none -o ConnectTimeout=5 "$HOST" 2>&1 || true)
    if echo "$OUTPUT" | grep -q "publickey"; then
        debug "Host supports publickey auth."
        return 0
    else
        debug "Host does NOT support publickey auth. Output: $OUTPUT"
        return 1
    fi
}

get_legacy_options() {
    echo "KexAlgorithms +diffie-hellman-group1-sha1,diffie-hellman-group14-sha1"
    echo "HostKeyAlgorithms +ssh-rsa,ssh-dss"
    echo "Ciphers +aes128-cbc,3des-cbc,aes256-cbc"
    echo "PubkeyAcceptedAlgorithms +ssh-rsa"
}

check_cert_validity() {
    local CERT_FILE="$1"
    if [ ! -f "$CERT_FILE" ]; then return 1; fi
    local VALIDITY_LINE
    VALIDITY_LINE=$(ssh-keygen -L -f "$CERT_FILE" | grep "Valid:")
    if [ -z "$VALIDITY_LINE" ]; then return 1; fi
    
    local EXPIRY_STR
    EXPIRY_STR=$(echo "$VALIDITY_LINE" | sed 's/.*to //')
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
