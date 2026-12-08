#!/bin/bash
set -u
# No set -e: every step that must stop the install checks its own status
# (set -e skips failures inside && lists, conditions and $(...)).
SOURCE_DIR=$(cd "$(dirname "$0")/bin" && pwd) || exit 1
TARGET_DIR="${HOME}/bin"
CONFIG_FILE="${HOME}/.ssh/config"
KEYS_DIR="${HOME}/.ssh/unique_keys"
INSTALL_LIB="${KEYS_DIR}/bin"

# Defaults
MODE="install"

usage() {
    echo "Usage: $0 [options]"
    echo ""
    echo "Options:"
    echo "  uninstall          Uninstall the tool (removes symlinks and bin dir)."
    echo "  -h, --help         Show this help message."
    echo ""
}

# Parse Args
while [[ $# -gt 0 ]]; do
    case $1 in
        uninstall)
            MODE="uninstall"
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "Unknown argument: $1"
            usage
            exit 1
            ;;
    esac
done

msg() { echo -e "\033[0;32m[+]\033[0m $*"; }
warn() { echo -e "\033[0;33m[!]\033[0m $*"; }
err() { echo -e "\033[0;31m[X]\033[0m $*" >&2; exit 1; }
# mkdir -p, with every directory it creates private (700). `mkdir -p -m 700
# a/b` would give that mode to b only.
mkdir_private() { (umask 077 && mkdir -p -- "$@"); }

BLOCK_START="# --- SSH-UNIQUE-KEY START ---"
BLOCK_END="# --- SSH-UNIQUE-KEY END ---"

CONN_HELPER="${INSTALL_LIB}/ssh-unique-key-conn"
# Per-connection identity slots the helper fills (conn/%C/1 … conn/%C/N).
# Must match SLOTS in bin/ssh-unique-key-conn.
CONN_SLOTS=4
# Set by verify_config_block to the most capable block this ssh accepts:
#   "full-tag"  connect-time lookup by host key, skipped for names that are
#               already pinned (Match !tagged; OpenSSH >= 9.4)
#   "full"      the same lookup, run for every connection (OpenSSH >= 8.5)
#   "basic"     lookup by name only (no KnownHostsCommand)
BLOCK_MODE="full-tag"
# Must match PINNED_TAG in bin/_ssh-unique-key.inc.sh (what pinned.conf sets).
PINNED_TAG="ssh-unique-key-pinned"

# The block uses only tokens ssh accepts where they appear. ARCHITECTURE.md §6
# explains each part; in short:
#
#   by-host/%h/pinned.conf   a NAME the store knows: pin, own key, no agent.
#   Match final exec …       every other name: ssh-unique-key-conn looks the
#                            server's HOST KEY up while ssh verifies it, and
#                            fills the identity slots conn/%C/1… and the agent
#                            link conn/%C.a: the host's own key if the key is
#                            in the store, otherwise exactly what plain ssh
#                            would have used.
#   Match all                ends that Match so nothing after it is
#                            conditional on the helper.
#   by-host/%n/%r/identity   (basic block only, no helper) the key of a
#                            hand-made by-host/<name>/ directory.
get_config_block() {
    local k
    echo "$BLOCK_START"
    echo "Include \"${KEYS_DIR}/config-top.d/*\""
    echo "Include \"${KEYS_DIR}/by-host/%h/pinned.conf\""
    if [ "$BLOCK_MODE" == "basic" ]; then
        # No helper: a hand-made by-host/<name>/ directory's key, by name.
        echo "IdentityFile \"${KEYS_DIR}/by-host/%n/%r/identity\""
    else
        if [ "$BLOCK_MODE" == "full-tag" ]; then
            # Criteria are tested left to right: for a pinned name the exec
            # is never run and nothing in this section applies.
            echo "Match final !tagged ${PINNED_TAG} exec \"'${CONN_HELPER}' reset %C\""
        else
            echo "Match final exec \"'${CONN_HELPER}' reset %C\""
        fi
        echo "    KnownHostsCommand \"${CONN_HELPER}\" known %I %K %t %H %n %C %r"
        # Slots the helper fills from the top once it knows the host key
        # (ssh-unique-key-conn explains why they are filled in order).
        for k in $(seq 1 "$CONN_SLOTS"); do
            echo "    IdentityFile \"${KEYS_DIR}/conn/%C/${k}\""
        done
        echo "    IdentityAgent \"${KEYS_DIR}/conn/%C.a\""
        echo "Match all"
    fi
    echo "Include \"${KEYS_DIR}/config-bottom.d/*\""
    echo "$BLOCK_END"
}

# A config line ssh cannot parse makes EVERY ssh command fail. Ask the ssh on
# PATH to parse the block before it goes anywhere near ~/.ssh/config.
block_parses() {
    local tmp rc=0
    tmp=$(mktemp) || err "Cannot create a temporary file."
    get_config_block > "$tmp" || { rm -f "$tmp"; err "Cannot write $tmp."; }
    BLOCK_ERROR=$(ssh -F "$tmp" -G sshuk-probe.invalid 2>&1 >/dev/null) || rc=1
    rm -f "$tmp"
    return "$rc"
}

verify_config_block() {
    case "$KEYS_DIR" in
        *\'*|*\"*) err "Your home directory path contains a quote character, which the ssh config block cannot express." ;;
    esac
    BLOCK_MODE="full-tag"
    if block_parses; then return 0; fi
    # No Tag / Match tagged (OpenSSH < 9.4): the lookup still works, it just
    # runs for pinned names too.
    BLOCK_MODE="full"
    if block_parses; then return 0; fi
    local full_error="$BLOCK_ERROR"
    BLOCK_MODE="basic"
    if block_parses; then
        warn "Your ssh ($(command -v ssh), $(ssh -V 2>&1)) does not accept the connect-time host-key lookup:"
        echo "$full_error" | grep -v "No such file" | head -3 >&2
        warn "Installing without it: provisioned hosts are found by name only (needs OpenSSH 8.5 or newer)."
        return 0
    fi
    warn "Your ssh ($(command -v ssh)) does not accept the ssh-unique-key config block:"
    echo "$BLOCK_ERROR" | head -5 >&2
    err "Nothing was installed and $CONFIG_FILE was not changed."
}

# Existing hosts get their generated files rebuilt BEFORE the config block
# starts pointing at them, so there is no window in which they are unpinned:
# the per-host pin files, and the host-key index (rebuilt from scratch, which
# also retires the old base64-named entries).
refresh_host_state() {
    (
        # shellcheck source=bin/_ssh-unique-key.inc.sh
        source "$INSTALL_LIB/_ssh-unique-key.inc.sh"
        # The on-disk layout: schema 1 stores (no SCHEMA, history.log) are
        # brought up to the current schema first.
        before=$(store_schema)
        migrate_store || err "Could not upgrade the key store to schema $SSHK_SCHEMA; nothing else was changed."
        case "$before" in
            1) msg "Upgraded the key store to schema $SSHK_SCHEMA (history.log -> history.jsonl)." ;;
        esac
        rm -rf "$KEY_DIR" "$BASE_DIR/conn" || err "Cannot clear $KEY_DIR."
        mkdir_private "$KEY_DIR" || err "Cannot create $KEY_DIR."
        count=0
        stray=0
        notices=0
        for dir in "$UUID_DIR"/*/; do
            # Links an old ssh-new bug left inside host directories.
            while IFS= read -r l; do
                [ -n "$l" ] && rm -f "$l" && stray=$((stray + 1))
            done < <(nested_host_links "${dir%/}")
            [ -f "$dir/known_host_keys" ] || continue
            # Notice text an older ssh-new put inside a shell command (W2).
            [ -n "$(convert_old_notice "${dir%/}")" ] && notices=$((notices + 1))
            if write_host_pin "${dir%/}" && index_host_keys "${dir%/}"; then
                count=$((count + 1))
            else
                warn "Could not write pin files for ${dir%/} (no stored host keys?)."
            fi
        done
        [ "$count" -eq 0 ] || msg "Refreshed host-key pins and index for $count existing host(s)."
        [ "$stray" -eq 0 ] || msg "Removed $stray stray link(s) an older ssh-new left inside host directories."
        [ "$notices" -eq 0 ] || msg "Moved $notices --comment notice(s) out of a shell command into notice.txt."
    )
}

# Keys the user's own config lists for every host are also listed for
# provisioned hosts; IdentityFile entries accumulate and cannot be removed
# from here. Say so, and say how to keep such a key for ordinary hosts only.
#
# Only SHARED keys are worth flagging. A path that contains the host
# (%h, %n, %k or %C), such as ~/.ssh/keys/%r@%h, names a different file for
# every host: a provisioned host can only be shown a key made for that same
# host, which gives nothing away.
warn_shared_identities() {
    local link name user extra
    for link in "$KEYS_DIR"/by-host/*; do
        [ -L "$link" ] || continue
        name=$(basename "$link")
        user=$(find "$link/" -mindepth 1 -maxdepth 1 -type d 2>/dev/null | head -1)
        [ -n "$user" ] || continue
        # shellcheck source=bin/_ssh-unique-key.inc.sh
        extra=$(source "$INSTALL_LIB/_ssh-unique-key.inc.sh" &&
            shared_identity_files "$CONFIG_FILE" "$(basename "$user")@$name")
        if [ -n "$extra" ]; then
            warn "Your ssh config also lists these keys for every host:"
            printf '%s\n' "$extra" | sed 's/^/      /'
            warn "A provisioned host can be shown them if its own key is refused."
            if [ "$BLOCK_MODE" == "full-tag" ]; then
                # Pinned names carry the tag, so lines under this Match skip
                # them. Ordinary hosts still get the keys: the helper reads
                # the same lines when it decides what plain ssh would use.
                warn "To keep them for ordinary hosts only, move those IdentityFile lines under:"
                # shellcheck disable=SC2031  # the subshells only source the include, which sets the same value
                echo "      Match !tagged ${PINNED_TAG}"
            else
                warn "OpenSSH 9.4 or newer can keep them away from provisioned hosts (Match !tagged)."
            fi
        fi
        return 0
    done
}

remove_config_block() {
    [ -f "$CONFIG_FILE" ] || return 0
    grep -qxF -- "$BLOCK_START" "$CONFIG_FILE" || return 0
    if ! grep -qxF -- "$BLOCK_END" "$CONFIG_FILE"; then
        warn "$CONFIG_FILE has a damaged ssh-unique-key block; remove it by hand."
        return 0
    fi
    local backup tmp
    backup="$CONFIG_FILE.sshuk-backup-$(date +%Y%m%d%H%M%S)"
    cp -p "$CONFIG_FILE" "$backup" || err "Cannot back up $CONFIG_FILE; it was not changed."
    tmp=$(mktemp) || err "Cannot create a temporary file; $CONFIG_FILE was not changed."
    awk -v s="$BLOCK_START" -v e="$BLOCK_END" '$0 == s {p=1; next} $0 == e {p=0; next} !p {print}' "$CONFIG_FILE" > "$tmp" ||
        { rm -f "$tmp"; err "Cannot read $CONFIG_FILE; it was not changed."; }
    cat "$tmp" > "$CONFIG_FILE" || { rm -f "$tmp"; err "Writing $CONFIG_FILE failed; restore it from $backup."; }
    rm -f "$tmp"
    msg "Removed the ssh-unique-key block from $CONFIG_FILE (previous version: $backup)."
}

setup_config() {
    msg "Ensuring directory structure..."
    mkdir_private "$KEYS_DIR"/{host-uuid,by-key,by-host,templates,config-top.d,config-bottom.d} ||
        err "Cannot create the key store in $KEYS_DIR."
    refresh_host_state || exit 1

    msg "Setting up SSH config..."
    { mkdir_private "${HOME}/.ssh" && touch "$CONFIG_FILE"; } || err "Cannot create $CONFIG_FILE."

    local has_start=0 has_end=0 current tmp backup
    if grep -qxF -- "$BLOCK_START" "$CONFIG_FILE"; then has_start=1; fi
    if grep -qxF -- "$BLOCK_END" "$CONFIG_FILE"; then has_end=1; fi
    if [ "$has_start" -ne "$has_end" ]; then
        err "$CONFIG_FILE has a damaged ssh-unique-key block (one marker missing). Fix it by hand; nothing was changed."
    fi

    if [ "$has_start" -eq 1 ]; then
        current=$(awk -v s="$BLOCK_START" -v e="$BLOCK_END" '$0 == s {p=1} p {print} $0 == e {p=0}' "$CONFIG_FILE")
        if [ "$current" == "$(get_config_block)" ]; then
            msg "Config block already up to date."
            return 0
        fi
        warn "Updating the ssh-unique-key block in $CONFIG_FILE"
    else
        warn "Prepending configuration to $CONFIG_FILE"
    fi

    backup="$CONFIG_FILE.sshuk-backup-$(date +%Y%m%d%H%M%S)"
    cp -p "$CONFIG_FILE" "$backup" || err "Cannot back up $CONFIG_FILE; it was not changed."
    msg "Previous config saved as $backup"

    tmp=$(mktemp) || err "Cannot create a temporary file; $CONFIG_FILE was not changed."
    # The new file is built in full first: a step that fails leaves the
    # config as it was.
    if ! {
        get_config_block &&
        # A blank line separates a newly added block from what follows; when
        # replacing, the old block's own separator is already there.
        { [ "$has_start" -eq 1 ] || echo ""; } &&
        # Every line outside the old block is kept as it was.
        awk -v s="$BLOCK_START" -v e="$BLOCK_END" '$0 == s {p=1; next} $0 == e {p=0; next} !p {print}' "$CONFIG_FILE"
    } > "$tmp"; then
        rm -f "$tmp"
        err "Cannot build the new $CONFIG_FILE; it was not changed."
    fi
    # Written in place (not renamed over) so a symlinked config stays a symlink.
    cat "$tmp" > "$CONFIG_FILE" || { rm -f "$tmp"; err "Writing $CONFIG_FILE failed; restore it from $backup."; }
    rm -f "$tmp"
    chmod 600 "$CONFIG_FILE" || warn "Could not make $CONFIG_FILE private (chmod 600)."
    msg "Config updated."
}

check_deps() {
    local missing=0
    for cmd in ssh ssh-keygen ssh-copy-id ssh-keyscan awk sed grep diff; do
        command -v "$cmd" &>/dev/null || { warn "Missing: $cmd"; missing=1; }
    done
    if [ "$missing" -eq 1 ]; then
        err "Install missing dependencies first."
    fi
}

# A store written by a newer version must not be handed to older commands:
# refuse before anything is copied. (Checked with this checkout's include.)
check_store_schema() {
    local v
    v=$(HOME="$HOME" bash -c 'source "$1/_ssh-unique-key.inc.sh" && store_schema' _ "$SOURCE_DIR") || return 0
    case "$v" in
        0|1|"$(bash -c 'source "$1/_ssh-unique-key.inc.sh" && echo "$SSHK_SCHEMA"' _ "$SOURCE_DIR")") ;;
        "?") err "$KEYS_DIR/SCHEMA is damaged (not a number); inspect it by hand. Nothing was installed." ;;
        *) err "Your key store was written by a newer version of ssh-unique-key (schema $v). Install that version instead; nothing was installed." ;;
    esac
}

# copy_files DEST FILE... — copy each regular file (directories and names a
# glob did not match are skipped); fails if any copy fails.
copy_files() {
    local dest="$1" f rc=0
    shift
    for f in "$@"; do
        [ -f "$f" ] || continue
        cp -f "$f" "$dest/" || rc=1
    done
    return "$rc"
}

do_install() {
    check_deps
    check_store_schema
    verify_config_block
    
    msg "Installing scripts to stable location $INSTALL_LIB..."
    # mkdir_private does not change a directory that exists, so the store is made
    # (and, for stores created by earlier versions, corrected) explicitly.
    # tmp/ holds short-lived working files.
    { mkdir -p "$KEYS_DIR" && chmod 700 "$KEYS_DIR"; } || err "Cannot create $KEYS_DIR."
    if [ -d "$KEYS_DIR/tmp" ]; then chmod 700 "$KEYS_DIR/tmp" || err "Cannot make $KEYS_DIR/tmp private."; fi
    mkdir_private "$INSTALL_LIB" || err "Cannot create $INSTALL_LIB."
    # Copy from repo source to stable lib dir: files only (no directories,
    # no pycache), and not dot files.
    copy_files "$INSTALL_LIB" "$SOURCE_DIR"/* ||
        err "Copying the commands to $INSTALL_LIB failed; run ./install.sh again."
    # Commands that no longer exist in this version (renamed or removed):
    # take them out of the store and their links out of $TARGET_DIR.
    for f in "$INSTALL_LIB"/*; do
        [ -f "$f" ] || continue
        name=$(basename "$f")
        if [ ! -e "$SOURCE_DIR/$name" ]; then
            rm -f "$f" || err "Cannot remove the old $f."
            msg "  Removed $name (no longer part of ssh-unique-key)"
        fi
    done
    for l in "$TARGET_DIR"/ssh-*; do
        [ -L "$l" ] || continue
        case "$(readlink "$l")" in
            "$INSTALL_LIB"/*) [ -e "$l" ] || rm -f "$l" ;;
        esac
    done
    chmod +x "$INSTALL_LIB"/* || err "Cannot make the commands in $INSTALL_LIB executable."

    # Copy lib/ assets (ssh-ui.py, ssh_ui/ package, ui/*)
    LIB_SRC_DIR="$(dirname "$SOURCE_DIR")/lib"
    LIB_DEST_DIR="$(dirname "$INSTALL_LIB")/lib"
    msg "Installing lib assets to $LIB_DEST_DIR..."
    { mkdir_private "$LIB_DEST_DIR" && cp -f "$LIB_SRC_DIR/ssh-ui.py" "$LIB_DEST_DIR/"; } ||
        err "Copying the web UI to $LIB_DEST_DIR failed; run ./install.sh again."
    # The stdlib-only Python package behind ssh-ui
    { mkdir_private "$LIB_DEST_DIR/ssh_ui" &&
      copy_files "$LIB_DEST_DIR/ssh_ui" "$LIB_SRC_DIR/ssh_ui"/*.py; } ||
        err "Copying the web UI to $LIB_DEST_DIR failed; run ./install.sh again."

    UI_SRC_DIR="$LIB_SRC_DIR/ui"
    UI_DEST_DIR="$LIB_DEST_DIR/ui"
    if [ -d "$UI_SRC_DIR" ]; then
        { mkdir_private "$UI_DEST_DIR" && copy_files "$UI_DEST_DIR" "$UI_SRC_DIR"/* "$UI_SRC_DIR"/.[!.]*; } ||
            err "Copying the web UI to $UI_DEST_DIR failed; run ./install.sh again."
    fi

    # Vendored web-UI assets (xterm.js). No network fetch: every byte the UI
    # serves is committed to the repo and hash-pinned in lib/ui/vendor/SHA384SUMS.
    VENDOR_SRC_DIR="$UI_SRC_DIR/vendor"
    if [ -d "$VENDOR_SRC_DIR" ]; then
        msg "Installing vendored UI assets..."
        { mkdir_private "$UI_DEST_DIR/vendor" && copy_files "$UI_DEST_DIR/vendor" "$VENDOR_SRC_DIR"/* "$VENDOR_SRC_DIR"/.[!.]*; } ||
            err "Copying the web UI to $UI_DEST_DIR/vendor failed; run ./install.sh again."
    fi

    msg "Linking scripts to PATH ($TARGET_DIR)..."
    mkdir -p "$TARGET_DIR" || err "Cannot create $TARGET_DIR."
    for f in "$INSTALL_LIB"/*; do
        [ -f "$f" ] || continue
        name=$(basename "$f")
        target_link="$TARGET_DIR/$name"
        
        # Remove existing file/link to ensure clean update
        if [ -e "$target_link" ] || [ -L "$target_link" ]; then
            rm -f "$target_link" || err "Cannot replace $target_link."
        fi

        # Sourced includes and the helper ssh runs itself are not commands
        # for the user's PATH.
        case "$name" in
            _*|ssh-unique-key-conn) continue ;;
        esac

        ln -s "$f" "$target_link" || err "Cannot link $target_link."
        msg "  Linked $name"
    done

    setup_config
    warn_shared_identities
    msg "Installation complete."
    after_install
}

# What the user should know or do next. Never edits their shell files.
after_install() {
    local rc_file shell_name
    case ":$PATH:" in
        *":$TARGET_DIR:"*|*":$TARGET_DIR/:"*) ;;
        *)
            shell_name=$(basename "${SHELL:-sh}")
            # shellcheck disable=SC2088  # shown to the user, never expanded
            case "$shell_name" in
                zsh)  rc_file="~/.zshrc" ;;
                bash) if [ "$(uname -s)" = "Darwin" ]; then rc_file="~/.bash_profile"; else rc_file="~/.bashrc"; fi ;;
                fish) rc_file="" ;;
                *)    rc_file="~/.profile" ;;
            esac
            echo ""
            warn "$TARGET_DIR is not on your PATH, so the commands will not be found yet."
            if [ "$shell_name" = "fish" ]; then
                warn "Add it with:  fish_add_path $TARGET_DIR"
            else
                warn "Add this line to $rc_file, then open a new terminal:"
                echo "      export PATH=\"$TARGET_DIR:\$PATH\""
            fi
            ;;
    esac

    echo ""
    if [ -x "$INSTALL_LIB/ssh-doctor" ]; then
        msg "Health check (ssh-doctor):"
        "$INSTALL_LIB/ssh-doctor" --quiet </dev/null | sed 's/^/  /'
    fi
    echo ""
    msg "Next steps:"
    echo "      ssh-new user@host     add a host: unique key, pinned host keys"
    echo "      ssh-list              see your hosts and keys"
    echo "      ssh-doctor            check the installation at any time"
}

if [ "$MODE" == "uninstall" ]; then
    # The block first: it names a helper inside the directory removed below,
    # and a block left behind would make ssh complain on every connection.
    remove_config_block

    warn "Removing symlinks..."
    for f in "$SOURCE_DIR"/*; do
        rm -f "$TARGET_DIR/$(basename "$f")"
    done

    warn "Removing installed binaries from $INSTALL_LIB..."
    rm -rf "$INSTALL_LIB" || err "Could not remove $INSTALL_LIB completely."

    warn "Your keys in $KEYS_DIR were NOT removed."
else
    do_install
fi
