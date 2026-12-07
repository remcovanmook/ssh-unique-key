#!/bin/bash
set -e
SOURCE_DIR=$(cd "$(dirname "$0")/bin" && pwd)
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

BLOCK_START="# --- SSH-UNIQUE-KEY START ---"
BLOCK_END="# --- SSH-UNIQUE-KEY END ---"

# Only tokens ssh accepts in Include (%h). Everything host-specific —
# host-key pin, identity file, user options — lives in the per-host
# pinned.conf that ssh-new generates (see write_host_pin).
get_config_block() {
    cat <<BLOCK
$BLOCK_START
Include "${KEYS_DIR}/config-top.d/*"
Include "${KEYS_DIR}/by-host/%h/pinned.conf"
Include "${KEYS_DIR}/config-bottom.d/*"
$BLOCK_END
BLOCK
}

# A config line ssh cannot parse makes EVERY ssh command fail. Ask the ssh on
# PATH to parse the block before it goes anywhere near ~/.ssh/config.
verify_config_block() {
    local tmp out
    tmp=$(mktemp)
    get_config_block > "$tmp"
    if ! out=$(ssh -F "$tmp" -G sshuk-probe.invalid 2>&1); then
        rm -f "$tmp"
        warn "Your ssh ($(command -v ssh)) does not accept the ssh-unique-key config block:"
        echo "$out" | head -5 >&2
        err "Nothing was installed and $CONFIG_FILE was not changed."
    fi
    rm -f "$tmp"
}

# Existing hosts get their pin files (re)generated BEFORE the config block
# starts pointing at them, so there is no window in which they are unpinned.
refresh_host_pins() {
    (
        # shellcheck source=bin/_ssh-unique-key.inc.sh
        source "$INSTALL_LIB/_ssh-unique-key.inc.sh"
        count=0
        for dir in "$UUID_DIR"/*/; do
            [ -f "$dir/known_host_keys" ] || continue
            if write_host_pin "${dir%/}"; then
                count=$((count + 1))
            else
                warn "Could not write pin files for ${dir%/} (no stored host keys?)."
            fi
        done
        [ "$count" -eq 0 ] || msg "Refreshed host-key pins for $count existing host(s)."
    )
}

setup_config() {
    msg "Ensuring directory structure..."
    mkdir -p -m 700 "$KEYS_DIR"/{host-uuid,by-key,by-host,templates,config-top.d,config-bottom.d}
    refresh_host_pins

    msg "Setting up SSH config..."
    mkdir -p -m 700 "${HOME}/.ssh" && touch "$CONFIG_FILE"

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
    cp -p "$CONFIG_FILE" "$backup"
    msg "Previous config saved as $backup"

    tmp=$(mktemp)
    get_config_block > "$tmp"
    echo "" >> "$tmp"
    # Everything outside the old block is kept byte for byte.
    awk -v s="$BLOCK_START" -v e="$BLOCK_END" '$0 == s {p=1; next} $0 == e {p=0; next} !p {print}' "$CONFIG_FILE" >> "$tmp"
    # Written in place (not renamed over) so a symlinked config stays a symlink.
    cat "$tmp" > "$CONFIG_FILE" && chmod 600 "$CONFIG_FILE"
    rm -f "$tmp"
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

do_install() {
    check_deps
    verify_config_block
    
    msg "Installing scripts to stable location $INSTALL_LIB..."
    mkdir -p -m 700 "$INSTALL_LIB"
    # Copy from repo source to stable lib dir, explicitly excluding directories/pycache
    find "$SOURCE_DIR" -maxdepth 1 -type f -not -name '.*' -exec cp -f {} "$INSTALL_LIB/" \;
    chmod +x "$INSTALL_LIB"/*

    # Copy lib/ assets (ssh-ui.py, ssh_ui/ package, ui/*)
    LIB_SRC_DIR="$(dirname "$SOURCE_DIR")/lib"
    LIB_DEST_DIR="$(dirname "$INSTALL_LIB")/lib"
    msg "Installing lib assets to $LIB_DEST_DIR..."
    mkdir -p "$LIB_DEST_DIR"
    cp -f "$LIB_SRC_DIR/ssh-ui.py" "$LIB_DEST_DIR/"
    # The stdlib-only Python package behind ssh-ui
    mkdir -p "$LIB_DEST_DIR/ssh_ui"
    find "$LIB_SRC_DIR/ssh_ui" -maxdepth 1 -type f -name '*.py' -exec cp -f {} "$LIB_DEST_DIR/ssh_ui/" \;

    UI_SRC_DIR="$LIB_SRC_DIR/ui"
    UI_DEST_DIR="$LIB_DEST_DIR/ui"
    if [ -d "$UI_SRC_DIR" ]; then
        mkdir -p "$UI_DEST_DIR"
        find "$UI_SRC_DIR" -maxdepth 1 -type f -exec cp -f {} "$UI_DEST_DIR/" \;
    fi

    # Vendored web-UI assets (xterm.js). No network fetch: every byte the UI
    # serves is committed to the repo and hash-pinned in lib/ui/vendor/SHA384SUMS.
    VENDOR_SRC_DIR="$UI_SRC_DIR/vendor"
    if [ -d "$VENDOR_SRC_DIR" ]; then
        msg "Installing vendored UI assets..."
        mkdir -p "$UI_DEST_DIR/vendor"
        find "$VENDOR_SRC_DIR" -maxdepth 1 -type f -exec cp -f {} "$UI_DEST_DIR/vendor/" \;
    fi

    msg "Linking scripts to PATH ($TARGET_DIR)..."
    mkdir -p "$TARGET_DIR"
    for f in "$INSTALL_LIB"/*; do
        [ -f "$f" ] || continue
        name=$(basename "$f")
        target_link="$TARGET_DIR/$name"
        
        # Remove existing file/link to ensure clean update
        if [ -e "$target_link" ] || [ -L "$target_link" ]; then
            rm -f "$target_link"
        fi
        
        ln -s "$f" "$target_link"
        msg "  Linked $name"
    done
    
    setup_config
    msg "Installation complete."
}

if [ "$MODE" == "uninstall" ]; then
    warn "Removing symlinks..."
    for f in "$SOURCE_DIR"/*; do
        rm -f "$TARGET_DIR/$(basename "$f")"
    done
    
    warn "Removing installed binaries from $INSTALL_LIB..."
    rm -rf "$INSTALL_LIB"
    
    warn "Config and keys were NOT removed."
else
    do_install
fi
