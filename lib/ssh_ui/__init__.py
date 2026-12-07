"""ssh-unique-key web UI — stdlib only.

No third-party imports anywhere in this package: the server must run on the
system python3 (>= 3.10) with no pip installs (ARCHITECTURE.md §8).
"""
import os

HOST = "127.0.0.1"

HOME_DIR = os.path.expanduser("~")
BASE_DIR = os.path.join(HOME_DIR, ".ssh", "unique_keys")
UUID_DIR = os.path.join(BASE_DIR, "host-uuid")
HOST_DIR = os.path.join(BASE_DIR, "by-host")
KEY_DIR = os.path.join(BASE_DIR, "by-key")
TEMPLATE_DIR = os.path.join(BASE_DIR, "templates")
LOG_FILE = os.path.join(BASE_DIR, "history.jsonl")
TMP_DIR = os.path.join(BASE_DIR, "tmp")

LIB_DIR = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
REPO_DIR = os.path.dirname(LIB_DIR)
BIN_DIR = os.path.join(REPO_DIR, "bin")
UI_DIR = os.path.join(LIB_DIR, "ui")
