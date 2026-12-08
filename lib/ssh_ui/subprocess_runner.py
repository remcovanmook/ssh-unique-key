"""Single wrapper around subprocess.run for invoking bin/ssh-* scripts.

Argv only — no shell, no string concatenation. Handlers must not call
subprocess directly; every CLI invocation goes through run_cli so Phase 4
can flip json_output=True per script as --json support lands.
"""
import json
import os
import subprocess

from . import BIN_DIR


def run_cli(name, *args, json_output=False, env=None, timeout=600):
    """Run bin/<name> with args. Returns a result dict:

    {"returncode": int, "stdout": str, "stderr": str, "data": obj|None}
    "data" is parsed stdout JSON when json_output is True and parsing works.
    """
    argv = [os.path.join(BIN_DIR, name), *[str(a) for a in args]]
    proc = subprocess.run(
        argv,
        check=False,      # the caller reads returncode
        capture_output=True,
        text=True,
        env=env,
        timeout=timeout,
    )
    result = {
        "returncode": proc.returncode,
        "stdout": proc.stdout,
        "stderr": proc.stderr,
        "data": None,
    }
    if json_output and proc.stdout:
        try:
            result["data"] = json.loads(proc.stdout.splitlines()[-1])
        except (json.JSONDecodeError, IndexError):
            pass
    return result
