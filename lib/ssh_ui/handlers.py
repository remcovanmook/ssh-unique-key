"""One function per HTTP route (the WS PTY protocol lives in terminal.py).

Handlers return (status, content_type, body, extra_headers). Every state
mutation either shells out through subprocess_runner or is a scoped local
filesystem operation ported from the pre-Phase-1 app; Phase 4 moves the
remaining local mutations behind bin/ssh-* --json.
"""
import json
import os
import shutil
import subprocess

from . import HOST_DIR, LOG_FILE, TEMPLATE_DIR, TMP_DIR, UUID_DIR
from . import identity_scan, validators
from .subprocess_runner import run_cli

FAVICON_SVG = (
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 100 100">'
    '<text y=".9em" font-size="90">🔑</text></svg>'
)


def _json(obj, status=200):
    return status, "application/json", json.dumps(obj), []


def _err(message, status=400):
    return _json({"ok": False, "error": message}, status)


def favicon(_req):
    return 200, "image/svg+xml", FAVICON_SVG, []


def robots(_req):
    return 200, "text/plain", "User-agent: *\nDisallow: /\n", []


def api_identities(_req):
    return _json(identity_scan.get_identities())


def api_templates_get(_req):
    return _json(identity_scan.get_templates_list())


def api_templates_post(req):
    try:
        name = validators.validate_template_name(req.form.get("name", ""))
    except ValueError as e:
        return _err(str(e))
    tmpl_type = req.form.get("type", "standard")
    if tmpl_type not in ("standard", "sk", "opk"):
        return _err("invalid template type")
    path = os.path.join(TEMPLATE_DIR, name)
    if os.path.exists(path):
        return _err("template already exists")
    os.makedirs(path, mode=0o700)
    if tmpl_type == "standard":
        # Phase 4 moves this behind `ssh-template generate-keys --json`.
        proc = subprocess.run(
            ["ssh-keygen", "-t", "ed25519", "-f", os.path.join(path, "id_ed25519"),
             "-N", "", "-C", f"template:{name}"],
            capture_output=True, text=True,
        )
        if proc.returncode != 0:
            shutil.rmtree(path, ignore_errors=True)
            return _err(f"ssh-keygen failed: {proc.stderr}", 500)
    # sk/opk: directory only — key generation runs interactively over /ws.
    return _json({"ok": True, "name": name, "type": tmpl_type})


def api_template_delete(req):
    try:
        name = validators.validate_template_name(req.params["name"])
    except ValueError as e:
        return _err(str(e))
    path = os.path.join(TEMPLATE_DIR, name)
    if not os.path.isdir(path):
        return _err("not found", 404)
    shutil.rmtree(path)
    return _json({"ok": True})


def api_history(_req):
    entries = []
    if os.path.exists(LOG_FILE):
        with open(LOG_FILE, "r", encoding="utf-8", errors="replace") as f:
            lines = f.readlines()
        for line in reversed(lines):
            line = line.strip()
            if not line:
                continue
            parts = line.split("|")
            fields = ("ts", "user", "action", "target", "details")
            entries.append(
                {k: (parts[i] if i < len(parts) else "") for i, k in enumerate(fields)}
            )
            if len(entries) >= 100:
                break
    return _json(entries)


def _validated_uuid_user(req):
    uuid = validators.validate_uuid(req.form.get("uuid", ""))
    user = validators.validate_user(req.form.get("user", ""))
    return uuid, user


def api_user_rotate(req):
    try:
        uuid, user = _validated_uuid_user(req)
    except ValueError as e:
        return _err(str(e))
    result = run_cli("ssh-user-rotate", uuid, user)
    ok = result["returncode"] == 0
    output = result["stderr"] + "\n" + result["stdout"]
    return _json({"ok": ok, "output": output}, 200 if ok else 500)


def _bulk_rotation(*flags):
    """Run ssh-user-rotate over every identity; one JSON object per line.

    The browser has already asked for confirmation, hence --yes.
    """
    result = run_cli("ssh-user-rotate", "--all", "--upgrade", "--json", "--yes", *flags,
                     timeout=3600)
    items, summary = [], None
    for line in result["stdout"].splitlines():
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict) and "target" in obj:
            items.append(obj)
        elif isinstance(obj, dict):
            summary = obj
    if summary is None:
        return _err("rotation produced no summary: " + result["stderr"][-2000:], 500)
    return _json({"ok": bool(summary.get("ok")), "items": items,
                  "summary": summary, "log": result["stderr"]})


def api_rotate_plan(_req):
    return _bulk_rotation("--dry-run")


def api_rotate_upgrade(_req):
    return _bulk_rotation()


def api_user_delete(req):
    try:
        uuid, user = _validated_uuid_user(req)
    except ValueError as e:
        return _err(str(e))
    user_path = os.path.join(UUID_DIR, uuid, user)
    if not os.path.isdir(user_path):
        return _err("not found", 404)
    shutil.rmtree(user_path)
    uuid_path = os.path.join(UUID_DIR, uuid)
    if not any(
        os.path.isdir(os.path.join(uuid_path, i)) for i in os.listdir(uuid_path)
    ):
        shutil.rmtree(uuid_path)
        if os.path.isdir(HOST_DIR):
            for name in os.listdir(HOST_DIR):
                link = os.path.join(HOST_DIR, name)
                if os.path.islink(link) and os.path.basename(os.readlink(link)) == uuid:
                    os.unlink(link)
    return _json({"ok": True})


def _write_pin_file(uuid, hostname):
    """Temp known_hosts pinning `hostname` to the identity's stored host keys."""
    stored = os.path.join(UUID_DIR, uuid, "known_host_keys")
    with open(stored, "r", encoding="utf-8") as f:
        lines = [line.split() for line in f if line.strip()]
    os.makedirs(TMP_DIR, mode=0o700, exist_ok=True)
    pin_path = os.path.join(TMP_DIR, f"pin_{uuid[:16]}_{os.getpid()}")
    fd = os.open(pin_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w") as f:
        for parts in lines:
            if len(parts) >= 3:
                f.write(f"{hostname} {parts[1]} {parts[2]}\n")
    return pin_path


def api_deploy(req):
    try:
        uuid = validators.validate_uuid(req.form.get("uuid", ""))
        user = validators.validate_user(req.form.get("user", ""))
        hostname = validators.validate_hostname(req.form.get("target_host", ""))
    except ValueError as e:
        return _err(str(e))
    password = req.form.get("password", "")
    if len(password) > 1024:
        return _err("password too long")
    pub_path = os.path.join(UUID_DIR, uuid, user, "identity.pub")
    if not os.path.exists(pub_path):
        return _err("identity not found", 404)

    pin_path = askpass_path = None
    try:
        pin_path = _write_pin_file(uuid, hostname)
        os.makedirs(TMP_DIR, mode=0o700, exist_ok=True)
        askpass_path = os.path.join(TMP_DIR, f"askpass_{os.getpid()}")
        fd = os.open(
            askpass_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o700
        )
        safe_password = password.replace("'", "'\\''")
        with os.fdopen(fd, "w") as f:
            f.write(f"#!/bin/sh\necho '{safe_password}'\n")

        env = os.environ.copy()
        env.update(
            SSH_ASKPASS=askpass_path, SSH_ASKPASS_REQUIRE="force", DISPLAY="dummy:0"
        )
        proc = subprocess.run(
            ["ssh-copy-id", "-i", pub_path,
             "-o", f"UserKnownHostsFile={pin_path}",
             "-o", "StrictHostKeyChecking=yes",
             f"{user}@{hostname}"],
            env=env, capture_output=True, text=True, timeout=120,
        )
        ok = proc.returncode == 0
        return _json(
            {"ok": ok, "output": proc.stderr + "\n" + proc.stdout},
            200 if ok else 500,
        )
    except (OSError, subprocess.TimeoutExpired) as e:
        return _err(f"deploy failed: {e}", 500)
    finally:
        for path in (askpass_path, pin_path):
            if path and os.path.exists(path):
                os.unlink(path)
