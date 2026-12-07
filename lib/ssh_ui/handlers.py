"""One function per HTTP route (the WS PTY protocol lives in terminal.py).

Handlers return (status, content_type, body, extra_headers). Every state
mutation either shells out through subprocess_runner or is a scoped local
filesystem operation ported from the pre-Phase-1 app; Phase 4 moves the
remaining local mutations behind bin/ssh-* --json (deletes already go
through ssh-del --json).
"""
import json
import os
import re
import subprocess

from . import HOST_DIR, LOG_FILE, TEMPLATE_DIR, TMP_DIR, UUID_DIR
from . import identity_scan, validators
from .subprocess_runner import run_cli

# The colour codes err()/warn()/info() add; stripped from text shown in the UI.
_ANSI = re.compile(r"\x1b\[[0-9;]*m")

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


def _ssh_template(*args, timeout=120):
    """Run ssh-template --json; (ok, result-or-None, stderr)."""
    result = run_cli("ssh-template", "--json", *args, json_output=True, timeout=timeout)
    data = result["data"] if isinstance(result["data"], dict) else None
    ok = result["returncode"] == 0 and bool(data and data.get("ok") is True)
    return ok, data, _ANSI.sub("", result["stderr"])


def _last_line(text, default):
    """The last non-empty line of a command's stderr, without the colour
    codes err() adds: the message shown to the user."""
    lines = [_ANSI.sub("", ln).strip() for ln in text.splitlines()]
    lines = [ln for ln in lines if ln]
    return lines[-1] if lines else default


def api_templates_post(req):
    """Create a template through ssh-template (it writes the history). A
    standard template gets its keys at once (generate-keys, all or nothing);
    if that fails the empty template is removed again. Hardware-key and
    OpenPubKey templates get theirs interactively over /ws."""
    try:
        name = validators.validate_template_name(req.form.get("name", ""))
    except ValueError as e:
        return _err(str(e))
    tmpl_type = req.form.get("type", "standard")
    if tmpl_type not in ("standard", "sk", "opk"):
        return _err("invalid template type")
    if os.path.lexists(os.path.join(TEMPLATE_DIR, name)):
        return _err("template already exists")
    ok, _data, log = _ssh_template("create", name)
    if not ok:
        return _json({"ok": False, "error": _last_line(log, "ssh-template create failed"),
                      "log": log}, 500)
    if tmpl_type == "standard":
        ok, data, log2 = _ssh_template("generate-keys", name, timeout=300)
        log += log2
        if not ok:
            _ssh_template("--yes", "remove", name)
            return _json({"ok": False, "error": _last_line(log2, "key generation failed"),
                          "log": log}, 500)
        return _json({"ok": True, "name": name, "type": tmpl_type,
                      "keys": data.get("keys", ""), "log": log})
    return _json({"ok": True, "name": name, "type": tmpl_type, "log": log})


def api_template_delete(req):
    """Remove a template through ssh-template, which refuses while logins
    still use it (they would be left with a dangling key)."""
    try:
        name = validators.validate_template_name(req.params["name"])
    except ValueError as e:
        return _err(str(e))
    if not os.path.isdir(os.path.join(TEMPLATE_DIR, name)):
        return _err("not found", 404)
    ok, _data, log = _ssh_template("--yes", "remove", name)
    if not ok:
        return _json({"ok": False, "error": _last_line(log, "ssh-template remove failed"),
                      "log": log}, 409)
    return _json({"ok": True, "log": log})


def api_history(_req):
    entries = []
    if os.path.exists(LOG_FILE):
        with open(LOG_FILE, "r", encoding="utf-8", errors="replace") as f:
            lines = f.readlines()
        fields = ("ts", "user", "action", "target", "details")
        for line in reversed(lines):
            line = line.strip()
            if not line:
                continue
            # history.jsonl: one JSON object per line (schema 2). A line
            # that does not parse is skipped, never guessed at.
            try:
                obj = json.loads(line)
            except ValueError:
                continue
            if not isinstance(obj, dict):
                continue
            entries.append({k: str(obj.get(k, "")) for k in fields})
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
    output = _ANSI.sub("", result["stderr"]) + "\n" + result["stdout"]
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
        return _err("rotation produced no summary: " + _ANSI.sub("", result["stderr"])[-2000:], 500)
    return _json({"ok": bool(summary.get("ok")), "items": items,
                  "summary": summary, "log": _ANSI.sub("", result["stderr"])})


def api_rotate_plan(_req):
    return _bulk_rotation("--dry-run")


def api_rotate_upgrade(_req):
    return _bulk_rotation()


def _host_names(uuid):
    """The by-host names that point at host-uuid/UUID, sorted."""
    names = []
    if os.path.isdir(HOST_DIR):
        for name in os.listdir(HOST_DIR):
            link = os.path.join(HOST_DIR, name)
            if os.path.islink(link) and os.path.basename(os.readlink(link)) == uuid:
                names.append(name)
    return sorted(names)


def _is_hostname(name):
    try:
        validators.validate_hostname(name)
    except ValueError:
        return False
    return True


def _ssh_del(*args):
    """Run ssh-del --yes --json (the browser has already asked)."""
    result = run_cli("ssh-del", "--yes", "--json", *args, json_output=True, timeout=120)
    data = result["data"] if isinstance(result["data"], dict) else {}
    ok = result["returncode"] == 0 and data.get("ok") is True
    if not ok:
        return _json({"ok": False, "error": _last_line(_ANSI.sub("", result["stderr"]), "ssh-del failed"),
                      "log": _ANSI.sub("", result["stderr"])}, 500)
    return _json({**data, "log": _ANSI.sub("", result["stderr"])})


def api_user_delete(req):
    """Remove the login's key from the server, then delete it locally
    (ssh-del). The host is named by one of its names; --expect-host makes
    ssh-del refuse if that name has since come to point elsewhere."""
    try:
        uuid, user = _validated_uuid_user(req)
    except ValueError as e:
        return _err(str(e))
    if not os.path.isdir(os.path.join(UUID_DIR, uuid, user)):
        return _err("not found", 404)
    names = [n for n in _host_names(uuid) if _is_hostname(n)]
    if not names:
        return _err("This host has no name; delete the login with ssh-del on the command line.", 409)
    return _ssh_del("--expect-host", uuid, f"{user}@{names[0]}")


def api_name_delete(req):
    """Remove one name from a host (ssh-del --name); its logins are kept."""
    try:
        uuid = validators.validate_uuid(req.form.get("uuid", ""))
        name = validators.validate_hostname(req.form.get("name", ""))
    except ValueError as e:
        return _err(str(e))
    if name not in _host_names(uuid):
        return _err("not found", 404)
    return _ssh_del("--expect-host", uuid, "--name", name)


# The askpass helper ssh-copy-id runs to get the password. It contains no
# secret: the password reaches it only through the environment of that one
# ssh-copy-id process, so it is never written to disk.
_ASKPASS_SCRIPT = '#!/bin/sh\nprintf \'%s\\n\' "$SSHUK_ASKPASS_PASSWORD"\n'


def _private_runtime_dir():
    """$XDG_RUNTIME_DIR when it is a private directory of ours (memory-backed
    on most Linux systems), else the store's tmp/ (created 0700)."""
    xdg = os.environ.get("XDG_RUNTIME_DIR")
    if xdg and os.path.isdir(xdg) and not os.path.islink(xdg):
        st = os.stat(xdg)
        if st.st_uid == os.getuid() and (st.st_mode & 0o077) == 0:
            return xdg
    os.makedirs(TMP_DIR, mode=0o700, exist_ok=True)
    os.chmod(TMP_DIR, 0o700)
    return TMP_DIR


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
    if any(c in password for c in "\x00\n\r"):
        return _err("the password must be a single line")
    host_dir = os.path.join(UUID_DIR, uuid)
    pub_path = os.path.join(host_dir, user, "identity.pub")
    pin_path = os.path.join(host_dir, "known_hosts.pin")
    if not os.path.exists(pub_path):
        return _err("identity not found", 404)
    if not os.path.isfile(pin_path):
        return _err("this host has no pin file; run ssh-doctor", 409)

    askpass_path = None
    try:
        askpass_path = os.path.join(
            _private_runtime_dir(), f"sshuk-askpass-{os.getpid()}-{os.urandom(6).hex()}")
        fd = os.open(askpass_path,
                     os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o700)
        with os.fdopen(fd, "w") as f:
            f.write(_ASKPASS_SCRIPT)

        env = os.environ.copy()
        env.update(SSH_ASKPASS=askpass_path, SSH_ASKPASS_REQUIRE="force",
                   DISPLAY="dummy:0", SSHUK_ASKPASS_PASSWORD=password)
        # Pinned to the stored host keys (the host's own pin file).
        proc = subprocess.run(
            ["ssh-copy-id", "-i", pub_path,
             "-o", f"UserKnownHostsFile={pin_path}",
             "-o", "GlobalKnownHostsFile=/dev/null",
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
        if askpass_path and os.path.lexists(askpass_path):
            os.unlink(askpass_path)
