"""WebSocket PTY session protocol (ARCHITECTURE.md §8).

Envelope, client → server:
    {"op": "spawn", "cmd": "create"|"connect"|"template", "args": {...}}
    {"op": "input", "data": "<keystrokes>"}
    {"op": "resize", "cols": <int>, "rows": <int>}
server → client:
    {"op": "output", "data": "..."} | {"op": "ended", "exit_code": n}
    | {"op": "error", "message": "..."}

Each connection owns at most one PTY; spawn against an attached session is
rejected. Every spawn argv is validated field-by-field before fork.
"""
import json
import os

from . import BIN_DIR, limits, pty_manager, validators, ws


def spawn_argv(cmd, args):
    """Validated argv for a spawn request; raises ValueError on any bad field."""
    if cmd == "create":
        argv = [os.path.join(BIN_DIR, "ssh-new")]
        if args.get("legacy"):
            argv.append("--legacy")
        template = args.get("template")
        if template and template != "none":
            argv += ["--template", validators.validate_template_name(template)]
        key_comment = args.get("key_comment")
        if key_comment:
            argv += ["--key-comment", validators.validate_key_comment(key_comment)]
        argv.append(validators.validate_user_host(args.get("user_host", "")))
        return argv
    if cmd == "template":
        action = args.get("action", "")
        if action not in ("generate-sk", "generate-opk", "generate-keys"):
            raise ValueError("invalid template action")
        name = validators.validate_template_name(args.get("name", ""))
        return [os.path.join(BIN_DIR, "ssh-template"), action, name]
    if cmd == "connect":
        user = validators.validate_user(args.get("user", ""))
        host = validators.validate_hostname(args.get("host", ""))
        return ["ssh", f"{user}@{host}"]
    raise ValueError("unknown cmd")


def ws_session(websocket, term_id):
    """Drive one WebSocket connection owning (at most) one PTY."""

    def send(op, **fields):
        websocket.send_text(json.dumps({"op": op, **fields}))

    def on_output(data):
        send("output", data=data)

    def on_exit(code):
        send("ended", exit_code=code)
        websocket.close()

    attached = False
    if pty_manager.exists(term_id):
        pty_manager.attach(term_id, on_output, on_exit)
        attached = True
        send("output", data="\r\n--- Re-attached to session ---\r\n")

    rate = limits.RateLimit(*limits.SESSION_MESSAGES)
    try:
        while True:
            raw = websocket.recv_text()
            if raw is None:
                break
            if not rate.allow():
                send("error", message="too many messages; closing")
                websocket.close(ws.CLOSE_POLICY)
                break
            try:
                msg = json.loads(raw)
            except json.JSONDecodeError:
                send("error", message="invalid JSON")
                continue
            op = msg.get("op")
            if op == "spawn":
                if attached:
                    send("error", message="a PTY is already attached")
                    continue
                try:
                    argv = spawn_argv(msg.get("cmd"), msg.get("args") or {})
                    pty_manager.spawn(term_id, argv, on_output, on_exit)
                    attached = True
                except ValueError as e:
                    send("error", message=str(e))
            elif op == "input" and attached:
                data = msg.get("data")
                if isinstance(data, str):
                    pty_manager.write_input(term_id, data)
            elif op == "resize" and attached:
                pty_manager.resize(term_id, msg.get("cols", 80), msg.get("rows", 24))
            else:
                send("error", message=f"unknown op: {op!r}")
    finally:
        if attached:
            pty_manager.detach(term_id)
