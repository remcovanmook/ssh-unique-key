"""WebSocket PTY session protocol (ARCHITECTURE.md §8).

Envelope, client → server:
    {"op": "spawn", "cmd": "create"|"connect"|"template", "args": {...}}
    {"op": "input", "data": "<keystrokes>"}
    {"op": "resize", "cols": <int>, "rows": <int>}
server → client:
    {"op": "output", "data": "..."} | {"op": "ended", "exit_code": n}
    | {"op": "error", "message": "..."}

Each connection owns at most one PTY; spawn against an attached session is
rejected. Every message is checked in full by parse_message before anything
acts on it: the op decides the fields, and a missing, unexpected or
wrongly typed field refuses the whole message.
"""
import json
import os

from . import BIN_DIR, limits, pty_manager, validators, ws

# Terminal sizes the UI can send; anything else is refused, not clamped.
MAX_COLS = 1000
MAX_ROWS = 1000

# Fields of each spawn command's args: (required, optional).
_SPAWN_FIELDS = {
    "create": ({"user_host"}, {"template", "key_comment", "legacy"}),
    "template": ({"action", "name"}, set()),
    "connect": ({"user", "host"}, set()),
}

_TEMPLATE_ACTIONS = ("generate-sk", "generate-opk", "generate-keys")


def _fields(obj, required, optional, what):
    """Refuse an object with a missing or an unexpected field."""
    if not isinstance(obj, dict):
        raise ValueError(f"{what}: not an object")  # noqa: TRY004 -- every refused message raises ValueError, which the caller reports
    keys = set(obj)
    missing = required - keys
    if missing:
        raise ValueError(f"{what}: missing {', '.join(sorted(missing))}")
    extra = keys - required - optional
    if extra:
        raise ValueError(f"{what}: unexpected {', '.join(sorted(extra))}")


def _string(value, what):
    if not isinstance(value, str):
        raise ValueError(f"{what}: not a string")  # noqa: TRY004 -- every refused message raises ValueError, which the caller reports
    return value


def _size(value, what, limit):
    # bool is an int in Python; true is not a size.
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= limit:
        raise ValueError(f"{what}: not a whole number from 1 to {limit}")
    return value


def spawn_argv(cmd, args):
    """Validated argv for a spawn request; raises ValueError on any bad field."""
    if not isinstance(cmd, str) or cmd not in _SPAWN_FIELDS:
        raise ValueError("unknown cmd")
    _fields(args, *_SPAWN_FIELDS[cmd], what=f"{cmd} args")
    if cmd == "create":
        argv = [os.path.join(BIN_DIR, "ssh-new")]
        legacy = args.get("legacy", False)
        if not isinstance(legacy, bool):
            raise ValueError("legacy: not true or false")
        if legacy:
            argv.append("--legacy")
        # The form sends "none" and an empty comment when nothing is chosen.
        template = _string(args.get("template", "none"), "template")
        if template != "none":
            argv += ["--template", validators.validate_template_name(template)]
        key_comment = _string(args.get("key_comment", ""), "key_comment")
        if key_comment:
            argv += ["--key-comment", validators.validate_key_comment(key_comment)]
        argv.append(validators.validate_user_host(args["user_host"]))
        return argv
    if cmd == "template":
        action = args["action"]
        if not isinstance(action, str) or action not in _TEMPLATE_ACTIONS:
            raise ValueError("invalid template action")
        name = validators.validate_template_name(args["name"])
        return [os.path.join(BIN_DIR, "ssh-template"), action, name]
    user = validators.validate_user(args["user"])
    host = validators.validate_hostname(args["host"])
    return ["ssh", f"{user}@{host}"]


def parse_message(raw):
    """One client message, checked in full before anything acts on it.

    Returns ("spawn", argv) | ("input", data) | ("resize", cols, rows);
    raises ValueError naming the first thing wrong. The op decides which
    fields may appear; a field that is missing, unexpected or of the wrong
    type refuses the whole message.
    """
    try:
        msg = json.loads(raw)
    except json.JSONDecodeError:
        raise ValueError("invalid JSON") from None
    if not isinstance(msg, dict):
        raise ValueError("message: not an object")  # noqa: TRY004 -- every refused message raises ValueError, which the caller reports
    op = msg.get("op")
    if op == "spawn":
        _fields(msg, {"op", "cmd", "args"}, set(), "spawn")
        return ("spawn", spawn_argv(msg["cmd"], msg["args"]))
    if op == "input":
        _fields(msg, {"op", "data"}, set(), "input")
        data = _string(msg["data"], "data")
        try:
            data.encode("utf-8")          # a lone surrogate cannot be written
        except UnicodeEncodeError:
            raise ValueError("data: not valid UTF-8") from None
        return ("input", data)
    if op == "resize":
        _fields(msg, {"op", "cols", "rows"}, set(), "resize")
        return ("resize", _size(msg["cols"], "cols", MAX_COLS),
                _size(msg["rows"], "rows", MAX_ROWS))
    raise ValueError(f"unknown op: {op!r}" if isinstance(op, str) else "unknown op")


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
                parsed = parse_message(raw)
            except ValueError as e:
                send("error", message=str(e))
                continue
            if parsed[0] == "spawn":
                if attached:
                    send("error", message="a PTY is already attached")
                    continue
                try:
                    pty_manager.spawn(term_id, parsed[1], on_output, on_exit)
                    attached = True
                except ValueError as e:
                    send("error", message=str(e))
            elif not attached:
                send("error", message="no PTY attached")
            elif parsed[0] == "input":
                pty_manager.write_input(term_id, parsed[1])
            else:
                pty_manager.resize(term_id, parsed[1], parsed[2])
    finally:
        if attached:
            pty_manager.detach(term_id)
