"""Active terminal registry: PTY spawn/reap, reader loop, detach grace timer.

Each terminal is keyed by a client-supplied term_id (validated upstream).
One subscriber (WebSocket session) at a time; a detached terminal survives
GRACE_SECONDS for one reconnect, then is reaped (ARCHITECTURE.md §8).
"""
import fcntl
import os
import pty
import select
import struct
import sys
import threading
import termios

GRACE_SECONDS = 15

_terminals = {}
_lock = threading.Lock()


class _Terminal:
    def __init__(self, term_id, fd, pid):
        self.term_id = term_id
        self.fd = fd
        self.pid = pid
        self.on_output = None  # callable(str) | None
        self.on_exit = None  # callable(int) | None
        self.grace_timer = None


def exists(term_id):
    with _lock:
        return term_id in _terminals


def spawn(term_id, argv, on_output, on_exit):
    """Fork a PTY running argv. Raises ValueError if term_id is taken."""
    with _lock:
        if term_id in _terminals:
            raise ValueError("terminal already exists")
        pid, fd = pty.fork()
        if pid == 0:  # child
            os.environ["TERM"] = "xterm-256color"
            try:
                os.execvp(argv[0], argv)
            except OSError as e:
                print(f"Failed to exec {argv[0]}: {e}", file=sys.stderr)
                os._exit(127)
        term = _Terminal(term_id, fd, pid)
        term.on_output = on_output
        term.on_exit = on_exit
        _terminals[term_id] = term
    threading.Thread(
        target=_reader_loop, args=(term,), name=f"pty-{term_id}", daemon=True
    ).start()


def attach(term_id, on_output, on_exit):
    """Point an existing terminal's output at a new subscriber."""
    with _lock:
        term = _terminals.get(term_id)
        if term is None:
            raise KeyError(term_id)
        if term.grace_timer:
            term.grace_timer.cancel()
            term.grace_timer = None
        term.on_output = on_output
        term.on_exit = on_exit


def detach(term_id):
    """Drop the subscriber; reap the PTY unless reattached within grace."""
    with _lock:
        term = _terminals.get(term_id)
        if term is None:
            return
        term.on_output = None
        term.on_exit = None
        timer = threading.Timer(GRACE_SECONDS, _reap, args=(term_id,))
        timer.daemon = True
        term.grace_timer = timer
        timer.start()


def write_input(term_id, data):
    with _lock:
        term = _terminals.get(term_id)
    if term is not None:
        try:
            os.write(term.fd, data.encode("utf-8"))
        except OSError:
            pass


def resize(term_id, cols, rows):
    with _lock:
        term = _terminals.get(term_id)
    if term is not None:
        try:
            winsize = struct.pack("HHHH", int(rows), int(cols), 0, 0)
            fcntl.ioctl(term.fd, termios.TIOCSWINSZ, winsize)
        except (OSError, ValueError):
            pass


def _reap(term_id):
    with _lock:
        term = _terminals.pop(term_id, None)
    if term is None:
        return
    try:
        os.close(term.fd)
    except OSError:
        pass
    try:
        os.waitpid(term.pid, os.WNOHANG)
    except ChildProcessError:
        pass


def _reader_loop(term):
    """Pump PTY output to the current subscriber until EOF."""
    exit_code = -1
    while True:
        try:
            readable, _, _ = select.select([term.fd], [], [], 0.5)
        except (OSError, ValueError):
            break
        if term.fd not in readable:
            continue
        try:
            data = os.read(term.fd, 4096)
        except OSError:
            break
        if not data:
            break
        callback = term.on_output
        if callback:
            try:
                callback(data.decode("utf-8", errors="ignore"))
            except OSError:
                pass  # subscriber went away mid-write; detach handles cleanup

    try:
        _, status = os.waitpid(term.pid, 0)
        exit_code = os.waitstatus_to_exitcode(status)
    except ChildProcessError:
        pass
    callback = term.on_exit
    if callback:
        try:
            callback(exit_code)
        except OSError:
            pass
    _reap(term.term_id)
