"""Hand-rolled RFC 6455 WebSocket: handshake + frame codec.

Deliberately minimal (ARCHITECTURE.md §8): text frames, ping/pong, close.
No fragmentation (FIN=0 rejected), no binary, no extensions, max frame
64 KiB. Client frames must be masked per RFC; server frames are unmasked.
One WebSocket per thread — no shared state in this module.
"""
import base64
import hashlib
import struct

GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
MAX_FRAME = 64 * 1024

OP_TEXT = 0x1
OP_BINARY = 0x2
OP_CLOSE = 0x8
OP_PING = 0x9
OP_PONG = 0xA

CLOSE_NORMAL = 1000
CLOSE_PROTOCOL_ERROR = 1002
CLOSE_UNSUPPORTED = 1003
CLOSE_POLICY = 1008
CLOSE_TOO_BIG = 1009


class ProtocolError(Exception):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


def compute_accept(sec_websocket_key):
    """Sec-WebSocket-Accept value for a handshake key."""
    digest = hashlib.sha1((sec_websocket_key + GUID).encode("ascii")).digest()
    return base64.b64encode(digest).decode("ascii")


class WebSocket:
    """Frame-level wrapper around an already-upgraded socket."""

    def __init__(self, sock):
        self.sock = sock
        self.closed = False

    # --- receiving ---

    def _read_exact(self, n):
        buf = b""
        while len(buf) < n:
            chunk = self.sock.recv(n - len(buf))
            if not chunk:
                raise ConnectionError("socket closed mid-frame")
            buf += chunk
        return buf

    def _read_frame(self):
        """Returns (opcode, payload bytes). Raises ProtocolError on bad input."""
        b0, b1 = self._read_exact(2)
        fin = b0 & 0x80
        rsv = b0 & 0x70
        opcode = b0 & 0x0F
        masked = b1 & 0x80
        length = b1 & 0x7F

        if rsv:
            raise ProtocolError(CLOSE_PROTOCOL_ERROR, "RSV bits set (no extensions)")
        if not fin:
            raise ProtocolError(CLOSE_UNSUPPORTED, "fragmented frames not supported")
        if not masked:
            raise ProtocolError(CLOSE_PROTOCOL_ERROR, "client frames must be masked")

        if length == 126:
            (length,) = struct.unpack("!H", self._read_exact(2))
        elif length == 127:
            (length,) = struct.unpack("!Q", self._read_exact(8))
        if length > MAX_FRAME:
            raise ProtocolError(CLOSE_TOO_BIG, f"frame exceeds {MAX_FRAME} bytes")
        if opcode >= OP_CLOSE and length > 125:
            raise ProtocolError(CLOSE_PROTOCOL_ERROR, "oversized control frame")

        mask = self._read_exact(4)
        payload = bytearray(self._read_exact(length))
        for i in range(len(payload)):
            payload[i] ^= mask[i % 4]
        return opcode, bytes(payload)

    def recv_text(self):
        """Next text message, or None once the connection is closed.

        Handles ping/pong and close transparently. Raises ProtocolError on
        malformed input (caller should close with the error's code).
        """
        while not self.closed:
            opcode, payload = self._read_frame()
            if opcode == OP_TEXT:
                try:
                    return payload.decode("utf-8")
                except UnicodeDecodeError:
                    raise ProtocolError(CLOSE_UNSUPPORTED, "invalid UTF-8") from None
            if opcode == OP_PING:
                self._send_frame(OP_PONG, payload)
                continue
            if opcode == OP_PONG:
                continue
            if opcode == OP_CLOSE:
                self.close(CLOSE_NORMAL)
                return None
            raise ProtocolError(
                CLOSE_UNSUPPORTED, f"unsupported opcode 0x{opcode:x}"
            )
        return None

    # --- sending ---

    def _send_frame(self, opcode, payload):
        header = bytes([0x80 | opcode])
        length = len(payload)
        if length < 126:
            header += bytes([length])
        elif length < 1 << 16:
            header += bytes([126]) + struct.pack("!H", length)
        else:
            header += bytes([127]) + struct.pack("!Q", length)
        self.sock.sendall(header + payload)

    def send_text(self, text):
        if not self.closed:
            self._send_frame(OP_TEXT, text.encode("utf-8"))

    def close(self, code=CLOSE_NORMAL):
        if self.closed:
            return
        self.closed = True
        try:
            self._send_frame(OP_CLOSE, struct.pack("!H", code))
        except OSError:
            pass
