"""RFC 6455 codec tests: known-vector handshake, round-trips, malformed-frame fuzz."""
import random
import struct
import unittest

import _path  # noqa: F401
from ssh_ui import ws


class FakeSocket:
    def __init__(self, data=b""):
        self.rx = data
        self.tx = b""

    def recv(self, n):
        chunk, self.rx = self.rx[:n], self.rx[n:]
        return chunk

    def sendall(self, data):
        self.tx += data


def client_frame(opcode, payload, mask=b"\x11\x22\x33\x44", fin=True, rsv=0):
    b0 = (0x80 if fin else 0) | rsv | opcode
    length = len(payload)
    if length < 126:
        header = bytes([b0, 0x80 | length])
    elif length < 1 << 16:
        header = bytes([b0, 0x80 | 126]) + struct.pack("!H", length)
    else:
        header = bytes([b0, 0x80 | 127]) + struct.pack("!Q", length)
    masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
    return header + mask + masked


class HandshakeTest(unittest.TestCase):
    def test_rfc_known_vector(self):
        self.assertEqual(
            ws.compute_accept("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=",
        )


class FrameTest(unittest.TestCase):
    def test_text_roundtrip(self):
        sock = FakeSocket(client_frame(ws.OP_TEXT, "héllo".encode("utf-8")))
        self.assertEqual(ws.WebSocket(sock).recv_text(), "héllo")

    def test_large_text_extended_length(self):
        payload = ("x" * 300).encode()
        sock = FakeSocket(client_frame(ws.OP_TEXT, payload))
        self.assertEqual(ws.WebSocket(sock).recv_text(), "x" * 300)

    def test_ping_gets_ponged_then_text(self):
        data = client_frame(ws.OP_PING, b"hi") + client_frame(ws.OP_TEXT, b"ok")
        sock = FakeSocket(data)
        self.assertEqual(ws.WebSocket(sock).recv_text(), "ok")
        self.assertEqual(sock.tx[0] & 0x0F, ws.OP_PONG)

    def test_close_returns_none(self):
        sock = FakeSocket(client_frame(ws.OP_CLOSE, struct.pack("!H", 1000)))
        self.assertIsNone(ws.WebSocket(sock).recv_text())

    def test_unmasked_rejected(self):
        frame = client_frame(ws.OP_TEXT, b"x")
        # strip mask bit and mask key
        unmasked = bytes([frame[0], frame[1] & 0x7F]) + frame[6:]
        with self.assertRaises(ws.ProtocolError) as ctx:
            ws.WebSocket(FakeSocket(unmasked)).recv_text()
        self.assertEqual(ctx.exception.code, ws.CLOSE_PROTOCOL_ERROR)

    def test_fragmented_rejected(self):
        sock = FakeSocket(client_frame(ws.OP_TEXT, b"x", fin=False))
        with self.assertRaises(ws.ProtocolError):
            ws.WebSocket(sock).recv_text()

    def test_binary_rejected(self):
        sock = FakeSocket(client_frame(ws.OP_BINARY, b"x"))
        with self.assertRaises(ws.ProtocolError) as ctx:
            ws.WebSocket(sock).recv_text()
        self.assertEqual(ctx.exception.code, ws.CLOSE_UNSUPPORTED)

    def test_oversized_rejected(self):
        header = bytes([0x81, 0x80 | 127]) + struct.pack("!Q", ws.MAX_FRAME + 1)
        with self.assertRaises(ws.ProtocolError) as ctx:
            ws.WebSocket(FakeSocket(header + b"\x00" * 4)).recv_text()
        self.assertEqual(ctx.exception.code, ws.CLOSE_TOO_BIG)

    def test_rsv_bits_rejected(self):
        sock = FakeSocket(client_frame(ws.OP_TEXT, b"x", rsv=0x40))
        with self.assertRaises(ws.ProtocolError):
            ws.WebSocket(sock).recv_text()

    def test_invalid_utf8_rejected(self):
        sock = FakeSocket(client_frame(ws.OP_TEXT, b"\xff\xfe"))
        with self.assertRaises(ws.ProtocolError):
            ws.WebSocket(sock).recv_text()

    def test_send_text_frames_correctly(self):
        sock = FakeSocket()
        ws.WebSocket(sock).send_text("abc")
        self.assertEqual(sock.tx, b"\x81\x03abc")


class FuzzTest(unittest.TestCase):
    def test_random_garbage_never_hangs_or_crashes(self):
        rng = random.Random(0xC0FFEE)  # deterministic
        for _ in range(500):
            blob = bytes(rng.randrange(256) for _ in range(rng.randrange(1, 64)))
            sock = FakeSocket(blob)
            try:
                ws.WebSocket(sock).recv_text()
            except (ws.ProtocolError, ConnectionError):
                pass  # both are acceptable rejections of garbage

    def test_truncated_frames_raise_connection_error(self):
        full = client_frame(ws.OP_TEXT, b"hello world")
        for cut in range(1, len(full) - 1):
            sock = FakeSocket(full[:cut])
            with self.assertRaises((ConnectionError, ws.ProtocolError)):
                ws.WebSocket(sock).recv_text()


if __name__ == "__main__":
    unittest.main()
