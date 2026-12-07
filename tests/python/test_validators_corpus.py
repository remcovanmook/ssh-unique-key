"""The Python validators against the shared corpus (tests/validators/corpus.tsv).

tests/bash/test_validators_corpus.sh runs the same rows against bash, so the
two modules cannot drift apart.
"""
import os
import unittest

import _path  # noqa: F401
from ssh_ui import validators

CORPUS = os.path.join(os.path.dirname(__file__), "..", "validators", "corpus.tsv")


def decode(text):
    """Corpus escapes (\\xHH, \\n, \\t, \\\\) to bytes, then to str as the web
    server would see them (invalid UTF-8 becomes lone surrogates)."""
    out = bytearray()
    i = 0
    while i < len(text):
        c = text[i]
        if c == "\\" and i + 1 < len(text):
            n = text[i + 1]
            if n == "x":
                out.append(int(text[i + 2:i + 4], 16)); i += 4; continue
            out += {"n": b"\n", "t": b"\t", "\\": b"\\"}[n]; i += 2; continue
        out += c.encode(); i += 1
    return bytes(out).decode("utf-8", "surrogateescape")


class CorpusTest(unittest.TestCase):
    def test_corpus(self):
        rows = 0
        with open(CORPUS, encoding="ascii") as f:
            for line in f:
                line = line.rstrip("\n")
                if not line or line.startswith("#"):
                    continue
                kind, expect, raw = line.split("\t", 2)
                value = decode(raw)
                try:
                    getattr(validators, f"validate_{kind}")(value)
                    got = "accept"
                except ValueError:
                    got = "reject"
                rows += 1
                with self.subTest(kind=kind, value=raw):
                    self.assertEqual(got, expect)
        self.assertGreater(rows, 50)


if __name__ == "__main__":
    unittest.main()
