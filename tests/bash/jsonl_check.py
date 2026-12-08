"""Check a command's --json output: JSON lines, the result object last.

    python3 jsonl_check.py OUTPUT EXPR

OUTPUT is the command's stdout. Every line must be a JSON object with an
"event"; exactly one, the last, is the result. EXPR is a Python expression
over `r` (the result) and `ev` (the events before it) that must be true.
"""
import json
import sys

lines = sys.argv[1].splitlines()
assert lines, "no output"
objs = [json.loads(line) for line in lines]
assert all(isinstance(o, dict) and "event" in o for o in objs), objs
assert objs[-1]["event"] == "result", objs[-1]
assert all(o["event"] != "result" for o in objs[:-1]), objs
assert isinstance(objs[-1]["ok"], bool), objs[-1]
r, ev = objs[-1], objs[:-1]
assert eval(sys.argv[2], {}, {"r": r, "ev": ev}), (sys.argv[2], objs)
