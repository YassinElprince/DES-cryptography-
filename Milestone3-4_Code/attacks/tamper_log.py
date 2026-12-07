"""
ATTACK DEMO: a hacker with file access edits the transaction history.
They change the amount in entry #4 and even recompute a plain SHA-256 hash,
but they do not have the secret HMAC log key, so verify_log.py still catches it.

Run (from the project folder):  python attacks/tamper_log.py   then   python verify_log.py
"""
import json
import os
import shutil
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import config as C                              # noqa: E402
from pki import canonical                       # noqa: E402
from primitives.sha256 import sha256            # noqa: E402

TARGET = 4

with open(C.TRANSACTION_LOG) as f:
    lines = f.readlines()
shutil.copy(C.TRANSACTION_LOG, C.TRANSACTION_LOG + ".backup")

entry = json.loads(lines[TARGET - 1])
old = entry["payload"]
entry["payload"] = old.replace("AMT:500.00", "AMT:50000.00").replace("TO:ACC-3302", "TO:ACC-6666")
# The attacker tries to cover their tracks with a hash they CAN compute (no secret key):
body = {k: v for k, v in entry.items() if k != "mac"}
entry["mac"] = sha256(canonical(body)).hex()
lines[TARGET - 1] = json.dumps(entry, sort_keys=True) + "\n"

with open(C.TRANSACTION_LOG, "w") as f:
    f.writelines(lines)

print(f"[ATTACKER] Edited log entry #{TARGET}:")
print(f"           before: {old}")
print(f"           after : {entry['payload']}")
print("[ATTACKER] Replaced its MAC with a freshly computed SHA-256 to hide the change.")
print(f"[ATTACKER] (original saved to {C.TRANSACTION_LOG}.backup for the demo)")
