"""
Tamper-evident transaction log (NIS2 Article 23).

Each line is one JSON entry. Every entry stores:
  prev = MAC of the previous entry  (links the entries into a chain)
  mac  = HMAC-SHA256(log_key, entry contents including prev)

Changing, deleting, inserting or reordering any entry breaks the chain.
An attacker cannot recompute the MACs without the secret log key.
"""
import json
import os
from datetime import datetime, timezone

from pki import canonical
from primitives.kdf import hmac_sha256, constant_time_equal

GENESIS = "0" * 64


def _mac(key, entry):
    body = {k: v for k, v in entry.items() if k != "mac"}
    return hmac_sha256(key, canonical(body)).hex()


def _read(path):
    if not os.path.exists(path):
        return []
    with open(path) as f:
        return [json.loads(line) for line in f if line.strip()]


def append(path, key, record: dict) -> dict:
    entries = _read(path)
    prev = entries[-1]["mac"] if entries else GENESIS
    entry = {"n": len(entries) + 1,
             "time": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
             **record, "prev": prev}
    entry["mac"] = _mac(key, entry)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "a") as f:
        f.write(json.dumps(entry, sort_keys=True) + "\n")
    return entry


def verify(path, key):
    """Returns (ok, entries_checked, problems[])."""
    problems = []
    try:
        entries = _read(path)
    except json.JSONDecodeError as e:
        return False, 0, [f"log file is corrupted (line not valid JSON: {e})"]
    prev = GENESIS
    for i, e in enumerate(entries, 1):
        if e.get("n") != i:
            problems.append(f"entry #{i}: numbering broken (found n={e.get('n')}) - entry deleted or inserted")
        if e.get("prev") != prev:
            problems.append(f"entry #{i}: chain link broken - previous entry was changed, removed or reordered")
        if not constant_time_equal(bytes.fromhex(e.get("mac", "00")), bytes.fromhex(_mac(key, e))):
            problems.append(f"entry #{i}: HMAC mismatch - contents of this entry were MODIFIED")
        prev = e.get("mac", "")
    return not problems, len(entries), problems
