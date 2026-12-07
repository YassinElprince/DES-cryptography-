"""
NIS2 Article 23 check: has the transaction log been tampered with?

Recomputes every entry's HMAC and every chain link.
Exit code 0 = intact, 2 = tampering detected (so it can run from a scheduler/SIEM).
On tampering it also writes an incident report for the 24-hour early warning.

Run:  python verify_log.py
      python verify_log.py --show 4     (also print entry #4)
"""
import json
import sys
from datetime import datetime, timezone

import config as C
import integrity_log


def show(n):
    with open(C.TRANSACTION_LOG) as f:
        e = json.loads(f.readlines()[n - 1])
    print(f"--- log entry #{n} ---")
    for k in ["n", "time", "client", "tx_id", "payload", "key_epoch", "key_fp", "sig_verified", "prev", "mac"]:
        v = e.get(k)
        print(f"  {k:<13}: {v[:40] + '...' if k in ('prev', 'mac') else v}")
    print()


def main():
    if len(sys.argv) == 3 and sys.argv[1] == "--show":
        show(int(sys.argv[2]))
    with open(C.LOG_KEY, "rb") as f:
        key = f.read()
    ok, count, problems = integrity_log.verify(C.TRANSACTION_LOG, key)
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    print(f"=== Transaction log integrity check ({now}) ===")
    print(f"Log file   : {C.TRANSACTION_LOG}")
    print(f"Method     : HMAC-SHA256 hash chain (secret 256-bit log key)")
    print(f"Entries    : {count}")
    if ok:
        with open(C.TRANSACTION_LOG) as f:
            head = json.loads(f.readlines()[-1])["mac"] if count else integrity_log.GENESIS
        print(f"Chain head : {head[:32]}...")
        print("RESULT     : INTACT - every entry and every chain link verified. No tampering.")
        sys.exit(0)

    print("RESULT     : !!! TAMPERING DETECTED !!!")
    for p in problems:
        print(f"  - {p}")
    report = {
        "incident": "Transaction log integrity failure",
        "detected_at": now,
        "log_file": C.TRANSACTION_LOG,
        "findings": problems,
        "regulation": "NIS2 Article 23 - early warning to CSIRT within 24h, notification within 72h",
        "action": "Isolate server, preserve evidence, restore log from verified backup",
    }
    with open("logs/incident_report.json", "w") as f:
        json.dump(report, f, indent=2)
    print("ALERT      : incident report written to logs/incident_report.json")
    print("             NIS2 Art. 23: early warning due within 24 hours.")
    sys.exit(2)


if __name__ == "__main__":
    main()
