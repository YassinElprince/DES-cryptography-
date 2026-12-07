"""
Legacy Bank mobile app (Client), Milestone 3.

  1. Signed DH handshake: verifies the server's certificate (against the
     pre-trusted CA root) and its signature on the DH key before using it
  2. Every transaction is signed with the client's own RSA private key
  3. Transactions are encrypted with AES-256-GCM
  4. Session key rotated every N transactions or T seconds (new DH handshake)

Run:  python client.py                 (sends 7 transactions, rotating keys every 3)
      python client.py --count 2
      python client.py --no-rotate     (misbehaving client: never rotates, for the audit demo)
      python client.py --port 5001 --insecure   (DEMO ONLY: skips PKI checks, see attacks/)
"""
import argparse
import secrets
import socket
import sys
import time
from datetime import datetime, timezone

import config as C
from pki import load, canonical
from primitives import rsa
from protocol import (client_handshake, recv_json, send_json, load_private,
                      HandshakeError)

TRANSACTIONS = [
    "TXN#20001|FROM:ACC-4471|TO:ACC-9925|AMT:2500.00 EGP",
    "TXN#20002|FROM:ACC-4471|TO:ACC-1180|AMT:750.00 EGP",
    "TXN#20003|FROM:ACC-4471|TO:ACC-9925|AMT:2500.00 EGP",
    "TXN#20004|FROM:ACC-4471|TO:ACC-3302|AMT:500.00 EGP",
    "TXN#20005|FROM:ACC-4471|TO:ACC-7741|AMT:1200.00 EGP",
    "TXN#20006|FROM:ACC-4471|TO:ACC-9925|AMT:90.00 EGP",
    "TXN#20007|FROM:ACC-4471|TO:ACC-5560|AMT:3100.00 EGP",
]


def log(msg):
    print(f"[CLIENT] {msg}", flush=True)


def signed_transaction(priv, payload):
    tx = {"client_id": C.CLIENT_ID, "tx_id": secrets.token_hex(8),
          "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "payload": payload}
    return {"type": "tx", "tx": tx, "sig": rsa.sign(priv, canonical(tx)).hex()}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--count", type=int, default=7)
    ap.add_argument("--port", type=int, default=C.PORT)
    ap.add_argument("--no-rotate", action="store_true")
    ap.add_argument("--insecure", action="store_true", help="DEMO ONLY: skip certificate/signature checks")
    args = ap.parse_args()

    priv = load_private(C.CLIENT_KEY)
    trusted_root = load(C.CLIENT_TRUSTED_ROOT)

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.connect((C.HOST, args.port))
        log(f"Connected to {C.HOST}:{args.port}")
        epoch = 1
        try:
            ch = client_handshake(sock, epoch, trusted_root, verify=not args.insecure, log=log)
        except HandshakeError as e:
            log(f"HANDSHAKE ABORTED: {e}")
            log("No session key created. No transaction was sent.")
            sys.exit(1)
        log(f"Session key epoch {epoch} established (AES-256-GCM), fingerprint {ch.fingerprint}")

        for i, payload in enumerate((TRANSACTIONS * 3)[:args.count], 1):
            too_many = ch.send_seq >= C.ROTATE_AFTER_MESSAGES
            too_old = time.time() - ch.created >= C.ROTATE_AFTER_SECONDS
            if (too_many or too_old) and not args.no_rotate:
                old = ch.fingerprint
                epoch += 1
                ch = client_handshake(sock, epoch, trusted_root, verify=not args.insecure, log=log)
                reason = f"{C.ROTATE_AFTER_MESSAGES} messages" if too_many else f"{C.ROTATE_AFTER_SECONDS}s"
                log(f"KEY ROTATED after {reason}: epoch {epoch - 1} -> {epoch}, "
                    f"key {old} -> {ch.fingerprint}")

            rec = ch.seal(signed_transaction(priv, payload))
            send_json(sock, rec)
            log(f"Tx {i} sent: signed (RSA-SHA256) + encrypted (epoch {ch.epoch}, seq {rec['seq']}, "
                f"tag {rec['tag'][:12]}...)")
            reply = recv_json(sock)
            if reply.get("type") == "error":
                log(f"Server rejected connection: {reply['reason']}")
                return
            r = ch.open(reply)
            if r["type"] == "ack":
                log(f"  Server: {r['status']} (log entry #{r['log_entry']})")
            else:
                log(f"  Server REFUSED: {r['reason']}")
        log("Done. Closing connection.")


if __name__ == "__main__":
    main()
