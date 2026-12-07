"""
ATTACK DEMO: sending transactions without being the real signatory.
The attacker can complete a handshake (anyone can), but cannot produce a
valid signature with the real client's private key.

  Attempt 1: sign a transaction "as mobile-app-01" using the attacker's own RSA key
  Attempt 2: take a validly signed transaction and change the amount afterwards

Run (from the project folder, with server.py running):  python attacks/forged_transaction.py
"""
import os
import secrets
import socket
import sys
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import config as C                                                  # noqa: E402
from pki import load, canonical                                     # noqa: E402
from primitives import rsa                                          # noqa: E402
from protocol import client_handshake, send_json, recv_json, load_private  # noqa: E402


def log(msg):
    print(f"[ATTACKER] {msg}", flush=True)


def tx(payload):
    return {"client_id": C.CLIENT_ID, "tx_id": secrets.token_hex(8),
            "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "payload": payload}


def main():
    att_pub, att_priv = rsa.generate_keypair(2048)
    with socket.create_connection((C.HOST, C.PORT)) as sock:
        ch = client_handshake(sock, 1, load(C.CLIENT_TRUSTED_ROOT), log=lambda m: None)
        log("Handshake done (DH is open to anyone). Now trying to send money...")

        t1 = tx("TXN#66601|FROM:ACC-4471|TO:ACC-6666|AMT:99000.00 EGP")
        log(f"Attempt 1: claim to be '{C.CLIENT_ID}', sign with attacker key {rsa.fingerprint(att_pub)}")
        send_json(sock, ch.seal({"type": "tx", "tx": t1, "sig": rsa.sign(att_priv, canonical(t1)).hex()}))
        log(f"  Server: {ch.open(recv_json(sock)).get('reason')}")

        # Attempt 2: real signature (we use the client's key here only to create a genuine one),
        # then the attacker changes the payload in transit.
        t2 = tx("TXN#66602|FROM:ACC-4471|TO:ACC-9925|AMT:10.00 EGP")
        genuine_sig = rsa.sign(load_private(C.CLIENT_KEY), canonical(t2))
        t2["payload"] = t2["payload"].replace("AMT:10.00", "AMT:10000.00")
        log("Attempt 2: genuine signed transaction, amount changed 10.00 -> 10000.00 after signing")
        send_json(sock, ch.seal({"type": "tx", "tx": t2, "sig": genuine_sig.hex()}))
        log(f"  Server: {ch.open(recv_json(sock)).get('reason')}")


if __name__ == "__main__":
    main()
