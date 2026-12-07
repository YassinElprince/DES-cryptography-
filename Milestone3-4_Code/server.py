"""
Legacy Bank mainframe (Server), Milestone 3.

  1. Power-on self-test of all crypto (refuses to start if any test fails)
  2. Signed ephemeral DH handshake  -> AES-256-GCM session key
  3. Every transaction: GCM check, sequence check, client RSA signature check
  4. Keys rotated by the client; server refuses a key used past its limit
  5. Every accepted transaction written to the tamper-evident log

Run:  python server.py
"""
import os
import socket
import sys
import time
from datetime import datetime, timezone

import config as C
import integrity_log
from pki import load, verify_cert, canonical, CertificateError
from primitives import rsa, selftest
from primitives.gcm import AuthenticationError
from protocol import (recv_json, send_json, server_handshake, load_private,
                      ProtocolError, HandshakeError)


def log(msg):
    print(f"[SERVER] {msg}", flush=True)


class TransactionServer:
    def __init__(self):
        self.priv = load_private(C.SERVER_KEY)
        self.cert = load(C.SERVER_CERT)
        self.ca_root = load(C.CA_CERT)
        with open(C.LOG_KEY, "rb") as f:
            self.log_key = f.read()
        self.seen_tx = set()

    def client_public_key(self, client_id):
        path = os.path.join(C.SERVER_TRUSTSTORE, f"{client_id}.json")
        if not os.path.exists(path):
            return None
        return verify_cert(load(path), self.ca_root, client_id, "client")

    def handle_transaction(self, ch, msg, client_id):
        tx, sig = msg["tx"], bytes.fromhex(msg["sig"])
        pub = self.client_public_key(tx.get("client_id", ""))
        if pub is None:
            return {"type": "error", "reason": f"unknown signatory '{tx.get('client_id')}' (not in truststore)"}
        if tx["client_id"] != client_id:
            return {"type": "error", "reason": "signatory does not match the connected client"}
        if not rsa.verify(pub, canonical(tx), sig):
            log(f"  REJECTED tx {tx.get('tx_id')}: signatory signature INVALID")
            return {"type": "error", "reason": "transaction signature INVALID - not signed by the registered signatory, or changed after signing"}
        if tx["tx_id"] in self.seen_tx:
            return {"type": "error", "reason": "duplicate transaction id (replay)"}
        self.seen_tx.add(tx["tx_id"])
        log(f"  Signatory '{tx['client_id']}' verified (RSA key {rsa.fingerprint(pub)})")
        log(f"  Transaction: {tx['payload']}")
        entry = integrity_log.append(C.TRANSACTION_LOG, self.log_key, {
            "client": tx["client_id"], "tx_id": tx["tx_id"], "payload": tx["payload"],
            "key_epoch": ch.epoch, "key_fp": ch.fingerprint, "sig_verified": True})
        log(f"  Logged as entry #{entry['n']} (chain MAC {entry['mac'][:12]}...)")
        return {"type": "ack", "tx_id": tx["tx_id"], "status": "ACCEPTED", "log_entry": entry["n"]}

    def serve_client(self, conn, addr):
        hello = recv_json(conn)
        client_id = hello.get("client_id")
        epoch = 1
        ch = server_handshake(conn, hello, epoch, self.priv, self.cert)
        log(f"Handshake complete with '{client_id}'. Session key epoch {epoch}, "
            f"fingerprint {ch.fingerprint}")
        while True:
            try:
                rec = recv_json(conn)
            except ConnectionError:
                log("Client disconnected.")
                return
            if rec.get("type") == "client_hello":              # key rotation
                old_fp = ch.fingerprint
                epoch += 1
                ch = server_handshake(conn, rec, epoch, self.priv, self.cert)
                log(f"KEY ROTATED: epoch {epoch - 1} -> {epoch}, key {old_fp} -> {ch.fingerprint} "
                    f"(old key destroyed)")
                continue
            try:
                msg = ch.open(rec)
            except AuthenticationError:
                log("REJECTED record: GCM authentication tag INVALID (tampered in transit). Closing.")
                send_json(conn, {"type": "error", "reason": "integrity check failed"})
                return
            except ProtocolError as e:
                log(f"REJECTED record: {e}")
                send_json(conn, {"type": "error", "reason": str(e)})
                return
            if ch.recv_seq > C.SERVER_MAX_MESSAGES_PER_KEY:
                log(f"REFUSED: key {ch.fingerprint} used for {ch.recv_seq} messages "
                    f"(limit {C.SERVER_MAX_MESSAGES_PER_KEY}). Re-key required.")
                send_json(conn, ch.seal({"type": "error", "reason": "KEY LIFETIME EXCEEDED - re-key required"}))
                continue
            if msg.get("type") == "tx":
                log(f"Record #{rec['seq']} (epoch {ch.epoch}) decrypted, GCM tag OK")
                send_json(conn, ch.seal(self.handle_transaction(ch, msg, client_id)))

    def run(self):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv.bind((C.HOST, C.PORT))
            srv.listen(5)
            log(f"Listening on {C.HOST}:{C.PORT}  (Ctrl+C to stop)")
            while True:
                conn, addr = srv.accept()
                with conn:
                    log(f"Connection from {addr[0]}:{addr[1]}")
                    try:
                        self.serve_client(conn, addr)
                    except (ProtocolError, HandshakeError, CertificateError, ValueError, KeyError) as e:
                        log(f"Connection dropped: {e}")
                    except ConnectionError:
                        log("Connection closed during handshake.")


def main():
    log("Power-on self-test of cryptographic modules:")
    if not selftest.run():
        log("SELF-TEST FAILED - refusing to start.")
        sys.exit(1)
    log("All self-tests passed.")
    TransactionServer().run()


if __name__ == "__main__":
    main()
