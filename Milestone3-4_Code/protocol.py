"""
Legacy Bank secure channel, version 3.

Handshake (runs at connection start and again at every key rotation):
  C -> S  client_hello  : client_id, nonce_c
  S -> C  server_hello  : nonce_s, DH public A = g^a mod p, server certificate,
                          RSA signature over (client_id, nonce_c, nonce_s, A, epoch)
  C       verifies the certificate against the pre-trusted CA root, then the signature
  C -> S  client_kex    : DH public B = g^b mod p
  both    secret = g^(ab) mod p  ->  HKDF-SHA256  ->  AES-256 key (+ nonce salt)
          the private exponents a, b and the raw secret are discarded

Records: AES-256-GCM, 96-bit nonce = salt | direction | sequence number,
AAD = protocol | session id | epoch | sequence | direction  (authenticated, not secret)
"""
import json
import secrets
import time

import config as C
from pki import canonical, verify_cert, key_from_json, CertificateError
from primitives import dh, rsa
from primitives.gcm import gcm_encrypt, gcm_decrypt, AuthenticationError
from primitives.kdf import hkdf
from primitives.sha256 import sha256


class HandshakeError(Exception):
    pass


class ProtocolError(Exception):
    pass


# ---------- framing (same idea as Milestone 2: 4-byte length prefix) ----------
def send_json(sock, obj):
    data = json.dumps(obj).encode()
    sock.sendall(len(data).to_bytes(4, "big") + data)


def recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("connection closed")
        buf += chunk
    return buf


def recv_json(sock):
    n = int.from_bytes(recv_exact(sock, 4), "big")
    return json.loads(recv_exact(sock, n))


# ---------- session keys ----------
def transcript(client_id, nonce_c, nonce_s, dh_server, epoch) -> bytes:
    return canonical({"proto": C.PROTOCOL, "client_id": client_id, "nonce_c": nonce_c,
                      "nonce_s": nonce_s, "dh_server": dh_server, "epoch": epoch})


def derive_channel(secret: bytes, nonce_c: str, nonce_s: str, ts: bytes, dh_client: str, epoch: int, role: str):
    material = hkdf(secret, salt=bytes.fromhex(nonce_c + nonce_s),
                    info=C.PROTOCOL.encode() + b"|keys|" + sha256(ts + dh_client.encode()), length=35)
    return Channel(key=material[:32], salt=material[32:], session_id=sha256(ts)[:8].hex(), epoch=epoch, role=role)


class Channel:
    """One AES-256-GCM key for one epoch. Each direction has its own sequence counter."""

    def __init__(self, key, salt, session_id, epoch, role):
        self.key, self.salt, self.session_id, self.epoch, self.role = key, salt, session_id, epoch, role
        self.send_seq = 0
        self.recv_seq = 0
        self.created = time.time()

    @property
    def fingerprint(self):
        return sha256(self.key)[:6].hex().upper()   # safe to print: a hash, not the key

    def _nonce_aad(self, direction, seq):
        d = b"\x01" if direction == "c2s" else b"\x02"
        nonce = self.salt + d + seq.to_bytes(8, "big")                 # never repeats under one key
        aad = f"{C.PROTOCOL}|{self.session_id}|{self.epoch}|{seq}|{direction}".encode()
        return nonce, aad

    def seal(self, obj) -> dict:
        direction = "c2s" if self.role == "client" else "s2c"
        self.send_seq += 1
        nonce, aad = self._nonce_aad(direction, self.send_seq)
        ct, tag = gcm_encrypt(self.key, nonce, json.dumps(obj).encode(), aad)
        return {"type": "record", "epoch": self.epoch, "seq": self.send_seq,
                "nonce": nonce.hex(), "ct": ct.hex(), "tag": tag.hex()}

    def open(self, rec) -> dict:
        direction = "s2c" if self.role == "client" else "c2s"
        if rec.get("type") != "record":
            raise ProtocolError("expected an encrypted record")
        if rec["epoch"] != self.epoch:
            raise ProtocolError(f"record uses key epoch {rec['epoch']}, current is {self.epoch} (old key destroyed)")
        if rec["seq"] != self.recv_seq + 1:
            raise ProtocolError(f"sequence {rec['seq']} out of order (replay?)")
        nonce, aad = self._nonce_aad(direction, rec["seq"])
        pt = gcm_decrypt(self.key, nonce, bytes.fromhex(rec["ct"]), bytes.fromhex(rec["tag"]), aad)
        self.recv_seq = rec["seq"]
        return json.loads(pt)


# ---------- handshake: client side ----------
def client_handshake(sock, epoch, trusted_root, verify=True, log=print):
    nonce_c = secrets.token_hex(16)
    send_json(sock, {"type": "client_hello", "client_id": C.CLIENT_ID, "nonce_c": nonce_c, "epoch": epoch})
    sh = recv_json(sock)
    if sh.get("type") == "error":
        raise HandshakeError(sh["reason"])
    ts = transcript(C.CLIENT_ID, nonce_c, sh["nonce_s"], sh["dh_pub"], epoch)

    if verify:
        try:
            server_pub = verify_cert(sh["cert"], trusted_root, C.SERVER_NAME, "server")
        except CertificateError as e:
            raise HandshakeError(f"server certificate rejected: {e}")
        log(f"Server certificate OK (issued by '{trusted_root['subject']}', "
            f"key {rsa.fingerprint(server_pub)})")
        if not rsa.verify(server_pub, ts, bytes.fromhex(sh["sig"])):
            raise HandshakeError("server's signature on its DH key is INVALID - possible MITM, aborting")
        log("Server's RSA signature on its DH public key: VALID")
    else:
        log("!! WARNING: certificate/signature checks DISABLED (unauthenticated DH) !!")

    b = dh.generate_private()
    B = format(dh.public_from_private(b), "x")
    secret = dh.shared_secret(int(sh["dh_pub"], 16), b)
    del b                                                      # ephemeral: forget private exponent
    send_json(sock, {"type": "client_kex", "dh_pub": B})
    ch = derive_channel(secret, nonce_c, sh["nonce_s"], ts, B, epoch, "client")
    del secret
    return ch


# ---------- handshake: server side ----------
def server_handshake(sock, hello, epoch, server_priv, server_cert):
    if hello.get("type") != "client_hello":
        raise ProtocolError("expected client_hello")
    nonce_s = secrets.token_hex(16)
    a = dh.generate_private()
    A = format(dh.public_from_private(a), "x")
    ts = transcript(hello["client_id"], hello["nonce_c"], nonce_s, A, epoch)
    sig = rsa.sign(server_priv, ts)                            # server signs its DH public key
    send_json(sock, {"type": "server_hello", "nonce_s": nonce_s, "dh_pub": A,
                     "cert": server_cert, "sig": sig.hex(), "epoch": epoch})
    kex = recv_json(sock)
    if kex.get("type") != "client_kex":
        raise ProtocolError("expected client_kex")
    secret = dh.shared_secret(int(kex["dh_pub"], 16), a)
    del a
    ch = derive_channel(secret, hello["nonce_c"], nonce_s, ts, kex["dh_pub"], epoch, "server")
    del secret
    return ch


def load_private(path):
    from pki import load
    return key_from_json(load(path))
