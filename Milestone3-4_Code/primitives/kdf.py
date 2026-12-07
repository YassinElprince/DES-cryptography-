"""
HMAC-SHA256 (RFC 2104) and HKDF-SHA256 (RFC 5869), built on our own SHA-256.
HKDF turns the raw Diffie-Hellman secret into a clean 256-bit AES key.
"""
from .sha256 import sha256

BLOCK = 64  # SHA-256 block size in bytes


def hmac_sha256(key: bytes, msg: bytes) -> bytes:
    if len(key) > BLOCK:
        key = sha256(key)
    key = key.ljust(BLOCK, b"\x00")
    ipad = bytes(k ^ 0x36 for k in key)
    opad = bytes(k ^ 0x5C for k in key)
    return sha256(opad + sha256(ipad + msg))


def hkdf(ikm: bytes, salt: bytes, info: bytes, length: int) -> bytes:
    prk = hmac_sha256(salt or b"\x00" * 32, ikm)          # extract
    okm, t, i = b"", b"", 1
    while len(okm) < length:                               # expand
        t = hmac_sha256(prk, t + info + bytes([i]))
        okm += t
        i += 1
    return okm[:length]


def constant_time_equal(a: bytes, b: bytes) -> bool:
    """Compare without stopping at the first difference (avoids timing leaks)."""
    if len(a) != len(b):
        return False
    r = 0
    for x, y in zip(a, b):
        r |= x ^ y
    return r == 0
