"""
AES-256-GCM (NIST SP 800-38D) implemented from scratch.
  - Counter mode (CTR) for confidentiality: no identical-block patterns.
  - GHASH authentication tag for integrity: any change is detected.
  - AAD (associated data) is authenticated but not encrypted.
"""
from .aes import expand_key, encrypt_block
from .kdf import constant_time_equal

R = 0xE1000000000000000000000000000000  # GCM reduction polynomial


class AuthenticationError(Exception):
    pass


def _gf_mult(x: int, y: int) -> int:
    """Multiply two 128-bit numbers in GF(2^128) (GCM bit order)."""
    z, v = 0, y
    for i in range(127, -1, -1):
        if (x >> i) & 1:
            z ^= v
        v = (v >> 1) ^ R if v & 1 else v >> 1
    return z


def _ghash(h: int, aad: bytes, ct: bytes) -> int:
    def blocks(data):
        data += b"\x00" * (-len(data) % 16)
        return [int.from_bytes(data[i:i + 16], "big") for i in range(0, len(data), 16)]

    y = 0
    for b in blocks(aad) + blocks(ct):
        y = _gf_mult(y ^ b, h)
    lengths = ((len(aad) * 8) << 64) | (len(ct) * 8)
    return _gf_mult(y ^ lengths, h)


def _ctr(rk, counter: int, data: bytes) -> bytes:
    out = bytearray()
    for i in range(0, len(data), 16):
        ks = encrypt_block(rk, counter.to_bytes(16, "big"))
        out += bytes(a ^ b for a, b in zip(data[i:i + 16], ks))
        counter = (counter & ~0xFFFFFFFF) | ((counter + 1) & 0xFFFFFFFF)  # inc32
    return bytes(out)


def _setup(key: bytes, iv: bytes):
    if len(iv) != 12:
        raise ValueError("GCM nonce must be 12 bytes (96 bits)")
    rk = expand_key(key)
    h = int.from_bytes(encrypt_block(rk, b"\x00" * 16), "big")
    j0 = int.from_bytes(iv + b"\x00\x00\x00\x01", "big")
    return rk, h, j0


def gcm_encrypt(key: bytes, iv: bytes, plaintext: bytes, aad: bytes = b""):
    rk, h, j0 = _setup(key, iv)
    ct = _ctr(rk, j0 + 1, plaintext)
    s = _ghash(h, aad, ct)
    tag = bytes(a ^ b for a, b in zip(encrypt_block(rk, j0.to_bytes(16, "big")), s.to_bytes(16, "big")))
    return ct, tag


def gcm_decrypt(key: bytes, iv: bytes, ciphertext: bytes, tag: bytes, aad: bytes = b"") -> bytes:
    rk, h, j0 = _setup(key, iv)
    s = _ghash(h, aad, ciphertext)
    expected = bytes(a ^ b for a, b in zip(encrypt_block(rk, j0.to_bytes(16, "big")), s.to_bytes(16, "big")))
    if not constant_time_equal(expected, tag):
        raise AuthenticationError("GCM tag mismatch: data was modified or wrong key")
    return _ctr(rk, j0 + 1, ciphertext)  # only decrypt after the tag checks out
