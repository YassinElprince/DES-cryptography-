"""
Known-answer tests (KATs): run each primitive on official test vectors
and compare with the published answers. If any fails, the system must not start.
"""
from .sha256 import sha256
from .kdf import hmac_sha256, hkdf
from .aes import expand_key, encrypt_block
from .gcm import gcm_encrypt, gcm_decrypt, AuthenticationError
from . import rsa, dh

H = bytes.fromhex


def _gcm_tamper_detected():
    key, iv = bytes(32), bytes(12)
    ct, tag = gcm_encrypt(key, iv, b"transfer 100 EGP", b"hdr")
    bad = bytes([ct[0] ^ 1]) + ct[1:]
    try:
        gcm_decrypt(key, iv, bad, tag, b"hdr")
        return False
    except AuthenticationError:
        return True


def _rsa_roundtrip():
    pub, priv = rsa.generate_keypair(1024)
    sig = rsa.sign(priv, b"test")
    return rsa.verify(pub, b"test", sig) and not rsa.verify(pub, b"tesT", sig)


TESTS = [
    ("SHA-256 'abc'  (FIPS 180-4)",
     lambda: sha256(b"abc").hex() == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
    ("SHA-256 ''     (FIPS 180-4)",
     lambda: sha256(b"").hex() == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
    ("HMAC-SHA256    (RFC 4231 #2)",
     lambda: hmac_sha256(b"Jefe", b"what do ya want for nothing?").hex()
     == "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"),
    ("HKDF-SHA256    (RFC 5869 #1)",
     lambda: hkdf(H("0b" * 22), H("000102030405060708090a0b0c"), H("f0f1f2f3f4f5f6f7f8f9"), 42).hex()
     == "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"),
    ("AES-256 block  (FIPS 197 C.3)",
     lambda: encrypt_block(expand_key(bytes(range(32))), H("00112233445566778899aabbccddeeff")).hex()
     == "8ea2b7ca516745bfeafc49904b496089"),
    ("AES-256-GCM    (GCM spec #14)",
     lambda: [x.hex() for x in gcm_encrypt(bytes(32), bytes(12), bytes(16))]
     == ["cea7403d4d606b6e074ec5d3baf39d18", "d0d1c8a799996bf0265b98b5d48ab919"]),
    ("AES-256-GCM+AAD(GCM spec #16)",
     lambda: gcm_encrypt(H("feffe9928665731c6d6a8f9467308308" * 2), H("cafebabefacedbaddecaf888"),
                         H("d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
                           "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39"),
                         H("feedfacedeadbeeffeedfacedeadbeefabaddad2"))[1].hex()
     == "76fc6ece0f4e1768cddf8853bb2d551b"),
    ("GCM tamper is detected", _gcm_tamper_detected),
    ("RSA sign/verify round trip", _rsa_roundtrip),
    ("DH group 14 is a safe prime",
     lambda: rsa.is_probable_prime(dh.P, 8) and rsa.is_probable_prime((dh.P - 1) // 2, 8)),
]


def run(verbose=True) -> bool:
    ok_all = True
    for name, fn in TESTS:
        try:
            ok = bool(fn())
        except Exception:
            ok = False
        ok_all &= ok
        if verbose:
            print(f"  [{'PASS' if ok else 'FAIL'}] {name}")
    return ok_all


if __name__ == "__main__":
    import sys
    sys.exit(0 if run() else 1)
