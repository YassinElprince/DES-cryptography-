"""
RSA digital signatures implemented from scratch.
  - Key generation with Miller-Rabin primality testing.
  - Signatures use SHA-256 + PKCS#1 v1.5 encoding (RFC 8017, EMSA-PKCS1-v1_5).
Only Python's built-in pow() is used for modular arithmetic; no crypto libraries.
"""
import secrets
from .sha256 import sha256

# DER prefix that says "this is a SHA-256 hash" (RFC 8017, section 9.2)
SHA256_DIGESTINFO = bytes.fromhex("3031300d060960864801650304020105000420")
SMALL_PRIMES = [p for p in range(3, 2000) if all(p % d for d in range(2, int(p ** 0.5) + 1))]


def is_probable_prime(n: int, rounds: int = 40) -> bool:
    if n < 2:
        return False
    for p in SMALL_PRIMES:
        if n % p == 0:
            return n == p
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def _random_prime(bits: int) -> int:
    while True:
        c = secrets.randbits(bits) | (1 << (bits - 1)) | (1 << (bits - 2)) | 1
        if is_probable_prime(c):
            return c


def generate_keypair(bits: int = 2048, e: int = 65537):
    """Returns (public, private) as dicts: public = {n, e}, private = {n, d}."""
    while True:
        p, q = _random_prime(bits // 2), _random_prime(bits // 2)
        if p == q:
            continue
        n, phi = p * q, (p - 1) * (q - 1)
        if n.bit_length() != bits or phi % e == 0:
            continue
        d = pow(e, -1, phi)  # modular inverse
        return {"n": n, "e": e}, {"n": n, "d": d}


def _encode(message: bytes, k: int) -> int:
    t = SHA256_DIGESTINFO + sha256(message)
    em = b"\x00\x01" + b"\xff" * (k - len(t) - 3) + b"\x00" + t
    return int.from_bytes(em, "big")


def sign(private: dict, message: bytes) -> bytes:
    k = (private["n"].bit_length() + 7) // 8
    s = pow(_encode(message, k), private["d"], private["n"])   # s = m^d mod n
    return s.to_bytes(k, "big")


def verify(public: dict, message: bytes, signature: bytes) -> bool:
    n, e = public["n"], public["e"]
    k = (n.bit_length() + 7) // 8
    s = int.from_bytes(signature, "big")
    if len(signature) != k or s >= n:
        return False
    return pow(s, e, n) == _encode(message, k)                 # s^e mod n == encoded hash ?


def fingerprint(public: dict) -> str:
    """Short ID for a public key: first 8 bytes of SHA-256(n || e)."""
    k = (public["n"].bit_length() + 7) // 8
    return sha256(public["n"].to_bytes(k, "big") + public["e"].to_bytes(4, "big"))[:8].hex().upper()
