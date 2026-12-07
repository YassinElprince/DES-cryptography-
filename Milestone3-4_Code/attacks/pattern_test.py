"""
DEMO: the Milestone 2 pattern leak is gone.
Same test as Milestone 2 Appendix B (repeated blocks), now with AES-256-GCM.

Run (from the project folder):  python attacks/pattern_test.py
"""
import os
import secrets
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from primitives.gcm import gcm_encrypt, gcm_decrypt, AuthenticationError  # noqa: E402

BLOCK = b"PAY:1000 EGP ACC"          # exactly 16 bytes = one AES block
msg = BLOCK + BLOCK + b"PAY:2000 EGP ACC"
key = secrets.token_bytes(32)


def blocks(b):
    return [b[i:i + 16].hex().upper() for i in range(0, len(b), 16)]


print("=== Pattern test: AES-256-GCM vs Milestone 2 ===")
print("Milestone 2 (DES, ECB mode): C1 = DA73830350408A7B, C2 = DA73830350408A7B  -> SAME (leak)")
print(f"Plaintext blocks : {BLOCK.decode()} | {BLOCK.decode()} | PAY:2000 EGP ACC")

n1 = secrets.token_bytes(12)
ct1, tag1 = gcm_encrypt(key, n1, msg, b"hdr")
b = blocks(ct1)
print(f"\nMessage 1 (nonce {n1.hex()}):")
for i, x in enumerate(b, 1):
    print(f"  C{i} = {x}")
print(f"  C1 == C2 ? {b[0] == b[1]}   <- identical plaintext blocks no longer match")

n2 = secrets.token_bytes(12)
ct2, _ = gcm_encrypt(key, n2, msg, b"hdr")
print(f"\nSame message again (new nonce {n2.hex()}):")
print(f"  C1 = {blocks(ct2)[0]}")
print(f"  Same as message 1 ? {ct1 == ct2}   <- repeating a transaction is not visible either")

bad = bytes([ct1[0] ^ 1]) + ct1[1:]
try:
    gcm_decrypt(key, n1, bad, tag1, b"hdr")
    print("\nTampered ciphertext accepted?!")
except AuthenticationError as e:
    print(f"\nFlip 1 bit of the ciphertext -> decrypt REJECTED: {e}")
