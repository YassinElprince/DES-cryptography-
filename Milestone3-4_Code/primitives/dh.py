"""
Ephemeral Diffie-Hellman (DHE) over the 2048-bit MODP group 14 (RFC 3526).
A fresh private exponent is generated for every session and then deleted,
which gives Perfect Forward Secrecy.
"""
import secrets

P = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74"
    "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437"
    "4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05"
    "98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB"
    "9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718"
    "3995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF", 16)
G = 2
BYTES = 256  # 2048 bits


def generate_private() -> int:
    """Random private exponent a, with 2 <= a <= p-2 (fresh every session)."""
    return secrets.randbelow(P - 3) + 2


def public_from_private(a: int) -> int:
    return pow(G, a, P)                     # A = g^a mod p


def check_public(y: int) -> None:
    """Reject trivial values (0, 1, p-1, >= p) that would force a known secret."""
    if not 2 <= y <= P - 2:
        raise ValueError("Invalid DH public value")


def shared_secret(their_public: int, my_private: int) -> bytes:
    check_public(their_public)
    return pow(their_public, my_private, P).to_bytes(BYTES, "big")   # s = B^a mod p
