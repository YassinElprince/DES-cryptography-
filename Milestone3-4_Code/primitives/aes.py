"""
AES-256 block cipher implemented from scratch (FIPS 197).
GCM only needs the forward (encrypt) direction, so that is all we implement.
The S-box is computed from its definition (GF(2^8) inverse + affine transform).
"""


def _xtime(a):
    a <<= 1
    return (a ^ 0x11B) & 0xFF if a & 0x100 else a


def _gmul(a, b):
    r = 0
    while b:
        if b & 1:
            r ^= a
        a = _xtime(a)
        b >>= 1
    return r


def _build_sbox():
    sbox = [0] * 256
    for x in range(256):
        inv = 0 if x == 0 else next(y for y in range(1, 256) if _gmul(x, y) == 1)
        s = inv
        for shift in range(1, 5):
            s ^= ((inv << shift) | (inv >> (8 - shift))) & 0xFF
        sbox[x] = s ^ 0x63
    return sbox


SBOX = _build_sbox()
NR = 14  # AES-256 uses 14 rounds


def expand_key(key: bytes):
    if len(key) != 32:
        raise ValueError("AES-256 needs a 32-byte (256-bit) key")
    w = [list(key[4 * i:4 * i + 4]) for i in range(8)]
    rcon = 1
    for i in range(8, 4 * (NR + 1)):
        t = w[i - 1][:]
        if i % 8 == 0:
            t = t[1:] + t[:1]                       # RotWord
            t = [SBOX[b] for b in t]                # SubWord
            t[0] ^= rcon
            rcon = _xtime(rcon)
        elif i % 8 == 4:
            t = [SBOX[b] for b in t]
        w.append([a ^ b for a, b in zip(w[i - 8], t)])
    return [sum(w[4 * r:4 * r + 4], []) for r in range(NR + 1)]


def _mix_columns(s):
    out = []
    for c in range(4):
        a = s[4 * c:4 * c + 4]
        out += [
            _xtime(a[0]) ^ (_xtime(a[1]) ^ a[1]) ^ a[2] ^ a[3],
            a[0] ^ _xtime(a[1]) ^ (_xtime(a[2]) ^ a[2]) ^ a[3],
            a[0] ^ a[1] ^ _xtime(a[2]) ^ (_xtime(a[3]) ^ a[3]),
            (_xtime(a[0]) ^ a[0]) ^ a[1] ^ a[2] ^ _xtime(a[3]),
        ]
    return out


def _shift_rows(s):
    # state is column-major: s[4*col + row]
    return [s[4 * ((c + r) % 4) + r] for c in range(4) for r in range(4)]


def encrypt_block(round_keys, block: bytes) -> bytes:
    s = [b ^ k for b, k in zip(block, round_keys[0])]
    for rnd in range(1, NR + 1):
        s = [SBOX[b] for b in s]                    # SubBytes
        s = _shift_rows(s)                          # ShiftRows
        if rnd != NR:
            s = _mix_columns(s)                     # MixColumns (not in last round)
        s = [b ^ k for b, k in zip(s, round_keys[rnd])]  # AddRoundKey
    return bytes(s)
