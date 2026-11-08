from des import ecb_encrypt, ecb_decrypt, BLOCK_SIZE  # our own DES, no crypto libraries
HOST = "127.0.0.1"
PORT = 5000
SHARED_KEY = b"LgcyBnk1"
assert len(SHARED_KEY) == 8, "DES key must be exactly 64 bits (8 bytes)"

def des_encrypt(plaintext: bytes) -> bytes:
    """Encrypt with DES-ECB. PKCS#7 padding fills the last 64-bit block."""
    return ecb_encrypt(plaintext, SHARED_KEY)

def des_decrypt(ciphertext: bytes) -> bytes:
    """Decrypt with DES-ECB and strip PKCS#7 padding."""
    return ecb_decrypt(ciphertext, SHARED_KEY)

def send_msg(sock, data: bytes) -> None:
    """Length-prefixed send so the receiver knows where the message ends."""
    sock.sendall(len(data).to_bytes(4, "big") + data)

def recv_exact(sock, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("Connection closed early")
        buf += chunk
    return buf

def recv_msg(sock) -> bytes:
    length = int.from_bytes(recv_exact(sock, 4), "big")
    return recv_exact(sock, length)

def blocks_hex(data: bytes) -> str:
    """Show ciphertext split into 64-bit blocks for readability."""
    return " | ".join(data[i:i + 8].hex().upper() for i in range(0, len(data), 8))
