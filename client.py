import socket
import sys
from common import HOST, PORT, des_encrypt, recv_msg, send_msg, blocks_hex
DEFAULT_MESSAGE = "TXN#10482|FROM:ACC-4471|TO:ACC-9925|AMT:2500.00 EGP"

def main():
    message = sys.argv[1] if len(sys.argv) > 1 else DEFAULT_MESSAGE
    plaintext = message.encode()
    ciphertext = des_encrypt(plaintext)
    print(f"[CLIENT] Plaintext : {message}")
    print(f"[CLIENT] Ciphertext ({len(ciphertext)} bytes, {len(ciphertext)//8} blocks):")
    print(f"         {blocks_hex(ciphertext)}")
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.connect((HOST, PORT))
        print(f"[CLIENT] Connected to {HOST}:{PORT}")
        send_msg(sock, ciphertext)
        print("[CLIENT] Ciphertext sent.")
        reply = recv_msg(sock)
        print(f"[CLIENT] Server replied: {reply.decode()}")
if __name__ == "__main__":
    main()
