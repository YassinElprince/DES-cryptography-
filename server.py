import socket
from common import HOST, PORT, SHARED_KEY, des_decrypt, recv_msg, send_msg, blocks_hex
def main():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((HOST, PORT))
        srv.listen(1)
        print(f"[SERVER] Legacy Bank mainframe listening on {HOST}:{PORT}")
        print(f"[SERVER] Pre-shared DES key (hex): {SHARED_KEY.hex().upper()}")

        conn, addr = srv.accept()
        with conn:
            print(f"[SERVER] Connection from {addr[0]}:{addr[1]}")
            ciphertext = recv_msg(conn)
            print(f"[SERVER] Received ciphertext ({len(ciphertext)} bytes):")
            print(f"         {blocks_hex(ciphertext)}")

            plaintext = des_decrypt(ciphertext)
            print(f"[SERVER] Decrypted transaction: {plaintext.decode()}")

            send_msg(conn, b"ACK")
            print("[SERVER] ACK sent. Closing connection.")

if __name__ == "__main__":
    main()
