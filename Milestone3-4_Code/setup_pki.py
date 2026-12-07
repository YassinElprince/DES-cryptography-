"""
Run once: creates the bank's PKI.
  1. Root CA key pair (RSA-3072) + self-signed root certificate
  2. Server key pair (RSA-2048) + certificate signed by the CA
  3. Client key pair (RSA-2048) + certificate signed by the CA
  4. Installs the CA root into the client's trusted-root folder (pre-trusted)
  5. Installs the client's certificate into the server's truststore
  6. Creates the secret HMAC key for the integrity log

Run:  python setup_pki.py
"""
import os
import secrets

import config as C
from pki import make_cert, save, key_to_json
from primitives import rsa


def main():
    print("[PKI] Generating Root CA key pair (RSA-3072)...")
    ca_pub, ca_priv = rsa.generate_keypair(3072)
    ca_cert = make_cert(C.CA_NAME, "ca", ca_pub, C.CA_NAME, ca_priv, serial=1, days=3650)
    save(C.CA_KEY, key_to_json(ca_priv))
    save(C.CA_CERT, ca_cert)
    print(f"      CA fingerprint: {rsa.fingerprint(ca_pub)}")

    print("[PKI] Generating server key pair (RSA-2048) and certificate...")
    srv_pub, srv_priv = rsa.generate_keypair(2048)
    save(C.SERVER_KEY, key_to_json(srv_priv))
    save(C.SERVER_CERT, make_cert(C.SERVER_NAME, "server", srv_pub, C.CA_NAME, ca_priv, serial=2))
    print(f"      Server key fingerprint: {rsa.fingerprint(srv_pub)}")

    print("[PKI] Generating client key pair (RSA-2048) and certificate...")
    cli_pub, cli_priv = rsa.generate_keypair(2048)
    cli_cert = make_cert(C.CLIENT_ID, "client", cli_pub, C.CA_NAME, ca_priv, serial=3)
    save(C.CLIENT_KEY, key_to_json(cli_priv))
    save(C.CLIENT_CERT, cli_cert)
    print(f"      Client key fingerprint: {rsa.fingerprint(cli_pub)}")

    save(C.CLIENT_TRUSTED_ROOT, ca_cert)
    save(os.path.join(C.SERVER_TRUSTSTORE, C.CLIENT_ID + ".json"), cli_cert)
    print("[PKI] CA root installed in client's trusted-root store")
    print("[PKI] Client certificate installed in server's truststore")

    os.makedirs(os.path.dirname(C.LOG_KEY), exist_ok=True)
    with open(C.LOG_KEY, "wb") as f:
        f.write(secrets.token_bytes(32))
    print("[PKI] Integrity-log HMAC key created (256-bit)")
    print("[PKI] Done.")


if __name__ == "__main__":
    main()
