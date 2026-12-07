"""
Central configuration: one place where every algorithm and limit is defined.
The crypto audit (crypto_audit.py) reads this file to build its inventory.
"""
HOST = "127.0.0.1"
PORT = 5000

PROTOCOL = "LBv3"

# Approved algorithms only (NIST SP 800-131A / ENISA)
ALGORITHMS = {
    "Bulk encryption":      "AES-256-GCM (authenticated encryption)",
    "Key exchange":         "Ephemeral Diffie-Hellman, 2048-bit MODP group 14 (RFC 3526)",
    "Key derivation":       "HKDF-SHA256 (RFC 5869)",
    "Server authentication": "RSA-2048 signature, SHA-256, PKCS#1 v1.5",
    "Transaction signing":  "RSA-2048 signature, SHA-256, PKCS#1 v1.5",
    "Certificate authority": "RSA-3072 root, SHA-256",
    "Log integrity":        "HMAC-SHA256 hash chain",
    "Randomness":           "OS CSPRNG via Python 'secrets'",
}

# Minimum sizes enforced by the audit
MIN_RSA_BITS = 2048
MIN_DH_BITS = 2048
AES_KEY_BYTES = 32  # 256 bits

# Key rotation (NIS2: keys must not live forever)
ROTATE_AFTER_MESSAGES = 3      # client re-keys after this many transactions...
ROTATE_AFTER_SECONDS = 300     # ...or after this many seconds, whichever comes first
SERVER_MAX_MESSAGES_PER_KEY = 3  # server refuses to use a key beyond this

SERVER_NAME = "Legacy Bank Mainframe"
CA_NAME = "Legacy Bank Root CA"
CLIENT_ID = "mobile-app-01"

# File locations
CA_KEY = "pki/ca/ca_private_key.json"            # kept offline in real life
CA_CERT = "pki/ca/ca_root_cert.json"
SERVER_KEY = "pki/server/server_private_key.json"
SERVER_CERT = "pki/server/server_cert.json"
SERVER_TRUSTSTORE = "pki/server/truststore"      # client public keys/certs
LOG_KEY = "pki/server/log_hmac_key.bin"
CLIENT_KEY = "pki/client/client_private_key.json"
CLIENT_CERT = "pki/client/client_cert.json"
CLIENT_TRUSTED_ROOT = "pki/client/trusted_root/ca_root_cert.json"  # pre-trusted CA root

TRANSACTION_LOG = "logs/transactions.log"
