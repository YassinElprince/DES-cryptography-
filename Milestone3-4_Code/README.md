# Legacy Bank - Milestones 3 & 4

Python 3 only. **No cryptography libraries**: AES-256, GCM, SHA-256, HMAC, HKDF, RSA and
Diffie-Hellman are written from scratch in `primitives/` and checked against official test vectors.
Only the Python standard library is used (`socket`, `json`, `secrets` for OS randomness, built-in `pow`).

Run every command from this folder.

## 1. One-time setup
    python setup_pki.py            # creates CA, server/client keys + certificates, log key

## 2. Normal use (two terminals)
    python server.py               # terminal 1
    python client.py               # terminal 2 (7 transactions, key rotated every 3)

## 3. Attack demos (server.py must be running)
    python attacks/pattern_test.py                     # GCM hides repeated blocks (vs Milestone 2)
    python attacks/forged_transaction.py               # forged / altered transactions rejected
    python attacks/mitm_proxy.py --mode replace-dh     # terminal 3, then:
        python client.py --port 5001                   #   blocked by signature check
        python client.py --port 5001 --insecure --count 2   # without PKI: attacker reads data
    python attacks/mitm_proxy.py --mode fake-cert      # then: python client.py --port 5001
    python attacks/mitm_proxy.py --mode flip           # then: python client.py --port 5001 --count 1

## 4. NIS2 evidence (Milestone 4)
    python crypto_audit.py                                         # 4.1 no outdated crypto
    python crypto_audit.py --scan-only --path ../milestone2_code   # 4.1 control test (folder with your Milestone 2 code)
    python client.py                                               # 4.2 rotation (see server window)
    python client.py --no-rotate --count 5                         # 4.2 server enforces rotation
    python verify_log.py --show 4                                  # 4.3 log intact
    python attacks/tamper_log.py   then   python verify_log.py --show 4   # 4.3 tampering detected

Restore the log after the tamper demo:  copy logs\transactions.log.backup logs\transactions.log
