"""
A minimal PKI built on our own RSA:
  - certificates are JSON documents signed by the CA's private key
  - verification checks issuer, CA signature, validity dates, subject and role
"""
import json
import os
from datetime import date, timedelta

from primitives import rsa


def canonical(obj) -> bytes:
    """Same bytes every time for the same data (needed before signing)."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def key_to_json(k: dict) -> dict:
    return {name: format(v, "x") for name, v in k.items()}


def key_from_json(d: dict) -> dict:
    return {name: int(v, 16) for name, v in d.items()}


def save(path, obj):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        json.dump(obj, f, indent=2)


def load(path):
    with open(path) as f:
        return json.load(f)


def make_cert(subject, role, public_key, issuer, issuer_private, serial, days=365):
    tbs = {
        "version": 1,
        "serial": serial,
        "subject": subject,
        "role": role,
        "issuer": issuer,
        "not_before": date.today().isoformat(),
        "not_after": (date.today() + timedelta(days=days)).isoformat(),
        "public_key": key_to_json(public_key),
        "signature_algorithm": "RSA-SHA256-PKCS1v15",
    }
    return dict(tbs, signature=rsa.sign(issuer_private, canonical(tbs)).hex())


class CertificateError(Exception):
    pass


def verify_cert(cert: dict, trusted_root: dict, expected_subject: str, expected_role: str) -> dict:
    """Return the certificate's public key if every check passes, else raise."""
    tbs = {k: v for k, v in cert.items() if k != "signature"}
    root_pub = key_from_json(trusted_root["public_key"])
    if cert.get("issuer") != trusted_root["subject"]:
        raise CertificateError(f"issuer '{cert.get('issuer')}' is not the trusted CA")
    if not rsa.verify(root_pub, canonical(tbs), bytes.fromhex(cert.get("signature", ""))):
        raise CertificateError("CA signature on certificate is INVALID")
    today = date.today().isoformat()
    if not cert["not_before"] <= today <= cert["not_after"]:
        raise CertificateError("certificate is expired or not yet valid")
    if cert["subject"] != expected_subject or cert["role"] != expected_role:
        raise CertificateError(f"certificate is for '{cert['subject']}', expected '{expected_subject}'")
    return key_from_json(cert["public_key"])
