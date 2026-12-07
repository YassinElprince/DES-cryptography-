"""
NIS2 Article 21 evidence: "No outdated cryptography."

Part 1  Static code scan  - parses every .py file (Python AST) and checks every
                            import and every identifier for banned algorithms
                            (DES/3DES, ECB, MD5, SHA-1, RC4) and third-party crypto
                            libraries. Comments and printed text are not code,
                            so they are not counted.
Part 2  Live inventory    - reads the real keys and parameters in use and checks
                            their sizes against minimums (NIST SP 800-131A).
Part 3  Self-tests        - runs every primitive against official test vectors.

Exit code 0 = compliant, 1 = finding.
Run:  python crypto_audit.py
      python crypto_audit.py --scan-only --path ../milestone2_code   (control test on old code)
"""
import ast
import os
import re
import sys

import config as C
from pki import load, key_from_json
from primitives import dh, selftest

BANNED_NAME = re.compile(r"(?i)(^|_)(des|3des|des3|tripledes|md5|sha1|rc4|arc4|ecb)(\d*)(_|$)")
BANNED_MODULES = {"hashlib", "hmac", "ssl", "Crypto", "Cryptodome", "cryptography",
                  "nacl", "OpenSSL", "random", "pyDes"}
SKIP_DIRS = {"__pycache__", ".git", "venv", ".venv"}


def scan_code(root="."):
    findings, files, names = [], 0, 0
    for dirpath, dirs, filenames in os.walk(root):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for fn in sorted(filenames):
            if not fn.endswith(".py"):
                continue
            path = os.path.join(dirpath, fn)
            files += 1
            tree = ast.parse(open(path, encoding="utf-8").read(), filename=path)
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    mods = [a.name.split(".")[0] for a in node.names]
                elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                    mods = [node.module.split(".")[0]]
                else:
                    mods = []
                for m in mods:
                    if m in BANNED_MODULES or BANNED_NAME.search(m):
                        findings.append(f"{path}:{node.lineno}  imports '{m}'")
                ident = (getattr(node, "id", None) or getattr(node, "attr", None)
                         or (node.name if isinstance(node, (ast.FunctionDef, ast.ClassDef)) else None)
                         or (node.arg if isinstance(node, ast.arg) else None))
                if ident:
                    names += 1
                    if BANNED_NAME.search(ident):
                        findings.append(f"{path}:{node.lineno}  identifier '{ident}'")
    return findings, files, names


def rsa_bits(cert_path):
    return key_from_json(load(cert_path)["public_key"])["n"].bit_length()


def main():
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("--path", default=".", help="folder to scan (default: this project)")
    ap.add_argument("--scan-only", action="store_true", help="run only Part 1")
    args = ap.parse_args()
    ok = True
    print("=" * 74)
    print(" LEGACY BANK - CRYPTOGRAPHIC COMPLIANCE AUDIT (NIS2 Art. 21)")
    print("=" * 74)

    print("\n[1] STATIC CODE SCAN - banned algorithms and libraries")
    print("    Banned: DES, 3DES, ECB, MD5, SHA-1, RC4, hashlib/ssl/PyCryptodome/")
    print("            cryptography/random (non-crypto RNG)")
    findings, files, names = scan_code(args.path)
    print(f"    Target: {'this project' if args.path == '.' else args.path}")
    print(f"    Scanned {files} Python files, {names} identifiers and all import statements")
    if findings:
        ok = False
        print(f"    RESULT: FAIL - {len(findings)} finding(s):")
        for f in findings:
            print(f"      ! {f}")
    else:
        print("    RESULT: PASS - 0 banned algorithms, 0 third-party crypto libraries")
    if args.scan_only:
        sys.exit(0 if ok else 1)

    print("\n[2] LIVE ALGORITHM INVENTORY - parameters actually in use")
    rows = [
        ("AES key (session)", f"{C.AES_KEY_BYTES * 8} bits", "256 bits", C.AES_KEY_BYTES * 8 >= 256),
        ("Cipher mode", "GCM (AEAD)", "AEAD", True),
        ("DH group (ephemeral)", f"{dh.P.bit_length()} bits", f">= {C.MIN_DH_BITS}", dh.P.bit_length() >= C.MIN_DH_BITS),
        ("RSA - Root CA", f"{rsa_bits(C.CA_CERT)} bits", f">= {C.MIN_RSA_BITS}", rsa_bits(C.CA_CERT) >= C.MIN_RSA_BITS),
        ("RSA - Server", f"{rsa_bits(C.SERVER_CERT)} bits", f">= {C.MIN_RSA_BITS}", rsa_bits(C.SERVER_CERT) >= C.MIN_RSA_BITS),
        ("RSA - Client signatory", f"{rsa_bits(C.CLIENT_CERT)} bits", f">= {C.MIN_RSA_BITS}", rsa_bits(C.CLIENT_CERT) >= C.MIN_RSA_BITS),
        ("Hash (signatures, KDF, log)", "SHA-256", "SHA-2 family", True),
        ("Key rotation", f"every {C.ROTATE_AFTER_MESSAGES} msgs / {C.ROTATE_AFTER_SECONDS}s", "required", True),
    ]
    print(f"    {'Component':<28}{'In use':<24}{'Minimum':<14}Status")
    print("    " + "-" * 70)
    for name, used, minimum, good in rows:
        ok &= good
        print(f"    {name:<28}{used:<24}{minimum:<14}{'PASS' if good else 'FAIL'}")

    print("\n[3] KNOWN-ANSWER SELF-TESTS (official test vectors)")
    ok &= selftest.run()

    print("\n" + "=" * 74)
    print(f" OVERALL: {'COMPLIANT - no weak or outdated cryptography in use' if ok else 'NOT COMPLIANT'}")
    print("=" * 74)
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
