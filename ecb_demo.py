from common import des_encrypt, blocks_hex
BLOCK = b"PAY:1000"            # exactly 8 bytes = one DES block
plaintext = BLOCK + BLOCK + b"PAY:2000"
ct = des_encrypt(plaintext)
blocks = [ct[i:i + 8] for i in range(0, len(ct), 8)]
print("=== ECB Pattern Demonstration (DES, same key) ===")
print(f"Plaintext blocks : {' | '.join(plaintext[i:i+8].decode() for i in range(0, len(plaintext), 8))}")
print(f"Plaintext (hex)  : {blocks_hex(plaintext)}")
print(f"Ciphertext (hex) : {blocks_hex(ct)}")
print()
for i, b in enumerate(blocks, 1):
    label = "(padding)" if i == 4 else ""
    print(f"  C{i} = {b.hex().upper()} {label}")
print()
print(f"C1 == C2 ? {blocks[0] == blocks[1]}   <- identical plaintext gives identical ciphertext")
print(f"C1 == C3 ? {blocks[0] == blocks[2]}  <- different plaintext gives different ciphertext")
