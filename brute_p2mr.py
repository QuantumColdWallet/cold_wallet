#!/usr/bin/env python3
"""
Ingeniería inversa de la fórmula P2MR de BTQ Core.

No necesita el nodo: extrae el merkle_root directamente de la dirección bech32m
y busca qué combinación de (tag, leaf_version, opcode, compact_size, push)
produce ese hash a partir de la pubkey ML-DSA-44.
"""
import hashlib
import sys

# ─── Constantes Bech32m ───
CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"

def bech32_polymod(values):
    GEN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3]
    chk = 1
    for v in values:
        b = chk >> 25
        chk = (chk & 0x1ffffff) << 5 ^ v
        for i in range(5):
            chk ^= GEN[i] if ((b >> i) & 1) else 0
    return chk

def bech32_decode(s):
    """Devuelve (hrp, witness_version, witness_program_bytes)."""
    s = s.lower().strip()
    pos = s.rfind('1')
    if pos < 1 or pos + 7 > len(s):
        raise ValueError("bech32 inválido: falta separador")
    hrp = s[:pos]
    data = [CHARSET.find(c) for c in s[pos+1:]]
    if -1 in data:
        raise ValueError("bech32 inválido: charset")
    # checksum bech32m = 0x2bc830a3
    if bech32_polymod([ord(c) >> 5 for c in hrp] + [0]
                      + [ord(c) & 0x1f for c in hrp] + data) != 0x2bc830a3:
        raise ValueError("checksum bech32m inválido (¿es una dirección bech32m?)")
    data = data[:-6]  # strip checksum
    version = data[0]
    # 5-bit → 8-bit
    acc = 0
    bits = 0
    program = []
    for v in data[1:]:
        acc = (acc << 5) | v
        bits += 5
        if bits >= 8:
            bits -= 8
            program.append((acc >> bits) & 0xff)
    return hrp, version, bytes(program)

def tagged_hash(tag: bytes, data: bytes) -> bytes:
    t = hashlib.sha256(tag).digest()
    h = hashlib.sha256()
    h.update(t); h.update(t); h.update(data)
    return h.digest()

def cs(n: int) -> bytes:
    if n < 0xfd: return bytes([n])
    if n <= 0xffff: return b'\xfd' + n.to_bytes(2, 'little')
    if n <= 0xffffffff: return b'\xfe' + n.to_bytes(4, 'little')
    return b'\xff' + n.to_bytes(8, 'little')

def make_script_p2(data: bytes, opcode: int) -> bytes:
    """PUSHDATA2: 0x4d + len_LE_2bytes + data + opcode."""
    n = len(data)
    return b'\x4d' + n.to_bytes(2, 'little') + data + bytes([opcode])

def make_script_p4(data: bytes, opcode: int) -> bytes:
    """PUSHDATA4: 0x4e + len_LE_4bytes + data + opcode."""
    n = len(data)
    return b'\x4e' + n.to_bytes(4, 'little') + data + bytes([opcode])

# ─────────────────────────────────────────────────────────────────
# ENTRADA: dirección bech32m del nodo + pubkey ML-DSA-44 (hex)
# ─────────────────────────────────────────────────────────────────
NODE_ADDRESS = "tbtq1zpkxu0c0u8qz53rq7kewfjea5f8kqwc07pr5sw32h7uew5vdtyf9qyh2nze"

# Lee el pubkey desde un archivo (o pégalo aquí manualmente)
PUBKEY_FILE = "/tmp/receive-wifs.txt"  # ajusta si es necesario
try:
    with open(PUBKEY_FILE) as f:
        content = f.read()
    # Busca la línea "[DEBUG] pubkey ML-DSA-44 (1,312 B): <hex>"
    pubkey_hex = None
    for line in content.splitlines():
        if "pubkey ML-DSA-44" in line and ":" in line:
            pubkey_hex = line.split(":", 1)[1].strip().split()[-1]
            break
    if not pubkey_hex:
        raise ValueError("No se encontró 'pubkey ML-DSA-44' en el archivo")
except FileNotFoundError:
    print(f"⚠️  No existe {PUBKEY_FILE}.")
    print("   Genera el pubkey con:")
    print("     ./target/release/qwallet-testnet receive \\")
    print("       --network bitcoin-quantum-testnet \\")
    print("       --wallet ./wallets/qw-fresh-XXXXX | tee /tmp/receive-wifs.txt")
    sys.exit(1)

pubkey = bytes.fromhex(pubkey_hex)
print(f"pubkey length: {len(pubkey)} bytes")

# ─────────────────────────────────────────────────────────────────
# Extraer merkle_root de la dirección bech32m
# ─────────────────────────────────────────────────────────────────
hrp, ver, merkle_root = bech32_decode(NODE_ADDRESS)
print(f"HRP: {hrp}")
print(f"witness_version: {ver}")
print(f"merkle_root: {merkle_root.hex()}")
print()

if ver != 2 or len(merkle_root) != 32:
    print("⚠️  La dirección no es P2MR (witness v2 con 32 bytes)")
    sys.exit(1)

# ─────────────────────────────────────────────────────────────────
# Brute-force de la fórmula
# ─────────────────────────────────────────────────────────────────
tags = [b"TapLeaf", b"P2MRLeaf"]
leaf_versions = [0xc0, 0xc1, 0xc2, 0xc3]
opcodes = list(range(0xba, 0xc4))  # OP_CHECKSIGDILITHIUM y vecinos
compact_modes = [True, False]
script_builders = [("PUSHDATA2", make_script_p2), ("PUSHDATA4", make_script_p4)]

matches = []
total = 0
for tag in tags:
    for lv in leaf_versions:
        for op in opcodes:
            for builder_name, builder in script_builders:
                script = builder(pubkey, op)
                for with_cs in compact_modes:
                    total += 1
                    if with_cs:
                        leaf_data = bytes([lv]) + cs(len(script)) + script
                    else:
                        leaf_data = bytes([lv]) + script
                    if tagged_hash(tag, leaf_data) == merkle_root:
                        matches.append({
                            "tag": tag.decode(),
                            "leaf_version": lv,
                            "opcode": op,
                            "push": builder_name,
                            "compact_size": with_cs,
                            "script_len": len(script),
                        })

print(f"Combinaciones probadas: {total}")
print()
if matches:
    print(f"✅ {len(matches)} COINCIDENCIA(S):")
    for m in matches:
        print(f"   tag           = {m['tag']!r}")
        print(f"   leaf_version  = 0x{m['leaf_version']:02x}")
        print(f"   opcode        = 0x{m['opcode']:02x}")
        print(f"   push          = {m['push']}")
        print(f"   compact_size  = {m['compact_size']}")
        print(f"   script_len    = {m['script_len']}")
        print()
else:
    print("❌ Ninguna combinación coincide.")
    print()
    print("Posibles causas:")
    print("  1. La pubkey del archivo no es la misma que la del WIF importado.")
    print("     → Verifica que el WIF que importaste corresponde a esta wallet.")
    print("  2. El opcode no está en el rango 0xba..0xc3.")
    print("     → Busca el valor exacto en btq-core/src/script/script.h")
    print("  3. La fórmula no es tagged_hash simple (¿hash anidado?).")
    print("  4. El push opcode es diferente (¿direct push para <76 bytes? no aplica aquí).")
