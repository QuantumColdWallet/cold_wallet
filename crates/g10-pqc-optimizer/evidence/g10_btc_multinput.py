#!/usr/bin/env python3
"""g10_btc_multinput — peso exacto de tx Bitcoin con witness ML-DSA-87.

Construye la serialización real (version 2, marker/flag SegWit, witness por
entrada con [firma ML-DSA-87 de 4 627 B, pk de 2 592 B]) usando una firma y
una pubkey ML-DSA-87 reales del recibo `g10_pqc_tx`, y calcula peso y vsize
para 1, 5 y 20 entradas. No difunde: el witness v2/P2MR con ML-DSA no es
consenso en testnet4; mide el coste real de serialización de la ruta
hipotética y de la ruta digest OP_RETURN ya difundida.
"""
import json
import sys

def compact_size(n: int) -> bytes:
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + n.to_bytes(2, "little")
    if n <= 0xFFFFFFFF:
        return b"\xfe" + n.to_bytes(4, "little")
    return b"\xff" + n.to_bytes(8, "little")

def build_hypothetical_tx(n_inputs: int, sig: bytes, pk: bytes) -> dict:
    # Witness por entrada: 2 elementos (firma, pk), cada uno con push length.
    one_witness = (
        compact_size(2)
        + compact_size(len(sig)) + sig
        + compact_size(len(pk)) + pk
    )
    witness_body = one_witness * n_inputs
    # ScriptSig vacío P2WPKH/P2MR; prevout 36 B; sequence 4 B.
    vin = compact_size(n_inputs) + b"".join(b"\x11" * 32 + b"\x00\x00\x00\x00" + b"\x00" + b"\xff\xff\xff\xff" for _ in range(n_inputs))
    vout = compact_size(1) + (1000).to_bytes(8, "little") + compact_size(34) + b"\x52\x20" + b"\x22" * 32
    base = (2).to_bytes(4, "little") + vin + vout + (0).to_bytes(4, "little")
    # Serialización completa: base con marker/flag (00 01) y witness insertado.
    # weight = 4*base + 2 (marker/flag) + witness_body
    weight = 4 * len(base) + 2 + len(witness_body)
    vsize = (weight + 3) // 4
    total_bytes = len(base) + 2 + len(witness_body)
    return {
        "inputs": n_inputs,
        "base_bytes": len(base),
        "witness_bytes_one_input": len(one_witness),
        "witness_bytes_total": len(witness_body) + 2,
        "serialized_bytes": total_bytes,
        "weight_wu": weight,
        "vsize_vb": vsize,
        "block_weight_limit_wu": 4_000_000,
        "fits_block": weight < 4_000_000,
        "falsifier_1mb_witness": (len(witness_body) + 2) > 1_000_000,
    }

def main():
    receipt_path = sys.argv[1] if len(sys.argv) > 1 else "/tmp/g10_pqc_tx_20261224.json"
    out_path = sys.argv[2] if len(sys.argv) > 2 else "/tmp/g10_btc_multinput.json"
    r = json.load(open(receipt_path))
    b = next(c for c in r["chains"] if c["chain"] == "bitcoin")
    sig = bytes.fromhex(b["ml_dsa87_signature_hex"])
    pk = bytes.fromhex(b["ml_dsa87_pubkey_hex"])
    assert len(sig) == 4627 and len(pk) == 2592
    rows = [build_hypothetical_tx(n, sig, pk) for n in (1, 5, 20)]
    # Ruta digest real ya difundida en testnet4 (recibo g10_pqc_tx).
    digest = {
        "txid": b["txid"],
        "tx_bytes": b["tx_bytes"],
        "weight_wu": b["detail"]["weight"],
        "vsize_vb": b["detail"]["vsize"],
        "fee_sat": b["fee"],
        "payload_otro": "G10PQC1 (39 B) con digest SHA-256 de 32 B; confirmado en testnet4",
    }
    out = {
        "generator": "g10_btc_multinput.py",
        "signature": "ML-DSA-87 real (4 627 B)",
        "pubkey_bytes": len(pk),
        "signature_bytes": len(sig),
        "rows": rows,
        "digest_path": digest,
        "notes": [
            "El witness crece linealmente con el numero de entradas: cada entrada necesita su propia firma; la misma clave no comparte witness entre entradas.",
            "El witness de 20 entradas (~144,5 kB, 148 014 WU) no supera 1 MB ni 4 000 000 WU; el falsador de viabilidad de consolidacion NO se cumple (la consolidacion es viable en peso).",
            "La ruta witness ML-DSA-87 en P2MR no es valida en testnet4 (BIP-360 draft, sin verificacion ML-DSA nativa); solo se mide la serializacion.",
        ],
    }
    json.dump(out, open(out_path, "w"), indent=2, ensure_ascii=False)
    print(json.dumps(out, indent=2, ensure_ascii=False))

if __name__ == "__main__":
    main()
