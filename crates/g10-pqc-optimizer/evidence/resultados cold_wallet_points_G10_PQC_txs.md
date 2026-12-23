# Resultados — Transacciones híbridas ML-DSA-87 en BTC / ETH / SOL (G10)

Fecha: 2026-12-23 (ronda tras `resultados cold_wallet_points_G10_testnets.md`)
Repo: `/home/aethel117/cold_wallet_points`
Código nuevo: `crates/g10-pqc-optimizer/src/attest.rs` y
`crates/g10-pqc-optimizer/src/bin/g10_pqc_tx.rs`
Evidencia: `evidencia G10 PQC txs.json` (recibo con pubkey, firma ML-DSA-87 de
4 627 B, mensaje canónico, payload, tx raw y txid por cadena).
Commit local: `f2d55b5` + `608a7e0` en `main` (push sigue bloqueado: el remoto
`QuantumColdWallet/cold_wallet_points` no existe). Las tres tx quedaron
confirmadas: BTC bloque 167 827, ETH bloque 12 393 885 y SOL slot 536 087 743.

## 1. Objetivo y restricción cumplida

Pedido: *todas* las cadenas (Bitcoin, Ethereum, Solana) deben emitir
transacciones en ML-DSA-87 **sin cambiar el código original de BTC, ETH y SOL**
y con **fee menor**.

- `git status --short src/` → **0 cambios**. No se editó ningún archivo del
  código original de BTC/ETH/SOL (ni del resto de `src/`).
- El emisor usa el crate `quantum-wallet` como **dependencia de librería**
  (path dependency, sin tocar `Cargo.toml` ni fuentes del core): reutiliza
  `dilithium::DilithiumKeyPair` (ML-DSA-87), `generate_master_keys`,
  `QuantumKeys::classical_for`, `address::{bitcoin,ethereum,solana}`,
  `chains::bitcoin::BitcoinTx` (`sign_p2wpkh`), `chains::ethereum::EthereumTx`
  (campo `data` ya público + `sign`), `rpc::{bitcoin,ethereum,solana}` y
  `network::Network`.
- Todo lo nuevo vive en `crates/g10-pqc-optimizer` (`attest.rs`,
  `bin/g10_pqc_tx.rs`, deps en su `Cargo.toml`).

## 2. Diseño: atestación híbrida `G10PQC1`

BTC testnet4, Sepolia y devnet **no verifican ML-DSA-87 de forma nativa**
(solo BTQ tiene P2MR/`OP_CHECKSIGDILITHIUM`). Por eso la transacción nativa
(firmada con la clave clásica derivada de la seed, válida para la red) lleva
en sus datos un compromiso de 32 B que ata la firma ML-DSA-87 completa:

```text
mensaje = "G10PQC1|chain=<c>|from=<f>|to=<t>|amount=<a>|fee=<f>|ts=<u>|nonce=<hex16>"
firma   = ML-DSA-87(mensaje)                              # 4 627 B
pubkey  = ML-DSA-87 pubkey                                # 2 592 B
digest  = SHA-256("G10PQC1-attestation-v1" || pubkey || firma || mensaje)
payload = "G10PQC1" || digest                             # 39 B binario
        = "G10PQC1:" || hex(digest)                       # 72 B ASCII (memo SOL, exige UTF-8)
```

Transporte por cadena:

| Cadena | Tx nativa | Dónde va el payload | Nota |
|---|---|---|---|
| Bitcoin testnet4 | P2WPKH 1 in / 2 out (pago + `OP_RETURN`) | script `OP_RETURN <39 B>` (`6a 27 …`), estándar (≤80 B) | fee 1,0 sat/vB |
| Ethereum Sepolia | EIP-1559 a sí misma, value 0, `data`=39 B | calldata | gas 14 655, priority 0 |
| Solana devnet | tx legacy 1 firma, instrucción Memo | data del Memo (72 B ASCII) | fee 5 000 lamports (suelo) |

Verificación en dos pasos (el bin lo hace en cada ejecución y da
`ML-DSA-87 verify: OK`):

1. `digest` del payload on-chain == `SHA-256(dominio || pk || firma || mensaje)`.
2. `ML-DSA-87 verify(pk, mensaje, firma)` con la pubkey del recibo.

### Por qué compromiso de 32 B y no la firma completa on-chain

- ML-DSA-87 mide 2 592 B (pk) + 4 627 B (firma) = **7 219 B**.
- Solana: límite de tx 4 096 B; **ni la firma sola cabe** → haría falta
  trocear en 2–3 tx (10 000–15 000 lamports de fee, y sin verificación nativa).
- Bitcoin: una inscripción taproot de ~7 219 B en witness pesa ~7 300 WU →
  ~1 850 vB → ~1 850 sat a 1 sat/vB (vs 160 sat del híbrido, ~11,6×).
- Ethereum: 7 258 B de calldata × 64 gas/B (EIP-7976) ≈ 464 k gas + base
  ≈ 476 k gas (vs 14 655 gas, ~32×).

El compromiso da fee mínimo y la firma completa queda publicada y verificable
en el recibo JSON.

## 3. Implementación

- `src/attest.rs` (nuevo módulo de la lib): `ENVELOPE_TAG`, `canonical_message`,
  `attestation_digest`, `encode_payload` (39 B), `encode_payload_ascii` (72 B),
  `decode_payload` (acepta ambos), `Attestation` (serde), `build_attestation`,
  `verify_attestation`. Tests: tamaños ML-DSA-87 (2 592/4 627), payload
  binario/ASCII, ida y vuelta, manipulación de firma/mensaje, separación de
  dominio (5 tests).
- `src/bin/g10_pqc_tx.rs`: CLI `--wallet <dir> --chain all|bitcoin|ethereum|solana
  --json <ruta> --dry-run --btc-feerate <f64>`. Deriva la seed (`pq_seed.hex`,
  formato qwallet-testnet), firma ML-DSA-87 por cadena, construye la tx con los
  builders originales (BTC/ETH) o un builder Memo nuevo mínimo (SOL), verifica
  y difunde. Tests: layout del memo (208 B con payload 39), script OP_RETURN,
  vector de peso BTC real (561 WU) y script P2WPKH (4 tests).
- Dependencias añadidas al crate: `quantum-wallet` (path `../..`), `sha2`,
  `ripemd`, `secp256k1` 0.29, `ed25519-dalek` 2, `bs58`, `rand`.
- Calidad: `cargo fmt --check` OK; `cargo clippy --all-targets -- -D warnings`
  sin warnings; `cargo doc --no-deps` con `RUSTDOCFLAGS=-D warnings` OK;
  `cargo test` → **61 lib + 4 bin + 3 probe + 2 integración = 70 en verde**.

## 4. Resultados reales (wallet de prueba en scratch, seed fuera del repo)

Wallet: `~/.hermes/profiles/hermes-t3-control/cache/scratch/g10_tn_wallet`
(direcciones derivadas por el código original: BTC
`tb1q4fcltqajslj39kdzuz72ct2zalckzpslu77e5y`, ETH
`0xEC8CF9BBDe71d50F386FA84dc08b6FFCae6143De`, SOL
`A5WtR9vYQCAtgfFfEfJRjjV6GxqXYMd54cU32dL5MU21`).

### 4.1 Bitcoin testnet4 — DIFUNDIDA

- TxID: `f595df2be88ab77872a83324f3c1e583563824411e5358652682537dbe30d043`
- Raw: 241 B; **637 WU → vsize 160 vB**; 1 entrada P2WPKH (UTXO de 100 000 sat
  de la ronda anterior), 2 salidas: 99 840 sat a la misma dirección y
  `OP_RETURN` de 0 sat con script `6a 27 47313050514331ca56…f81f31`
  (push de 39 B: `"G10PQC1"` + digest
  `ca56700e6574aea1ba1ca6cc1bb348a82cf3be761dcd5dde5a239ffdd0f81f31`).
- Fee: **160 sat = 1,00 sat/vB** (ronda anterior: 1 000 sat para 141 vB =
  7,09 sat/vB → **−84 % de fee total**).
- Estado: **CONFIRMADA** en el bloque **167 827** (hash
  `00000000049e47b0ef4e5208fe292c22c93ae9965cb5da12b1f408ca601b7680`,
  block_time 1798004398 = 2026-12-23T05:39:58Z). Fee recomendada de testnet4 en
  ese momento: 1 sat/vB (mínima, media y rápida) → feerate exacta.
- Mensaje firmado: `G10PQC1|chain=bitcoin|from=tb1q4fcl…e5y|to=tb1q4fcl…e5y|amount=99840|fee=160|ts=1797996076|nonce=28aeeae70ec6adc9`.

### 4.2 Solana devnet — CONFIRMADA

- Firma/TxID: `3zXH8E2pyMhrakZgpE4P6GPaqhQkq4o9gLXXHuhAbySfwyZgRASBVkzBpZPVA3urNcMwG2WeEz83tccPf3pDMLez`
- Raw: 241 B (1 firma Ed25519 + instrucción Memo de 72 B ASCII
  `G10PQC1:e6b3680a9e4ba732ab6b563934f9b0210d7c0c6288200e775a513837ca32b54d`),
  programa `Memo4c2pN8afCj432Lb7RMVKi9PbQnnW7ewFFaV3oAH`.
- `getTransaction`: `err = null`, slot **536 087 743**, fee **5 000 lamports**,
  **287 CU**. Saldo previo de la dirección: 0,013 SOL.
- Nota: el primer intento con payload binario de 39 B fue rechazado por el
  programa Memo (`invalid utf-8 sequence ... from index 7`); se corrigió usando
  el payload ASCII de 72 B (mismo digest) y se re-difundió con éxito.
- Fee: 5 000 lamports = **suelo del protocolo** (base fee por firma; no puede
  bajar en Solana). Frente a la atestación completa troceada en 2–3 tx
  (10 000–15 000 lamports) es −50 % a −67 %.
- Mensaje firmado: `G10PQC1|chain=solana|from=A5WtR9v…MU21|to=A5WtR9v…MU21|amount=0|fee=5000|ts=1797996167|nonce=2902b95563271282`.

### 4.3 Ethereum Sepolia — CONFIRMADA (reemplazo por base fee)

- Primera tx firmada y difundida: `0xf0055130c428ef90650d039eced592713ee035af9a9fce359434f90d849e1c3b`
  (147 B, maxFee 395 133 528 wei, priority 0). Quedó pendiente porque la base
  fee de Sepolia subió por encima de su `maxFeePerGas` (0,352 → 0,443 → 0,484
  gwei en los bloques siguientes) y la tx no tenía RBF de ETH (mismo nonce).
- Reemplazo con el mismo nonce 0 y fees más altas usando las nuevas opciones
  `--eth-fee-mult 1.6 --eth-priority-wei 10000000` (0,01 gwei de priority):
- Tx final: `0x28428d690b37e48c19b35508f6462d5be8cbeb4a12b7a4f282907b2570ecffcd`
- Raw 150 B; `to` = sí misma, value 0, `data` = `G10PQC1` + digest
  `db21e52b745011dbddab381f2c7217f8db1592a0e8b7e468abe2e4d6807704c1`
  (input on-chain: `0x47313050514331db21e52b…e4d6807704c1`), nonce 0,
  gas limit 14 655, `maxPriorityFeePerGas` 10 000 000 wei,
  `maxFeePerGas` 691 778 512 wei.
- Recibo on-chain: **status 0x1 (éxito)**, bloque **12 393 885**,
  **gasUsed 14 496**, `effectiveGasPrice` 472 443 033 wei (0,472 gwei) →
  **fee pagada 6 848 534 206 368 wei = 0,000006848534 ETH**. Saldo restante
  0,049993151 ETH; nonce pasa a 1.
- Fee: 14 496 gas frente a ~476 k gas de la atestación completa en calldata
  (**−97 %**). El fee bound del recibo (10 138 014 093 360 wei) es el máximo
  firmado; la pagada real es la de la línea anterior.
- Mensaje firmado: `G10PQC1|chain=ethereum|from=0xEC8CF9BB…143De|to=0xEC8CF9BB…143De|amount=0|fee=10138014093360|ts=1797998037|nonce=0eb58b9c89aaddb4`.

## 5. Comparativa de fee

| Cadena | Ronda anterior | Híbrido ML-DSA-87 ahora | Atestación completa ingenua | Variación vs ronda anterior |
|---|---|---|---|---|
| Bitcoin testnet4 | 1 000 sat / 141 vB (7,09 sat/vB) | **160 sat / 160 vB (1,00 sat/vB)** | ~1 850 sat (~1 850 vB, witness) | **−84 %** |
| Ethereum Sepolia | sin tx (0 ETH) | **14 496 gas, 0,00000685 ETH pagados** (0,472 gwei eff.) | ~476 k gas | −97 % vs completa |
| Solana devnet | 5 000 lamports | **5 000 lamports** (suelo del protocolo) | 10 000–15 000 lamports (2–3 tx) | igual (mínimo posible) |

## 6. Reproducción

```bash
cd ~/cold_wallet_points/crates/g10-pqc-optimizer
cargo test
./target/debug/g10_pqc_tx --wallet <dir-con-pq_seed.hex> --dry-run
./target/debug/g10_pqc_tx --wallet <dir-con-pq_seed.hex> \
    --chain all --json recibo.json
```

Opciones: `--chain all|bitcoin|ethereum|solana`, `--dry-run`,
`--btc-feerate <sat/vB>` (1,0 por defecto), `--eth-fee-mult <f>` (1,25 por
defecto), `--eth-priority-wei <n>` (0 por defecto), `--json <ruta>`.

## 7. Límites y pendientes

- No hay verificación nativa de ML-DSA-87 en BTC/ETH/SOL: la firma ML-DSA-87
  es una atestación híbrida (compromiso on-chain + firma completa en recibo).
  Que un nodo de esas cadenas “acepte” la tx no implica que verifique ML-DSA;
  el verificador de dos pasos está en el bin y en el recibo.
- Antes de evaluar el fee: Sepolia tiene picos de base fee; una tx con
  `maxFee` ajustado (base + 25 %) puede quedar pendiente si la base sube. El
  bin admite `--eth-fee-mult <f>` y `--eth-priority-wei <n>` para reemplazar
  con el mismo nonce (usado en la ronda: 1,6× y 0,01 gwei).
- `git push` sigue bloqueado: `QuantumColdWallet/cold_wallet_points` no existe
  en GitHub (solo `cold_wallet`); commit local en `main`.
- El primer intento de Solana con payload binario falló por UTF-8 (quedó como
  evidencia del límite del programa Memo; se corrigió al formato ASCII).
