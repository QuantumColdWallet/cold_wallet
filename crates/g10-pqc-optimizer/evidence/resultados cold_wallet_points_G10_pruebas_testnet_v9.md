# Resultados G10 — pruebas reales en testnet del plan de fee mínimo (v9)

Fecha: 24-12-2026. Plan ejecutado: `ACTUALIZACION 22-12-26.md`
(prioridades 1–5: fee mínimo ML-DSA-87 en BTC/ETH/SOL). Máquina: 2 vCPU.
Evidencias en `evidence/` (JSON con txids, recibos y pesos).

## 0. Wallet y alcance

- La seed del wallet scratch anterior (`g10_tn_wallet`) fue eliminada por la
  limpieza de caché de 24 h; sus saldos siguen on-chain pero no son
  accesibles. Para esta ronda se usó el wallet existente
  `wallets/qwallet-test-dilithium5` (ignorado por git, con fondos en las
  tres testnets): BTC `tb1qtuq0wfuy5uqjde20crvfle06ze50x3g7g4ckc3`, ETH
  `0x83097aC0C2323D218b1899437a15f37ffef1815f`, SOL devnet
  `FG6HUX6fuZyCuZutw3HhvWKHCfUQ3QNGEdsgNFLBg1B1`.
- Se enviaron transacciones reales en Bitcoin testnet4, Ethereum Sepolia,
  Solana devnet y Solana edgenet; la firma ML-DSA-87 completa + pk va en el
  recibo JSON y se verificó contra el payload on-chain.

## 1. Bitcoin testnet4 — tx real + witness multi-input

### 1.1 Ruta digest on-chain (real, confirmada)

`g10_pqc_tx` (wallet `qwallet-test-dilithium5`):

- TxID: `1bee898077c1b8668097bb10418ad86d9d09f4c21c6f8fd02c0d36b73dbd583a`
- **242 B, 638 WU, 160 vB, fee 160 sat (1,00 sat/vB)**; OP_RETURN de 39 B
  (`G10PQC1` + digest SHA-256 de 32 B); entrada P2WPKH + salida de cambio.
- **Confirmada** en bloque **168 127**
  (`00000000000000005fdfbba2a6cc88bac6b9cd5a1895f3cd83bbcda53010e879`,
  block_time 1798122466). ML-DSA-87 verify OK.
- Frente a los 1 000 sat / 141 vB de la ronda anterior: **−84 % de fee**
  (160 sat para más bytes por el OP_RETURN).

### 1.2 `g10_btc_multinput` — peso exacto 5-in-1-out y 20-in-1-out

Serialización real SegWit con witness por entrada
`[firma ML-DSA-87 4 627 B, pk 2 592 B]` (firma/pk reales del recibo), base
version 2, 1 salida P2MR hipotética de 34 B, locktime 0. La ruta witness
ML-DSA-87 no es válida en testnet4 (BIP-360 draft, sin verificación nativa):
se mide el peso de serialización, no se difunde.

| entradas | base B | witness total B | serializada B | peso WU | vsize vB |
|---:|---:|---:|---:|---:|---:|
| 1 | 94 | 7 228 | 7 322 | 7 604 | 1 901 |
| 5 | 258 | 36 132 | 36 390 | **37 164** | **9 291** |
| 20 | 873 | 144 522 | 145 395 | **148 014** | **37 004** |

- El witness de 20 entradas es ~7,2 kB por entrada (36,1 kB para 5;
  144,5 kB para 20), **muy por debajo de 1 MB y de 4 000 000 WU**: el
  falsador de viabilidad de consolidación **NO se cumple** (consolidar es
  viable en peso; cabrían ~540 entradas por bloque).
- Corrección al plan: "el weight no crece linealmente si se comparte la
  misma clave" es falso; cada entrada exige su propio witness. La
  consolidación amortiza la base/output, no el witness.
- El plan mezcla dos falsadores (tabla: >1 MB; texto: >4 000 000 WU); ambos
  se superan holgadamente.

## 2. Ethereum Sepolia — tx real con digest en calldata

Tx real de `g10_pqc_tx` (autoenvío, value 0, data = 39 B: `G10PQC1` + digest
de 32 B):

- TXID: `0x39a6470e822c98e53f623b373eed41f53949eee48825dbbcd34c0db396ad8a08`
- **status 1**, bloque **12 403 414**, **gasUsed 14 496**,
  `effectiveGasPrice` **11 322 538 wei** (0,0113 gwei), fee pagada
  **164 131 510 848 wei = 0,0000001641315 ETH**. ML-DSA-87 verify OK.
- Desglose medido: autoenvío base **12 000 gas** + 39 B × **64 gas/B**
  (suelo EIP-7976 observado en Sepolia) = 12 000 + 2 496 = **14 496 gas**
  exacto.
- **Falsador de la prioridad 2**: el plan usa 16 gas/B (39×16 = 624 gas <
  1 050 = 5 % de 21 000 → PASA). Con el coste real actual de **64 gas/B**,
  el calldata cuesta **2 496 gas**, que es el **11,9 % de 21 000** y el
  **20,8 % de 12 000**: el falsador "≤5 % de una transferencia ECDSA" **FALLA**
  con la tarifa vigente. Para un digest puro de 32 B serían 2 048 gas
  (≈17 % sobre 12 000; total esperado 14 048). El fee absoluto sigue siendo
  diminuto (0,000000164 ETH) y la ruta completa de 7 219 B sigue siendo
  mucho más cara, pero la afirmación de ≤5 % no se sostiene hoy.
- EIP-8051/8355 no están desplegados: no se pudo medir verificación
  ML-DSA on-chain.

## 3. Solana — tx real en devnet y edgenet

### 3.1 Devnet (real)

- TXID: `5wsD5DMFsfruFfgyaMzmX4zgiJXbZzZBQKxyGjB717fWHoAaj7RALon3MhPNY8wV8piwRmkTvZYEMGQRWhDiUdYh`
- **241 B**, fee **5 000 lamports**, **287 CU**, `err = null`, slot
  **536 610 128**. Memo ASCII de 72 B (`G10PQC1:<digest 64 hex>`), digest de
  32 B. ML-DSA-87 verify OK. Fee = suelo del protocolo.

### 3.2 Edgenet (real + límites SIMD-0742/0759)

- RPC `https://edgenet.solana.com`: `solana-core **5.0.0-alpha.2**`,
  feature-set 1 495 167 912, genesis `AE5oKD8UMTERYvmqBFaUepp6YFXUHzaeZfsxm4swKqFC`.
- Airdrop de 1 SOL aceptado (sig `4kzMDXNA…BX`) a
  `FG6HUX6fuZyCuZutw3HhvWKHCfUQ3QNGEdsgNFLBg1B1`.
- Tx digest real: `J7vSrwTBFzq1DspgH6zAXrhj1aFsUHWFLHYHGKpwZYENikEowvD3k7k4XerJDV3s6UzqQHUbZUAsF6CFESncJxD`
  (241 B, fee 5 000 lamports, 287 CU, `err = null`, slot 427 131,
  versión legacy). ML-DSA-87 verify OK.
- **Ruta individual ML-DSA-87 (prioridad 3): NO viable en edgenet.** La
  especificación v2 (SIMD-0759) admite como firmantes tipados `0x00 Ed25519`
  y `0x01 ML-DSA-44` (3 734 B); **ML-DSA-87 no está listado**. Aunque
  firma+pk (4 627+2 592 = 7 219 B) deja 973 B antes de cabeceras dentro de
  8 192 B (SIMD-0742), no existe verificador nativo ML-DSA-87 en el
  clúster. La tx real de 241 B en edgenet confirma conectividad y la ruta
  digest; la tx ML-DSA-87 de 8 KiB no se puede construir con verificador
  nativo (el falsador "si supera 8 192 B usar digest" queda superado por
  soporte, no por tamaño).
- Sonda de tamaño: con framing legacy, el RPC rechaza 4 096 B y 8 193 B con
  `base64 encoded data too large: ... (max: encoded/raw 1644/1232)`; el
  límite legacy 1 232 B se confirma; la frontera 8 192 B requiere framing
  v1/v2 válido y no se probó aquí.

## 4. Falsadores de las prioridades 1–5

| # | prioridad | resultado real |
|---|---|---|
| 1 | BTC witness 5-in / 20-in | 5-in 37 164 WU / 9 291 vB; 20-in 148 014 WU / 37 004 vB (witness 144,5 kB). **No** supera 1 MB ni 4M WU → consolidación viable; witness sí crece linealmente |
| 2 | ETH digest 39 B | real: 14 496 gas totales; con 64 gas/B el calldata son 2 496 gas = 11,9 % de 21 000, **falla** el ≤5 % del plan (que asumía 16 gas/B); fee 0,000000164 ETH |
| 3 | SOL tx ML-DSA-87 8 KiB | **no soportada** en edgenet (v2 solo Ed25519/ML-DSA-44); digest on-chain real confirmado en devnet y edgenet (241 B, 5 000 lamports, 287 CU) |
| 4 | Dovetail 32 768 en 16 núcleos | **bloqueado**: no hay host de 16 núcleos (2 vCPU); sin medición nueva |
| 5 | RutticeQCD | opcional, no ejecutada |

## 5. Calidad y evidencia

- `g10_pqc_tx`: añadida opción `--sol-rpc <url>` (devnet por defecto) y
  etiqueta `solana-edgenet`; compilado en debug con éxito; `cargo fmt
  --check` OK; sin cambios en `src/` de quantum-wallet (`src_core=0`).
- Evidencias nuevas:
  - `g10_testnet_txs_20261224.json` (recibo completo con firmas ML-DSA-87)
  - `g10_btc_multinput.json` + `g10_btc_multinput.py`
  - `g10_eth_digest.json` (incluye BTC/ETH/SOL con recibos on-chain)
  - `g10_sol_8k.json`
  - `g10_sol_edgenet.json`

## Discrepancias del plan a tener en cuenta

1. El fee de calldata de Ethereum en Sepolia ya no es 16 gas/B: el suelo
   observado es 64 gas/B (EIP-7976), lo que hace fallar el criterio ≤5 %.
2. En Solana, v2 (SIMD-0759) solo trae firmantes Ed25519 y ML-DSA-44; no hay
   ruta ML-DSA-87 de 8 KiB, y el límite 8 KiB (SIMD-0742) aplica a tx v1;
   además 8 192 B es un máximo antes de cabeceras (margen 973 B).
3. Bitcoin no tiene verificación ML-DSA nativa; el patrón operativo real es
   el digest on-chain (39 B) ya confirmado en testnet4; P2MR sigue en draft.
4. El witness multi-input crece linealmente con el número de entradas (no se
   comparte entre entradas por usar la misma clave).
