# Resultados G10 — plan v10: batch2/consolidación en testnet4, verificación on-chain en Sepolia y ML-DSA-44 en edgenet

Fecha: 24-12-2026. Base: `fc0b74f` (v9). Plan ejecutado: versión consolidada
sin Bitcoin2x (prioridades 1–6). Bitcoin2x quedó eliminado: nodo local
detenido y directorio de descarga borrado; no se usó en ninguna medición.
Evidencias reales en `evidence/`.

## 0. Resumen

| # | prioridad | resultado |
|---|---|---|
| 1 | BTC testnet4 batch2 (2 digests en un OP_RETURN) | tx real `3b829e7d…` confirmada bloque 168135: **192 sat / 192 vB**, 96 sat por firma (−40 % vs 160 sat); falsador <120 sat **PASA** |
| 2 | Consolidar 20 UTXOs antes de emitir | split20 `f5557c1c…` (730 sat), consolidate20 `da9e66bd…` (1 399 sat, 20-in-1-out) y batch2 encima (192 sat), todas confirmadas bloque 168135; (1 399+192)/2 = **795,5 sat/firma > 200** → falsador **FALLA**: consolidación no rentable en testnet4 |
| 3 | Verificación ML-DSA-87 on-chain en Sepolia | verifier ZKNOX_dilithium87 desplegado (`0xb731…`); tx real `0xed7abb…` status 1: **4 672 408 gas**, 0,0002019 ETH; `eth_call` = true; falsador >27 000 (EIP-8051) → **FALLA la competitividad on-chain** |
| 4 | ML-DSA-44 v2 en edgenet (SIMD-0759) | **tx real confirmada** solo con firmante ML-DSA-44: `7e9cd803…`, 3 898 B, fee 5 000 lamports, 150 CU, versión 2, 1 firma, err null; ruta individual viable para ML-DSA-44 (no para 87) |
| 5 | Dovetail 16+ núcleos | bloqueado: no hay host de 16 núcleos (2 vCPU); sin medición nueva |
| 6 | RutticeQCD | opcional, no ejecutada |

## 1. Bitcoin testnet4 — batch de 2 digests (`g10_btc_batch2`)

Wallet `wallets/qwallet-test-dilithium5` (seed fuera del repo). Todas las
txs P2WPKH + OP_RETURN estándar, difundidas y **confirmadas en el bloque
168 135**.

- `split20` (`f5557c1c4ab7dcde98f3071b77c4bfc0e3a53c0402dba716266063d6823f6cec`):
  1 input, **20 salidas de 3 000 sat** + cambio; 812 B, 2 918 WU, 730 vB,
  fee **730 sat** (preparación de los 20 UTXOs).
- `consolidate20` (`da9e66bd849841405a9bf6dd531d46e9e77a799daff5b0898a1e99b8236156f4`):
  **20 inputs P2WPKH → 1 salida**; 3 012 B, 5 595 WU, 1 399 vB, fee
  **1 399 sat**.
- `batch2` (`3b829e7de0f0155b0dd40ea237bdafef4c0ef1df2c27084b801d8976220a0c42`):
  1 input (la salida consolidada), cambio + OP_RETURN de **71 B** con el tag
  `G10PQC1` (7 B) y **2 digests SHA-256 de 32 B** (las dos firmas ML-DSA-87
  completas de 4 627 B + pk 2 592 B están en el recibo JSON, verificadas);
  274 B, **766 WU, 192 vB, fee 192 sat**.
  - **Fee por firma = 96 sat** frente a 160 sat de una firma por tx:
    **−40 %** (coincide con la estimación de ~96,5 sat del plan).
  - Falsador "fee por firma ≥ 120 sat" → **PASA** (96 < 120).
  - OP_RETURN de 71 B: `6a 47 <71 B>` (script de 73 B; estándar ≤80 B).

### Consolidación 20 UTXOs (`g10_btc_consolidate`)

- Coste total medido: split 730 + consolidación 1 399 + emisión batch2 192 =
  **2 321 sat** para 2 firmas (1 160,5 sat/firma). Incluso ignorando split,
  (1 399 + 192)/2 = **795,5 sat/firma**, muy por encima de **200 sat**:
  el falsador de rentabilidad **FALLA**.
- Razón: consolidar 20 UTXOs en 1 consume los 20 y deja un único UTXO; la
  siguiente tx (aunque sea batch2) gasta ese único UTXO y vuelve a dejar un
  cambio. La consolidación no crea 20 entradas reutilizables ni reduce el
  coste de las emisiones posteriores; es un coste extra de 1 399 sat. Sin
  consolidación, el mismo batch2 desde un UTXO existente cuesta 192 sat
  (96 sat/firma). En testnet4 la consolidación no es rentable.

## 2. Ethereum Sepolia — verificación ML-DSA-87 on-chain (`g10_eth_verify_onchain`)

No hay precompiles EIP-8051/8355 activos en Sepolia (0x25/0x26 vacíos), así
que se desplegó un verificador Solidity real y se midió gas de una tx real:

- Verificador: `ZKNOX_dilithium87` de ETHDILITHIUM (rama `mldsa87`, commit
  `d46aa70`; verificador ML-DSA-87 con clave expandida de 67 680 B en
  calldata). El intento con la rama `mldsa-verity` compilada localmente
  revirtió en constructor (`HelperCallFailed`); se usó la rama `mldsa87`,
  que es la que corresponde a las cifras publicadas del plan.
- Despliegues en Sepolia:
  - Helper Keccak-f[1600] `0x45bac211356cd7b4297b3a0892bed976f7764fb3`
    (tx `0x38508dc9…`, 33 632 238 gas, fee 0,002592 ETH).
  - Verificador `0xb7317bf2174ddf466afa6f6339245bf9c8f59694`
    (tx `0x7df00373…`, 36 945 852 gas, fee 0,002945 ETH).
- Llamada real con firma ML-DSA-87 (4 627 B) y clave expandida
  (67 680 B) sobre el mensaje de la atestación:
  - `eth_call(verify(bytes pk, bytes m, bytes sig, bytes ctx))` →
    `0x…01` (**true**).
  - Tx: `0xed7abb1e3389c5235ae1c0b8f9bdcc0dee97111314b5ecf9cdd9675a00ac79e1`
    — status **1**, bloque **12 403 694**, **gasUsed 4 672 408**,
    effectiveGasPrice 43 209 960 wei, fee **0,0002018946 ETH**.
  - Calldata: **72 772 B** → suelo EIP-7976 a 64 gas/B = **4 657 408 gas**;
    el gas total (4 672 408) queda dominado por el calldata (el gas de
    ejecución puro de `verify` queda por debajo del suelo y no se puede
    separar del recibo; la lectura publicada de la rama es ~1,6 M gas de
    ejecución).
- Falsador: "si el gas de verificación supera 27 000 (precompile EIP-8051),
  la ruta on-chain no es competitiva" → **FALLA la competitividad on-chain**:
  4 672 408 gas totales (≈173× 27 000), y además el propio calldata de la
  clave expandida (4,66 M gas) ya supera en ~172× el coste base del
  precompile. Con EIP-8355 (pk estándar 2 592 B + firma 4 627 B = 7 219 B)
  el calldata floor actual sería ~462 k gas, también >> 27 k. La ruta
  on-chain de ML-DSA-87 no es competitiva hoy; el digest off-chain sigue
  siendo la ruta mínima.

## 3. Solana edgenet — ML-DSA-44 v2 con firmante tipado (`g10_sol_v2_mldsa44`)

Ejemplos de Anza (`anza-xyz/kit` rama `experimental/tx-v2`) ejecutados
contra `https://edgenet.solana.com` (Agave 5.0.0-alpha.2, feature-set
1 495 167 912); paquetes `@solana/kit@8.7.0-experimental-20261222145545`,
`@noble/post-quantum@0.8.1`:

- **Mezcla ML-DSA-44 + Ed25519**: tx
  `3d5bc453aa36af6f15602c32dc349923113a07b4246dac65e2a7067758a3e89c`,
  versión **2**, 4 013 B (límite 8 192), 2 firmas, fee **10 000 lamports**,
  **300 CU**, err null, slot 434 919.
- **Solo ML-DSA-44 (sin fee payer Ed25519)**: tx
  `7e9cd8033bb635e54b511cb204c939f132e1c38dbe089baee52b939a67189762`,
  versión **2**, **3 898 B**, **1 firma** (firmante tipado ML-DSA-44,
  cuenta `2BCuoce6iTwUvGDPrp7wxzXsFCdgAAyLrbcC7rs5Bjj3`), fee
  **5 000 lamports**, **150 CU**, err null, slot 435 875. Es la prueba de
  que la ruta individual con ML-DSA-44 funciona sin Ed25519.
- La dirección del firmante tipado es un PDA del System Program derivado de
  esquema + hash de la clave (no la clave de 1 312 B); el primer ejemplo
  muestra el bump 255.
- ML-DSA-87 sigue sin ser firmante v2 admitido (SIMD-0759: `0x00 Ed25519`,
  `0x01 ML-DSA-44`); la ruta individual queda confirmada **solo para
  ML-DSA-44**.

## 4. Dovetail 16+ núcleos y RutticeQCD

- Dovetail: sigue **bloqueado**; `nproc` = 2, sin acceso a host de 16+
  núcleos. No se presenta ninguna medición nueva; se mantiene la evidencia
  local (8 192 firmas: 43,489 s con 2 hilos) y la extrapolación etiquetada.
- RutticeQCD (prioridad 6, opcional): no ejecutada.

## 5. Correcciones y observaciones

- El batch2 real da 192 sat / 2 firmas (96 sat/firma), ligeramente mejor que
  la estimación de 193 sat del plan; el OP_RETURN de 71 B (tag 7 B + 64 B)
  es estándar y el ahorro del 40 % se confirma.
- La consolidación de 20 UTXOs no reduce el fee por firma en testnet4: cuesta
  1 399 sat y consume los 20 UTXOs; el falsador de 200 sat/firma falla.
- En Ethereum el coste real está dominado por el calldata floor (64 gas/B en
  Sepolia), no por el gas de ejecución del verificador; cualquier ruta
  on-chain con la clave expandida de 67 680 B es inviable frente al
  precompile de 27 000 gas. Incluso con EIP-8355 (7 219 B) el calldata
  (~462 k gas) domina.
- En Solana, la firma individual ML-DSA-44 con tx v2 ya es real y confirmada
  en edgenet; ML-DSA-87 no está soportado.

## 6. Evidencia y calidad

- Evidencias nuevas:
  - `g10_btc_batch.json` (split20 + consolidate20 + batch2 con firmas y raw
    tx), `g10_btc_batch2.json`, `g10_btc_consolidate.json`,
    `g10_btc_batch.rs`.
  - `g10_eth_verify_onchain.json`, `g10_eth_helper_deploy.json`,
    `g10_eth_verifier_deploy.json`.
  - `g10_sol_v2_mldsa44.json`, `g10_sol_v2_mixed.log`,
    `g10_sol_v2_mldsa_only.log`.
- Código: `src/bin/g10_btc_batch.rs` nuevo (P2WPKH estándar + OP_RETURN);
  compilación debug correcta; `cargo fmt --check` OK; `src/` del crate raíz
  sin cambios (`src_core=0`).
- Bitcoin2x: eliminado (nodo `bitcoind -btcxtest` detenido, descarga y datos
  borrados); el informe no usa mediciones de Bitcoin2x.

## Pendientes

- Host real de 16+ núcleos para Dovetail (`g10_dovetail_16cores`).
- RutticeQCD opcional.
- La verificación on-chain ML-DSA sigue siendo no competitiva sin precompile
  (y aun con precompile el calldata floor de la clave expandida domina).
