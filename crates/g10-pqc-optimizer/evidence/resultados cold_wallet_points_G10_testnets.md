# Resultados — verificación en testnets (Bitcoin testnet4, Ethereum Sepolia, Solana devnet)

Fecha: 2026-12-22 (CST)
Crate: `/home/aethel117/cold_wallet_points/crates/g10-pqc-optimizer`
Documento previo: `resultados cold_wallet_points_G10_PQC.md` (ronda de implementación)

Se probaron los modelos del crate contra las tres testnets públicas con una
sonda nueva (`g10_testnet_probe`, sin firmar) y con transacciones reales en
Bitcoin testnet4 y Solana devnet. Las pruebas **encontraron dos errores del
modelo y tres parámetros desactualizados**, que se corrigieron y se volvió a
ejecutar la simulación.

Resumen:

- **Bitcoin testnet4**: tx real `824cd93d…` confirmada en el bloque 167818
  (222 B, 561 WU, 141 vB). El modelo de peso tenía dos bugs (marker/flag a
  4 WU/B y byte de longitud de scriptSig omitido): daba 567 WU / 142 vB.
  Corregido y verificado al byte. 0 salidas P2MR en el último bloque
  (BIP-360 sigue en draft), como espera el modelo.
- **Ethereum Sepolia**: sin fondos para firmar (los faucets sin registro
  exigen ≥0,001 ETH en mainnet o minería PoW), pero la verificación por RPC
  midió: gas limit ~200 M (modelo tenía 30 M), calldata floor 64,04 gas/B
  (EIP-7976, modelo tenía 40), transferencias de 12 000 / 15 000 / 21 000 /
  ~204 600 gas (EIP-8037/2780) y slot de 12 s. Corregido en el modelo y
  re-simulado.
- **Solana devnet**: 4 tx reales enviadas (285 B, 1364 B, 1444 B y 4064 B),
  rechazo a 4200 B (`max raw 4096`), frontera legacy 1232/1233 B verificada
  por RPC, slot medido 0,237 s (nominal mainnet 0,4 s), CU por bloque y por tx
  dentro de los límites del modelo (48 M / 1,4 M).
- Sonda completa: **16 PASA, 0 FALLA, 3 INFO** (las INFO son lo que la testnet
  no puede medir: firma en Sepolia sin fondos, slot de mainnet y verifier PQC
  en devnet).
- Verificación local tras los cambios: `cargo test` 56 unitarios + 3 de la
  sonda + 2 de integración OK; clippy `-D warnings`, fmt y rustdoc `-D
  warnings` limpios.

---

## 1. Transacciones reales enviadas

### Bitcoin testnet4 (wallet P2WPKH nueva del CLI del cold wallet)

Financiación: faucet SUBFROST vía overlay subtun0 (`POST /v1/faucet`, sin API
key) → tx `f56503d9a10989155bb557fe3d16f4a3c716506bb01a89daf6055cdbe6cfd56d`,
0,05 tBTC, 193 B / 568 WU, confirmada en el bloque 167818.

Envío de vuelta (misma dirección, 1-in/2-out P2WPKH):

```
$ qwallet-testnet send --network bitcoin-testnet4 --wallet <W> \
    --to tb1q4fcltqajslj39kdzuz72ct2zalckzpslu77e5y --amount 100000 --fee 1000 --confirm
✅ Broadcast successful
   TXID: 824cd93d56d4859ddba7d47bcd8c39a64f2ac50f1166fc2b98be20da3fef2b85
   Bytes: 222
```

Estado en mempool.space:

```
$ curl -s https://mempool.space/testnet4/api/tx/824cd93d…/status
{"confirmed":true,"block_height":167818,...}
$ curl -s .../tx/824cd93d…   → version 2, size 222, weight 561, fee 1000 sat
```

### Solana devnet (keypair existente, 2,53 SOL devnet; nunca mainnet)

| Firma | Contenido | Tamaño | CU | Fee | Estado |
|---|---|---|---|---|---|
| `2D7bjpKB…73c` | transfer 0,01 SOL + memo `g10-pqc-testnet-probe` | 285 B | 437 | 5000 | ok |
| `5n3HrPzZ…L7y` | transfer + memo 1100 B | 1364 B | 1463 | 5000 | ok |
| `GgXpRHrf…F3U` | transfer + memo 1180 B | 1444 B | 1543 | 5000 | ok |
| `4exXQx6x…XJ8` | transfer + memo 3800 B (tx v1, >1232 B) | 4064 B | 4163 | 5000 | ok |
| — | memo 4200 B | — | — | — | rechazada |

Rechazo del RPC con tx de ~4,2 KB:

```
Error: RPC response error -32602: base64 encoded data too large:
5868 bytes (max: encoded/raw 5464/4096);
```

### Ethereum Sepolia

No se envió tx firmada: la wallet de prueba tiene 0 ETH y no se consiguió
dotarla sin cuentas/captcha (detalle en §6). La verificación se hizo por
`eth_getBlockByNumber`, `eth_getTransactionReceipt` y `eth_estimateGas`, más
el cálculo de gas real de transacciones de datos de los bloques recientes.

## 2. Salida de `g10_testnet_probe`

Comando:

```bash
g10_testnet_probe --btc-tx 824cd93d56d4859ddba7d47bcd8c39a64f2ac50f1166fc2b98be20da3fef2b85 \
  --sol-tx 4exXQx6xaShCheHkVF1xNZ9LAAXk54DJwCgbPHdtfCmKoJ6viNRdzwcpRH9PNG1gNL4VyYLkCczzonEYvXwY9XJ8 \
  --json probe.json
```

```
G10 testnet probe — verificación en vivo

── bitcoin (https://mempool.space/testnet4/api)
  [PASA ] btc_block_weight
          peso máximo de los últimos bloques ≤ límite de consenso
          modelo:    4000000 WU (1000000 vB)
          observado: 15 bloques, max 76484 WU (19121 vB)
  [PASA ] btc_p2mr_draft
          salidas P2MR (witness v2) en el último bloque: BIP-360 en draft
          modelo:    0 salidas P2MR esperadas en testnet4
          observado: 0 P2MR en 6 salidas de 4 tx muestreadas
  [PASA ] btc_tx_base_formula
          base sin witness = 8 + compact(in) + Σ(36+4+1+ss) + compact(out) + Σ(8+len+compact)
          modelo:    113 B (modelo)
          observado: 113 B (parseada)
  [PASA ] btc_tx_weight_vsize
          weight = 4·base + witness + 2 (marker/flag); vsize = ⌈weight/4⌉
          modelo:    561 WU / 141 vB
          observado: 561 WU / 141 vB (witness 107 B, 222 B totales)

── ethereum (https://ethereum-sepolia-rpc.publicnode.com)
  [PASA ] eth_chain_id
          chainId de Sepolia
          modelo:    11155111
          observado: 11155111
  [PASA ] eth_block_gas_limit
          gas limit del último bloque vs capacidad del simulador
          modelo:    200000000 gas
          observado: 199999809 gas (-0.00 %)
  [PASA ] eth_block_interval
          intervalo entre bloques (mediana de 16 bloques)
          modelo:    12.0 s
          observado: 12.0 s (12,12,12,12,12,12,24,12,12,24,12,12,12,24,12)
  [PASA ] eth_calldata_floor
          coste por byte de calldata (cero y no cero iguales, EIP-7976)
          modelo:    64 gas/B
          observado: 64.037 gas/B no-cero, 64.037 gas/B cero (Δ0 gas)
  [PASA ] eth_transfer_existing_no_value
          gas de transferencia a cuenta existente sin valor
          modelo:    15000 gas
          observado: 15000 gas (+0.00 %)
  [PASA ] eth_transfer_existing
          gas de transferencia a cuenta existente con valor
          modelo:    21000 gas
          observado: 21000 gas (+0.00 %)
  [PASA ] eth_transfer_self
          gas de transferencia a la propia cuenta
          modelo:    12000 gas
          observado: 12000 gas (+0.00 %)
  [PASA ] eth_transfer_new_account
          gas de transferencia con valor a cuenta nueva (EIP-8037)
          modelo:    204600 gas
          observado: 207391 gas (+1.36 %)
  [INFO ] eth_signed_tx
          envío de tx firmada en Sepolia (requiere saldo)
          modelo:    tx EIP-1559 firmada y minada
          observado: no ejecutado: la wallet de prueba tiene 0 ETH; Alchemy exige ≥0,001 ETH en mainnet y el faucet PoW rinde ~70 H/s

── solana (https://api.devnet.solana.com)
  [PASA ] sol_health
          getHealth de devnet
          modelo:    "ok"
          observado: "ok"
  [INFO ] sol_slot_time
          tiempo de slot medido (modelo = slot nominal de mainnet)
          modelo:    0.400 s
          observado: 0.2373 s (26 slots en 6.17 s)
  [PASA ] sol_legacy_tx_size_boundary
          frontera del paquete legacy: 1232 B acepta (falla deserializar), 1233 B rechaza
          modelo:    1232 B (paquete legacy); v1 4096 B
          observado: 1232: "failed to deserialize transaction"; 1233: "decoded data too large: 1233 bytes (max: 1232 bytes)"
  [PASA ] sol_block_cu_budget
          CU consumidos por bloque y por tx en bloques recientes
          modelo:    ≤ 48000000 CU/bloque, ≤ 1400000 CU/tx
          observado: 3 bloques, max suma 604632 CU, max tx 393815 CU
  [PASA ] sol_tx_evidence
          tx real en devnet: tamaño ≤ límite v1 y estado ok
          modelo:    ≤ 4096 B (v1), err = null
          observado: 4064 B, 4163 CU, fee 5000 lamports, slot 536068655, ok=true
  [INFO ] sol_pqc_verifier
          medición de CU de Falcon-512/ML-DSA en devnet
          modelo:    183 000 / 21 394 CU (Falcon-512) y 260 000 CU (ML-DSA-44) publicados
          observado: no medible: no hay verifier PQC desplegado en devnet; se usan los valores publicados

Resumen: 16 PASA, 0 FALLA, 3 INFO
```

## 3. Errores y desactualizaciones que encontraron las testnets

### 3.1 Bitcoin: peso de tx (bug del modelo, corregido)

El modelo anterior calculaba `weight = 4·base + witness` con
`base = 10 + compact(in) + 40·in + 43·out + compact(out)`. Para la tx real
`824cd93d…` (1-in/2-out P2WPKH, scripts de 22 B, witness 107 B, 222 B):

| | Modelo anterior | Real (mempool.space) | Correcto |
|---|---|---|---|
| base | 114 B | 113 B | 113 B |
| weight | 567 WU | 561 WU | 561 WU |
| vsize | 142 vB | 141 vB | 141 vB |

Dos errores: (a) el marker/flag SegWit pesa 1 WU/byte, no 4 (sobraban 6 WU:
2 B × 3); (b) faltaba el byte de longitud del scriptSig vacío de cada entrada
(−1 WU/entrada). Fórmula corregida (BIP-141):

```
weight = 4·base + witness + 2
base   = 8 + compact(in) + Σ(36 + 4 + 1 + scriptSig) + compact(out) + Σ(8 + 1 + scriptPubKey)
```

Implementado como `base_tx_bytes()` / `serialized_weight()` /
`vsize_from_weight()` y validado en test + sonda contra la tx real. Efecto
pequeño en los números de la simulación (P-521: 148→148 vB por UTXO
individual, lote de 8 100,5 vB/UTXO, ahorro 32,1 %).

### 3.2 Ethereum: suelo de calldata 40 → 64 gas/B (EIP-7976)

Sepolia está en Glamsterdam: `eth_estimateGas` con 10 000 B de calldata da
64,037 gas/B tanto para bytes `0x01` como `0x00` (Δ 0 gas entre ambos). El
consenso real se confirmó con tx de datos de bloques recientes:
`dataLen 68005 → gasUsed 4 367 256 = 14 936 + 64·68 005` y `dataLen 871 →
gasUsed 70 680 = 14 936 + 64·871`. Eso es EIP-7976 (64/64 gas por byte), no
el 10/40 de EIP-7623 que asumía el modelo.

Impacto en el adaptador (lote SNARK de 100 KB de prueba):

| | Antes (40 gas/B) | Ahora (64 gas/B) |
|---|---|---|
| Gas del lote (100 KB + verify 5 M + overhead 0,5 M) | 9 500 000 | 11 900 000 |
| Gas FastPath (Falcon 3,9 M + 666 B × calldata) | 3 926 640 | 3 942 624 |
| Break-even | N = 3 | N = 4 |
| Objetivo 20 % | N = 4 | N = 4 |
| Desactivar (>2× FastPath) | N = 1 | N = 1 (ratio 3,02) |
| Lote N = 64: gas/firma | 148 437,5 | 185 937,5 |
| Reducción a N = 64 | 96,2 % | 95,3 % |

Se conserva `EthParams::falcon_nist_eip7623()` para comparar con el modelo
anterior.

### 3.3 Ethereum: gas limit 200 M y gas intrínseco EIP-8037/2780

Glamsterdam (EIP-8037 + EIP-2780) divide el coste base de la transacción. Lo
medido en Sepolia:

| Caso | Gas |
|---|---|
| transferencia a la propia cuenta (con valor) | 12 000 |
| transferencia a cuenta existente sin valor | 15 000 |
| transferencia a cuenta existente con valor | 21 000 |
| transferencia con valor a cuenta nueva | ~204 600 (207 391 estimado, +1,36 %) |

El gas limit del bloque medido es **199,8–200,0 M gas** (EIP-7935 en
Glamsterdam), no 30 M. Se actualizó `ETH_BLOCK_GAS` a 200 M y se añadieron las
constantes de transferencia medidas.

Consecuencia en el falsador de p99: con bloques de 200 M gas (≈50 tx
FastPath/bloque) el envejecimiento del scheduler de 1 slot daba **+23,2 %** de
p99 en Ethereum (falsador fallaba); con 4 slots, +24,5 %; con **0,25 slot**,
**+7,2 %** (pasa). Se cambió `SCHEDULER_AGING_SLOTS` a 0,25 y se documentó la
dependencia con el gas limit.

### 3.4 Solana: límites de tamaño y CU

- Frontera legacy confirmada por RPC: 1232 B acepta (falla deserializar),
  1233 B rechaza (`decoded data too large: 1233 bytes (max: 1232 bytes)`).
- Tx v1 real de **4064 B** aceptada (memo 3800); el RPC rechaza 4200 B con
  `max: encoded/raw 5464/4096`. El modelo usa 4096 B como límite v1 ✓ (un
  tx v1 de 4064 B no cabe en el paquete legacy de 1232 B).
- Slot medido en devnet: **0,237 s** (26 slots en 6,17 s), más rápido que el
  nominal de mainnet de 0,4 s que usa el modelo. Con el slot medido, Lemur+
  (7,75 s) ocupa **32,7 slots** en vez de 19,4; la conclusión de que no cabe
  en el slot se refuerza.
- CU: bloques recientes consumen como mucho ~0,6–1,9 M CU de los 48 M
  disponibles y la tx máxima vista ~0,5 M CU (tope 1,4 M/tx) ✓.
- Tx real de 285 B con memo: fee 5 000 lamports, 437 CU; el memo de 3800 B:
  4 163 CU, fee 5 000 lamports.

## 4. Simulación recalculada

Semilla `0x6731305051433236`, 10 000 tx, ρ = 0,90, P-521 en Bitcoin, lote
SNARK 64, R_SOL 0,43, R_THRESH 0,38, aging 0,25 slot:

```
── bitcoin (unidades: vB) — ratio Aggregate/FastPath = 0.966
  (a) sin G10              297.84     593.28     301.27      300        0.0    1.675
  (b) G10 scheduling       297.84     593.28     301.27      300        0.0    1.675
  (c) G10 + agregación     297.84     593.28     301.27      300      124.7    1.675
  Δp99 scheduling: +0.00 %   Δp99 agregación: +0.00 %   (horizonte 3000.0 s)

── ethereum (unidades: gas) — ratio Aggregate/FastPath = 0.633
  (a) sin G10                6.61      14.26       6.63      105        0.0    1.399
  (b) G10 scheduling         6.58      15.29       6.63      105        0.0    1.434
  (c) G10 + agregación       6.09      11.89       6.02      105  2485968.8    1.405
  Δp99 scheduling: +7.23 %   Δp99 agregación: -16.59 %   (horizonte 1056.0 s)

── solana (unidades: CU) — ratio Aggregate/FastPath = 0.404
  (a) sin G10                0.21       0.40       0.21        0        0.0      NaN
  (b) G10 scheduling         0.21       0.42       0.21        0        0.0      NaN
  (c) G10 + agregación       0.21       0.42       0.21        0     183000.0      NaN
  Δp99 scheduling: +3.26 %   Δp99 agregación: +3.26 %   (horizonte 5.2 s)
```

Matriz de falsadores (15 filas): 10 PASA y 5 FALLA. Los 5 que fallan son los
mismos hallazgos que en la ronda anterior, con números actualizados:

| Falsador | Observado | Conclusión |
|---|---|---|
| coste Bitcoin SHRINCS-stateful | 18,0 % < 30 % | agregación de entradas no se justifica con SHRINCS |
| coste Bitcoin SHRINCS-stateless | 3,0 % < 30 % | igual, witness de 5 777 B domina |
| ledger Bitcoin SHRINCS-stateless | 3,0 % < 20 % | sin ahorro estructural |
| coste Solana (Lemur+ asíncrono) | 0,0 % < 20 % | fuera del slot por diseño |
| ledger Solana | 0,0 % < 20 % | las tx individuales siguen en el ledger |

Pasan: p99 en las tres cadenas (+0,0 / +7,2 / +3,3 %), coste y ledger
Ethereum (−95,3 % / −52,8 %), coste y ledger Bitcoin con P-521 (−32,1 %),
ratio de Solana (0,404), λ2 (mín. 1,437 en 360 ticks), regla de desactivación
de Ethereum (N = 1 ratio 3,02 ⇒ desactivar; N = 64 ratio 0,047).

Sensibilidad (mismas ejecuciones reales, `--json`):

| Escenario | ETH Δp99 sched | ETH Δp99 aggr | SOL Δp99 | SOL ratio | Falsadores fallan |
|---|---|---|---|---|---|
| ρ = 0,70 | +0,00 % | +0,00 % | +0,00 % | 0,404 | 5 |
| ρ = 0,85 | +4,53 % | −8,08 % | +0,00 % | 0,404 | 5 |
| **ρ = 0,90 (defecto)** | **+7,23 %** | **−16,59 %** | **+3,26 %** | **0,404** | **5** |
| ρ = 0,98 | +2,40 % | −51,92 % | **+23,86 %** | 0,404 | 6 (p99 SOL) |
| aging 1 slot | **+23,17 %** | −16,59 % | +3,26 % | 0,404 | 6 (p99 ETH) |
| aging 4 slots | **+24,53 %** | −16,59 % | +3,26 % | 0,404 | 6 (p99 ETH) |
| `--btc-scheme shrincs-stateless` | +7,23 % | −16,59 % | +3,26 % | 0,404 | 5 |
| `--sol-vectorized` | +7,23 % | −16,59 % | +0,00 % | 0,404 | 5 |
| `--eth-batch 4` | +7,23 % | −13,95 % | +3,26 % | 0,404 | 6 (coste ETH en el límite) |
| `--eth-batch 1` | +7,23 % | **+5702 %** | +3,26 % | 0,404 | 9 |
| R_SOL = 0,36 | +7,23 % | −16,59 % | +1,41 % | **1,381** | 6 (ratio SOL) |

## 5. Verificación local

```
$ cd ~/cold_wallet_points/crates/g10-pqc-optimizer
$ RUSTC_WRAPPER= cargo test --offline
test result: ok. 56 passed; 0 failed; ...   (lib: 55 → 56 con el test de fórmula de peso)
test result: ok. 3 passed; 0 failed; ...    (bin g10_testnet_probe)
test result: ok. 2 passed; 0 failed; ...    (tests/falsifiers.rs)
$ RUSTC_WRAPPER= cargo clippy --offline --all-targets --all-features -- -D warnings
    Finished `dev` profile [optimized + debuginfo] ...
$ RUSTC_WRAPPER= RUSTDOCFLAGS="-D warnings" cargo doc --offline --no-deps --all-features
    Generated .../doc/g10_pqc_optimizer/index.html and 2 other files
$ RUSTC_WRAPPER= cargo fmt --all -- --check    # exit 0
```

## 6. Faucets: qué funcionó y qué no

| Red | Fuente | Resultado |
|---|---|---|
| Bitcoin testnet4 | SUBFROST overlay subtun0 `POST /v1/faucet` (sin API key) | 0,05 tBTC en cola → confirmado en bloque 167818 |
| Bitcoin testnet4 | mempool.space faucet | requiere cuenta (Sign up); no usado |
| Bitcoin testnet4 | BTQ faucet (`btq-faucet.netlify.app`) | sitio dado de baja (Netlify 404) |
| Ethereum Sepolia | Alchemy faucet | bloqueado: «Insufficient balance! You need at least 0.001 ETH on Ethereum Mainnet» |
| Ethereum Sepolia | PoW faucet (pk910) | arrancó a ~70 H/s en el navegador headless; mínimo 0,05 SepETH, inviable en tiempo razonable |
| Ethereum Sepolia | bitaps faucet | requiere resolver un captcha; no se intentó resolverlo |
| Ethereum Sepolia | Chainstack/QuickNode/Google | requieren cuenta/API key/login |

Conclusión: la única red donde no se pudo enviar tx firmada es Sepolia. La
tx de testnet4 y las de devnet cubren el camino de firma/broadcast; en Sepolia
el gas del modelo se validó por `eth_estimateGas` y por el `gasUsed` real de
tx de datos ya minadas.

## 7. Límites y siguientes pasos

- BIP-360 sigue en draft: en testnet4 no hay salidas P2MR (0 en la muestra) y
  el adaptador Bitcoin opera con tamaños esperados de firma; la única
  validación real de peso fue con P2WPKH (fórmula base/witness común).
- No hay verifier PQC desplegado en Sepolia ni en devnet: los CU/gas de
  Falcon-512, ML-DSA-44 y XMSS siguen siendo valores publicados, no medidos en
  esta ronda. Siguiente paso posible: desplegar `solana-falcon512` en devnet
  (requiere `cargo-build-sbf`) y un verificador de prueba en Sepolia con una
  wallet con fondos.
- El probe no envía transacciones; la firma de testnet4 se hizo con
  `qwallet-testnet` (CLI del cold wallet) y la de devnet con `solana transfer`.
- Los ámbitos Sepolia/Glamsterdam (EIP-7976/8037/7935) cambiarán el gas de
  mainnet cuando se active; el código conserva el constructor EIP-7623 para
  comparar y el README documenta ambos.

## 8. Reproducción

```bash
cd /home/aethel117/cold_wallet_points/crates/g10-pqc-optimizer
RUSTC_WRAPPER= cargo test --offline
RUSTC_WRAPPER= cargo clippy --offline --all-targets --all-features -- -D warnings
cargo run --release --bin g10_testnet_probe -- --btc-tx 824cd93d56d4859ddba7d47bcd8c39a64f2ac50f1166fc2b98be20da3fef2b85 \
  --sol-tx 4exXQx6xaShCheHkVF1xNZ9LAAXk54DJwCgbPHdtfCmKoJ6viNRdzwcpRH9PNG1gNL4VyYLkCczzonEYvXwY9XJ8
cargo run --release --bin g10_sim -- --json informe.json
```

- Código: `/home/aethel117/cold_wallet_points/crates/g10-pqc-optimizer/`
- Commit local: `482c66a` en `main`; `origin` sigue sin existir
  (`QuantumColdWallet/cold_wallet_points` → Repository not found), push fallido.
- Evidencia JSON de la sonda copiada junto a este informe:
  `evidencia G10 testnets probe.json`.
- Evidencia JSON de la sonda: `/tmp/g10_probe_full.json` (regenerable con el
  comando anterior).
- Nota: el push a `origin` sigue fallando porque
  `QuantumColdWallet/cold_wallet_points` ya no existe en GitHub; el commit de
  esta ronda queda en `main` local.
