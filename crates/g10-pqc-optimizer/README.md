# g10-pqc-optimizer

Co-procesador de scheduling espectral **G10** para agregación PQC en Bitcoin,
Ethereum y Solana. Implementa la Fase 0–5 del plan *ACTUALIZACION 22-12-26*:
núcleo G10, bucle de control 0,1 Hz, router PQC, adaptadores de cadena,
simulador de las tres configuraciones, matriz de falsadores y sonda de
verificación en testnets públicas.

Línea roja: **G10 se mantiene en 10 vértices y 24 aristas** (planar maximal,
3n − 6 = 24). Ningún módulo añade aristas; la comunicación extra se resuelve
modulando los 24 pesos.

## Estructura

```
crates/g10-pqc-optimizer/
├── src/
│   ├── topology.rs      G10Topology: 24 aristas, 16 caras, planarity_check()
│   ├── laplacian.rs     Laplaciano ponderado, Fiedler, λ2, R_ij efectiva
│   ├── control_loop.rs  bucle 0,1 Hz, relajación a φ⁻¹, doble buffer, despertar anticipado
│   ├── router.rs        ScheduleSignal → PqcRoute (FastPath / AggregateBatch / AggregateAsync)
│   ├── pqc/
│   │   ├── mod.rs       Lemur+ (IACR ePrint 2026/2054)
│   │   ├── bitcoin.rs   P2MR (BIP-360), P-521 / SHRINCS, peso y vsize
│   │   ├── ethereum.rs  lotes SNARK hash-based, Falcon/XMSS, Lemur+
│   │   └── solana.rs    SIMD-0714/0742/0759, ventanas vectorizadas, Lemur+ asíncrono
│   ├── metrics.rs       p50/p95/p99, brecha espectral, ledger, falsadores
│   ├── attest.rs        sobre G10PQC1: mensaje canónico y digest SHA-256 de (pk, firma ML-DSA-87, mensaje)
│   ├── lemur.rs         backend Lemur+ sobre árbol generador de G10 (ronda 2^13, modelo ePrint 2026/2054)
│   ├── lemur_real.rs    integración de Lemur real (lemur-rs vendorizado, perfil D256_K4, N=8192)
│   ├── aerie.rs         backend REAL ML-DSA-87 (Dovetail vendorizado, ePrint 2026/3543, N=8192)
│   ├── tetra.rs         grupo T ≅ A4 en Z^4 y benchmark ML-DSA-87 con/sin embedding
│   ├── sim.rs           simulador determinista (a/b/c) y matriz de falsadores
│   ├── bin/g10_sim.rs           CLI de simulación + exportación JSON
│   ├── bin/g10_testnet_probe.rs sonda en vivo contra testnet4 / Sepolia / devnet
│   ├── bin/g10_btq_probe.rs     sonda del router G10 sobre BTQ v0.6 testnet (nodo local)
│   ├── bin/g10_aerie_round.rs   ronda REAL de agregación ML-DSA-87 con Dovetail
│   ├── bin/g10_pqc_tx.rs        emisor de tx híbridas con atestación ML-DSA-87 (BTC/ETH/SOL)
│   ├── bin/g10_route_receipt.rs router G10 sobre las tx híbridas ya emitidas (F2)
│   ├── bin/g10_lemur_round.rs   ronda Lemur+ paramétrica de 2^13 sobre el árbol de G10 (F3)
│   ├── bin/g10_lemur_real.rs    ronda REAL de Lemur (lemur-rs) de 2^13 firmantes (F3-revisión)
│   └── bin/g10_tetra_bench.rs   benchmark tetraédrico ML-DSA-87 std vs T (F4)
├── vendor/lemur-rs/     Lemur real (github.com/lemur-sig/lemur, licencia MIT)
├── vendor/dovetail/     Dovetail real ML-DSA (github.com/a16z/dovetail, MIT OR Apache-2.0)
└── tests/falsifiers.rs  pruebas de integración de la API pública
```

## Verificación v1 (histórica)

v1 quedó congelada en el tag `v1-audit-frozen` (commit `c172533`). Recibos
históricos `G10PQC1` se verifican con `g10_verify_binding` (v1); no se
migran a v2 y no se emiten recibos nuevos v1.

La atestación híbrida se verifica sin confiar en el software que la emitió:

1. **Compromiso on-chain.** Localizar en los datos de la tx nativa el payload
   `G10PQC1` (39 B binario: tag de 7 B + digest de 32 B; o 72 B ASCII
   `G10PQC1:<64 hex>` en el memo de Solana) y extraer el digest. Recalcular
   `SHA-256("G10PQC1-attestation-v1" || pk || firma || mensaje)` con los bytes
   del recibo y comprobar que coincide byte a byte.
2. **Recibo y firma ML-DSA-87.** Leer `message`, construir el mensaje canónico
   `G10PQC1|chain=…|from=…|to=…|amount=…|fee=…|ts=…|nonce=<16 hex>` con los
   metadatos del recibo y el nonce extraído del propio mensaje; exigir que
   ambos coincidan exactamente (una alteración de `chain`, `from`, `to`,
   `amount`, `fee`, `ts` o `nonce` invalida el recibo aunque la firma original
   siga siendo válida para el mensaje viejo). Comprobar `digest_hex`, que
   `fee_unit` sea `sat`/`wei`/`lamports` según la cadena, que `network`
   corresponda a la cadena y verificar `ml_dsa87_signature_hex` sobre
   `message` con `ml_dsa87_pubkey_hex` (ML-DSA-87: `ml-dsa 0.1.3` y
   `fips204 0.5.2`).

`g10_verify_binding` construye una atestación válida, la verifica y ejecuta
una batería de manipulaciones de metadatos; todas deben ser rechazadas
(`all_ok=true`):

```bash
cargo run --bin g10_verify_binding -- --json evidence/g10_verify_binding.json
```

## Verificación v2 (estándar)

G10PQC2 es el estándar hacia adelante. La verificación es reproducible por
terceros sin el código del proyecto:

1. **Obtener el payload on-chain** de la tx (mempool.space, RPC o nodo
   local): binario de 39 B `G10PQC2` (7 B) || digest (32 B), o memo ASCII de
   72 B `G10PQC2:<64 hex minúsculas>` en Solana.
2. **Reconstruir el mensaje canónico** desde el recibo JSON v2:
   `magic G10PQC2 || version || chain_id || network_id || fee_unit_code ||
   amount || fee || timestamp || from || to || nonce` (offsets exactos en
   [`docs/G10PQC2.md`](docs/G10PQC2.md) §2; `from`/`to` son bytes nativos,
   `nonce` son 32 B crudos).
3. **Recalcular** `SHA-256("G10PQC2-attestation-v1" || u16 len(pk) || pk ||
   u16 len(sig) || sig || u32 len(msg) || msg)` y comparar con el digest
   on-chain; si no coincide → rechazo.
4. **Verificar la firma ML-DSA-87** sobre el mensaje canónico con la pk del
   recibo (pk 2 592 B, firma 4 627 B).
5. **Verificar con dos implementaciones independientes**: `ml-dsa 0.1.3` y
   `fips204 0.5.2`; si una acepta y la otra rechaza → `SignatureDisagreement`
   (fallo). Un recibo G10PQC1 recibido por el verificador v2 devuelve
   `WrongSchema("G10PQC1")`.
6. Si todo pasa, el recibo es válido; el verificador devuelve
   `Result<VerifiedV2, VerificationError>` con códigos numéricos estables.

Comandos:

```bash
cargo run --bin g10_verify_binding_v2 -- --json evidence/g10_verify_binding_v2.json
# Emisión v2 (testnet; binarios independientes de v1):
cargo run --bin g10_pqc_tx_v2 -- --wallet <dir> --chain all --json recibo_v2.json
cargo run --bin g10_btc_batch_v2 -- --wallet <dir> --json batch2_v2.json
```

Alcance de auditoría y limitaciones conocidas:
[`docs/AUDIT_SCOPE.md`](docs/AUDIT_SCOPE.md),
[`docs/KNOWN_LIMITATIONS_V2.md`](docs/KNOWN_LIMITATIONS_V2.md). Feature
`mainnet` (con `--no-default-features --features mainnet`) excluye los
binarios v1; `testnet` es el default y permite v1+v2.

**Diseño e implementación G10PQC2** (`network` y `fee_unit` firmados,
`nonce` de 32 bytes crudos, importes `u128` y direcciones en bytes nativos):
[`docs/G10PQC2.md`](docs/G10PQC2.md); implementación en `src/attest_v2.rs`,
validada contra el vector normativo `7e58bb7c…eb05` byte a byte:

```bash
cargo run --bin g10_verify_binding_v2 -- --json evidence/g10_verify_binding_v2.json
```

## Comandos

```bash
cd crates/g10-pqc-optimizer
cargo test
cargo clippy --all-targets --all-features -- -D warnings
cargo doc --no-deps --all-features
cargo run --release --bin g10_sim -- --json informe.json
cargo run --release --bin g10_sim -- --help
# Sonda de testnets (no firma ni envía transacciones)
cargo run --release --bin g10_testnet_probe -- --help
cargo run --release --bin g10_testnet_probe -- \
    --btc-tx <txid> --sol-tx <firma> --json probe.json
# Emisión de tx híbridas con atestación ML-DSA-87 (firma y difunde)
cargo run --release --bin g10_pqc_tx -- --wallet <dir> [--chain all|bitcoin|ethereum|solana] \
    [--json recibo.json] [--dry-run] [--btc-feerate 1.0]
# Router G10 sobre el recibo de tx híbridas (F2)
cargo run --release --bin g10_route_receipt -- --receipt "<evidencia>.json" --json rutas.json
# Ronda Lemur+ de 2^13 firmantes sobre el árbol generador de G10 (F3)
cargo run --release --bin g10_lemur_round -- --n 8192 --json lemur.json
# Ronda REAL de Lemur con lemur-rs (D256_K4): keygen O(2^20), varios min/clave
cargo run --release --bin g10_lemur_real -- --n 8192 --unique 2 --json lemur_real.json
# Benchmark tetraédrico ML-DSA-87 std vs T en Z^4 (F4)
cargo run --release --bin g10_tetra_bench -- --n 8192 --json tetra.json
# Ronda REAL de agregación ML-DSA-87 con Dovetail (backend operativo de G10)
cargo run --release --bin g10_aerie_round -- --n 8192 --json aerie.json
# Sonda del router G10 sobre BTQ Core v0.6 testnet (requiere btqd -testnet local)
cargo run --release --bin g10_btq_probe -- --blocks 200 --tx <txid> --json btq.json
```

Opciones de `g10_sim`: `--seed`, `--n`, `--utilization`, `--alpha`,
`--btc-scheme`, `--eth-batch`, `--btc-batch`, `--r-sol`, `--r-thresh`,
`--aging-slots`, `--sol-vectorized`, `--json`.

## Modelo

- **G10 uniforme** (pesos a 1): λ2 = 1,873710; R de arista media = 0,3750
  (rango 0,2608–0,4615). Certificado de planaridad: 16 caras triangulares
  orientadas, cada arista dirigida una vez, Euler = 2, conectado, 3n − 6 = 24.
- **Bucle de control**: `tokio::time::interval(10 s)` con despertar anticipado
  si λ2 < 0,1 o cola > 128; relajación `w ← (1-α)w + α·target` con α = φ⁻¹;
  doble buffer con `RwLock` + generación atómica (`SharedState`).
- **Router** (pseudo-código del plan §4): Solana `R < R_SOL → FastPath`, si no
  `AggregateAsync`; BTC/ETH `R > R_THRESH → AggregateBatch`, si no `FastPath`.
  Umbrales por defecto: `R_SOL = 0,43`, `R_THRESH = 0,38` (calibrados en Fase 4
  con pesos de media 1).
- **Peso Bitcoin** (BIP-141): `weight = 4·base + witness + 2` (marker/flag
  SegWit pesa 1 WU/B) y `base = 8 + compact(in) + Σ(36+4+1+scriptSig) +
  compact(out) + Σ(8+1+scriptPubKey)`. Corregido con una tx real de testnet4.
- **Scheduler**: prioridad por clase + resistencia + distancia de Fiedler, con
  envejecimiento de 0,25 slot (`SCHEDULER_AGING_SLOTS`). Con prioridad estricta
  el falsador de p99 de Ethereum falló (+108,8 % a ρ = 0,70; +31,8 % con aging
  de 4 slots); con el gas limit real de Sepolia (200 M) 1 slot daba +23,2 % y
  0,25 slot deja el delta en +7,2 %.
- **Simulación**: 10 000 tx (30 % BTC / 40 % ETH / 30 % SOL), llegadas de
  Poisson con utilización 0,90 sobre el coste FastPath, colas por slot:
  BTC 600 s / 100 000 vB; ETH 12 s / 200 M gas (medido en Sepolia); SOL 0,4 s
  / 48 M CU. Determinista por semilla (`SplitMix64`).

## Datos de referencia usados

| Dato | Valor | Fuente |
|---|---|---|
| P2MR output | 43 B (172 WU), scriptPubKey 34 B | BIP-360 |
| Witness P2MR OP_CHECKSIG | 103 + 32·m (m ≤ 7), 105 + 32·m (m ≥ 8) | BIP-360 (calibración en tests) |
| SHRINCS | stateful 548–638 B; stateless 5 777 B; pk 48 B | BIP-360 / Waystone |
| P-521 en hoja P2MR | firma 140 B (DER 139 + sighash), hoja 67 B | estimación DER |
| Falcon-512 EVM | 3,9 M gas NIST-compliant; 1,55 M EVM-friendly | ZKNox / literatura 2026 |
| XMSS-TS | firma 3 116 B (hashing-opt), pk 52 B | Drake et al. |
| Calldata EVM | 64 gas/B (cero y no cero; EIP-7976, Glamsterdam) | EIP-7976 + medido en Sepolia |
| Prove hash-based en EVM | ~5 M gas + 100 KB calldata × 64 gas/B | STARK en Ethereum + medición |
| Bloque Ethereum | gas limit 200 M, slot 12 s (EIP-7935 tras Glamsterdam) | medido en Sepolia |
| Gas intrínseco ETH | 12 000 (auto), 15 000 (sin valor), 21 000 (con valor), ~204 600 (cuenta nueva) | medido en Sepolia (EIP-8037/2780) |
| Falcon-512 en Solana | 183 000 CU (clave preparada); 21 394 CU con SIMD-0714 | solana-falcon512 / SIMD-0714 |
| ML-DSA-44 en Solana | ~260 000 CU; firma 2 420 B; tx ~3,9 KB | mediciones 2026 |
| Límite tx Solana | 1232 B legacy (paquete); 4096 B tx v1 | medido en devnet |
| Lemur+ | 57 344 B (~56 KB) hasta 10⁶ firmantes; 7,75 s agregación; 0,29 s verificación con 2¹³ firmantes | ePrint 2026/2054 |

## Resultados por defecto (semilla 0x6731305051433236, n = 10 000, ρ = 0,90)

| Cadena | p99 (a) | p99 (b) | p99 (c) | Δp99 scheduling | Δp99 agregación |
|---|---|---|---|---|---|
| Bitcoin | 593,28 s | 593,28 s | 593,28 s | +0,0 % | +0,0 % |
| Ethereum | 14,26 s | 15,29 s | 11,89 s | +7,2 % | −16,6 % |
| Solana | 0,40 s | 0,42 s | 0,42 s | +3,3 % | +3,3 % |

Falsadores que **pasan**: p99 en las tres cadenas, λ2 ≥ 0,1 (mín. 1,437 en
360 ticks), coste/ledger Ethereum (−95,3 % / −52,8 %), coste/ledger Bitcoin
con P-521 (−32,1 %), ratio Aggregate/FastPath de Solana (0,404 ≤ 0,8), regla
de desactivación de Ethereum (N = 1 ratio 3,02 ⇒ desactivar; N = 64 ratio
0,047).

Falsadores que **fallan** (hallazgos, no defectos):

1. Bitcoin con SHRINCS (stateful 18,0 %; stateless 3,0 %) no alcanza el 30 %
   de reducción de vbytes por UTXO: el witness domina el peso y la agregación
   de entradas solo amortiza el overhead no-witness. La agregación de entradas
   solo se justifica con P-521 (32,1 % a lote 8; 36–37 % a lotes mayores).
2. Solana: la agregación asíncrona (Lemur+) no reduce el CU de la ruta crítica
   ni el crecimiento del ledger; su valor es de estado final del slot. El
   falsador aplicable es el ratio Aggregate/FastPath (0,404 con R_SOL = 0,43;
   con el valor inicial 0,36 daba 1,381 y fallaba).

## Verificación en testnets (g10_testnet_probe)

| Cadena | Red | Comprobado en vivo |
|---|---|---|
| Bitcoin | testnet4 | límite 4 000 000 WU; 0 salidas P2MR (BIP-360 draft); tx real P2WPKH de 222 B / 561 WU / 141 vB con base 113 B y witness 107 B = fórmula del modelo |
| Ethereum | Sepolia | chainId 11155111; gas limit ~200 M; slot 12 s; calldata 64,04 gas/B (cero = no cero); transferencias 12 000 / 15 000 / 21 000 / ~204 600 gas |
| Solana | devnet | slot medido ~0,24 s (mainnet nominal 0,4 s); frontera legacy 1232 B (1233 rechazada); tx v1 real de 4064 B aceptada; CU por bloque ≤ 48 M; tx real 285 B / 437 CU |

Resultados de `g10_testnet_probe` en la última ejecución: **16 PASA, 0 FALLA,
3 INFO**. Las INFO cubren lo que no se puede medir en testnet: envío firmado en
Sepolia (sin fondos), tiempo de slot de mainnet y verificación PQC en devnet
(no hay programa verificador desplegado). Detalles y evidencia en
`resultados cold_wallet_points_G10_testnets.md`.

## Emisión híbrida ML-DSA-87 (g10_pqc_tx)

`g10_pqc_tx` emite transacciones nativas válidas en Bitcoin testnet4,
Ethereum Sepolia y Solana devnet con una atestación ML-DSA-87, **sin
modificar el código original de BTC/ETH/SOL**: enlaza el crate
`quantum-wallet` como librería (sin editar `src/`) y reutiliza
`DilithiumKeyPair` (ML-DSA-87: pk 2 592 B, firma 4 627 B),
`generate_master_keys`/`classical_for`, `address::*`,
`chains::bitcoin::BitcoinTx`, `chains::ethereum::EthereumTx` (campo `data`
ya público) y `rpc::{bitcoin,ethereum,solana}`.

Formato del sobre `G10PQC1`:

```text
mensaje   = "G10PQC1|chain=<c>|from=<f>|to=<t>|amount=<a>|fee=<f>|ts=<u>|nonce=<hex>"
firma     = ML-DSA-87(mensaje)                         (4 627 B, en el recibo)
pubkey    = ML-DSA-87 pubkey                           (2 592 B, en el recibo)
digest    = SHA-256("G10PQC1-attestation-v1" || pubkey || firma || mensaje)
payload   = "G10PQC1" || digest                        (39 B; 72 B ASCII en memo SOL)
```

Por qué el compromiso de 32 B y no la firma completa on-chain: ML-DSA-87
ocupa 7 219 B (pk + firma). Una tx de Solana no pasa de 4 096 B (ni la firma
sola cabe); en Bitcoin una inscripción taproot de 7 219 B en witness costaría
~1 850 sat a 1 sat/vB (vs 160 sat del híbrido) y en Ethereum 7 258 B de
calldata a 64 gas/B son ~464 k gas (vs 14 655 gas). El recibo JSON permite
verificar en dos pasos: digest on-chain == SHA-256(dominio||pk||firma||mensaje)
y `ML-DSA-87 verify(pk, mensaje, firma)` (el binario lo hace automáticamente).

Resultados reales (wallet de prueba, seed en scratch, no en el repo):

| Cadena | TxID | Tamaño | Fee | Estado |
|---|---|---|---|---|
| Bitcoin testnet4 | `f595df2b…30d043` | 241 B, 637 WU, 160 vB | 160 sat (1,0 sat/vB) | confirmada, bloque 167827 |
| Ethereum Sepolia | `0x28428d69…0ecffcd` | 150 B, gasUsed 14 496 | 0,00000685 ETH pagados (eff. 0,472 gwei; priority 0,01 gwei) | confirmada, bloque 12 393 885 |
| Solana devnet | `3zXH8E2p…DMLez` | 241 B | 5 000 lamports (mínimo del protocolo) | confirmada, slot 536087743, 287 CU |

Comparativa de fee: BTC 160 sat frente a los 1 000 sat / 141 vB (7,09 sat/vB)
de la ronda anterior (−84 % de fee total, 1,0 sat/vB); Ethereum 14 496 gas
frente a ~476 k gas de la atestación completa en calldata (−97 %); Solana en el
suelo del protocolo (5 000 lamports) frente a 10 000–15 000 lamports para
trocear pk + firma en 2–3 tx. En Sepolia la primera tx (`0xf0055130…`) quedó
pendiente al subir la base fee por encima de su `maxFee`; se reemplazó con el
mismo nonce usando `--eth-fee-mult 1.6 --eth-priority-wei 10000000`. Detalles
en `resultados cold_wallet_points_G10_PQC_txs.md` y el recibo con las firmas
completas en `evidencia G10 PQC txs.json`.

## Fases F2–F4: router sobre tx reales, Lemur+ y benchmark tetraédrico

- **F2 `g10_route_receipt`** sobre el recibo `evidencia G10 PQC txs.json`:
  BTC → `AggregateBatch` (R = 0,4449), ETH → `AggregateBatch` (R = 0,4262),
  SOL → `FastPath` (R = 0,3320) con estado uniforme y umbrales por defecto.
  Lote determinista de 1 000 tx por cadena: ratios Aggregate/FastPath
  BTC 1,062 · ETH 1,114 · SOL **0,435 ≤ 0,8** (no se desacopla de Solana).
- **F3 `g10_lemur_round`**: ronda de 2^13 = 8 192 firmantes → 57 344 B
  (≤ 56 KiB) y 7,75 s (≤ 7,75 s), verificación 0,29 s; árbol generador de
  9 aristas, todas dentro de las 24 de G10 (altura 2 desde Malkut); reparto
  multi-hop por 10 vértices en 3 niveles. Modelo paramétrico de ePrint
  2026/2054 (no se reimplementa la criptografía de Lemur+).
- **F4 `g10_tetra_bench`**: N = 8 192 claves y firmas ML-DSA-87 reales por
  variante (`DilithiumKeyPair`, FIPS 204), todas verificadas (8 192/8 192) y
  con tamaños exactos 2 592 B / 4 627 B. `T ≅ A4` se implementa como 12
  matrices monomiales 3×3 con det +1 que preservan el tetraedro, embebidas
  como `diag(m,1)` en GL(4,Z). Reducción con T: tamaño agregado **0,00 %**,
  tiempo de agregación **0,00 %** (la ronda Lemur+ es idéntica: 57 344 B /
  7,75 s); falsador **FALSADO** (< 10 %) → `T` se relega a la capa de
  identidad geométrica. Tiempos locales (perfil debug): keygen ≈ 2,27 ms,
  firma ≈ 4,0–4,1 ms, verificación ≈ 2,0 ms por firma, sin diferencia
  significativa entre variantes.

### F3 revisión: Lemur real (`g10_lemur_real`, lemur-rs vendorizado)

`src/lemur_real.rs` y `bin/g10_lemur_real.rs` sustituyen el modelo paramétrico
de Lemur+ por **criptografía real** de Lemur (`lemur-rs`, commit `0a32529`,
MIT, perfil embarcado `D256_K4`: d=256, k=4, τ=20, N=1024) para la ronda de
N = 8 192 firmantes (2 claves reales replicadas, igual que el bench oficial;
la agregación no materializa 8 192 aperturas HVC para caber en 7 GB de RAM y
se verifica su equivalencia byte a byte con `lemur_aggregate` en N=16).
Medido en esta máquina (2 vCPU), salida real:

| magnitud | Lemur real (D256_K4) | modelo Lemur+ (ePrint 2026/2054) | desviación |
|---|---|---|---|
| tamaño agregado N=8192 | **213 108 B** (pred. codec 213 081 B) | 57 344 B | **+271,63 %** |
| agregación N=8192 | **167,850 s** (intento 2) | 7,75 s | **+2065,81 %** |
| verificación agregada | 0,943 s (verificada, roundtrip OK) | 0,29 s | — |
| keygen por clave | 4 134,6 s / 3 967,2 s | — | — |
| firma individual con estado | 0,03 s (80 064 B) | — | — |
| pk | 2 752 B | — | — |

**Falsador F3 (≤ 57 344 B y ≤ 7,75 s): FALLA en tamaño y en tiempo** con
Lemur real. El modelo Lemur+ (paper, sin implementación pública: la org
`lemur-sig` solo publica `lemur` y `lemur-anon`) no se sostiene como
backend operativo a 2^13 con la única implementación real disponible; el
tamaño real de 213 KB excede además los límites de tx de BTC (varios KB) y
de Solana (4 096 B) y de la ventana de 56 KiB del criterio original. Se
mantiene `g10_lemur_round` (modelo) solo como comparativa teórica y
`g10_lemur_real` como línea base ejecutable. Evidencia:
`evidencia G10 lemur_real.json`.

### Backend real ML-DSA-87: Dovetail (`g10_aerie_round`) y BTQ v0.6 (`g10_btq_probe`)

El plan pedía "Aerie" para ML-DSA-87, pero `a16z/aerie` (ePrint 2026/2501)
solo agrega Falcon; el paper ML-DSA de ePrint 2026/2936 (Zhang & Zhang) no
tiene código público. La implementación real disponible es **Dovetail**
(`a16z/dovetail`, ePrint 2026/3543, MIT OR Apache-2.0), vendorizada en
`vendor/dovetail`: proof de 106–117 KB para 256–65 536 firmas ML-DSA-44/65/87.
`src/aerie.rs` + `bin/g10_aerie_round` generan 8 192 claves ML-DSA-87
distintas con el cold wallet (FIPS 204, contexto vacío), pasan los límites
acotados de Dovetail (0 reemplazos), construyen el `Statement`, prueban y
verifican. Medido en 2 vCPU (release sin LTO):

| magnitud | valor real | paper (18 núcleos) |
|---|---:|---:|
| firmantes / claves distintas | 8 192 / 8 192 | 8 192 |
| prueba agregada | **113 080 B** (13,80 B/firma, 335,2×) | 113 178 B |
| prove | **43,489 s** | 0,726 s |
| verify | 2,775 s | 0,208 s |
| generación + firma (cold wallet) | 16,331 s | — |
| umbral tamaño ≤ 700 KB | **PASA** | — |
| umbral tiempo ≤ 1,5 s (2 vCPU) | **FALLA** (hardware) | — |

Dovetail es release de investigación **sin auditar** (`production_admitted:
false`). Frente a Lemur real (F3): 1,88× menos tamaño y 3,86× menos tiempo.
Una prueba de 113 KB no cabe en una tx estándar de BTC ni en Solana (4–8 KB);
el patrón operativo sigue siendo publicar el digest on-chain y la prueba en
un recibo/capa de datos (cabe en calldata de Ethereum: ~7,2 M gas a 64 gas/B).

**BTQ testnet v0.6.0 (Dilithium5, BIP-360 P2MR)**: `bin/g10_btq_probe`
consulta el nodo local `btqd -testnet` (el explorer no difunde:
`broadcast_disabled`). Se fondeó la dirección P2MR con el faucet PoW sin
captcha (tx `5b4dc620…`, 2 483 333 sat, bloque 37786), se firmó y difundió
un gasto P2MR real con el cold wallet (tx `c0dae09d…`, bloque 37807, 7 360 B,
vsize 578, weight 9 235, fee 5 000 sat, `is_dilithium: true`, modos [5];
cambio P2MR 1 478 333 sat) y se muestrearon 200 bloques (37 696–37 895):
intervalo medio 65,73 s, p95 196 s, p99 275 s, 270 tx observadas (máx 5 por
bloque), peso máximo 238 569 WU de 8 000 000 WU (2,98 %). Router G10 sobre
esas 270 txid reales: FastPath 65, AggregateBatch 205, ratio 3,154.
**Edgenet Solana (SIMD-0759)**: RPC `https://edgenet.solana.com` vivo
(`5.0.0-alpha.2`, feature-set 1495167912); envío real de tx v2 ML-DSA-44
pendiente de SDK experimental. `pq-orbit`/EIP-8288 son Q1 2027 sin testnet
pública. Evidencias: `evidencia G10 aerie_round.json`,
`evidencia G10 btq probe.json`, `evidencia G10 btq explorer.json`,
`evidencia G10 btq chain stats.json`.

### Fase 0 del plan 22-12-26: verificación de dependencias PQC

Ejecutada sobre clones en scratch (commits y salidas en `evidence/g10_fase0.json`):

- **qsag** (`emberian/qsag @ 98878d53`): compila en release (Rust 1.99.1);
  3/5 tests de `mldsa_threshold` pasan (los dos Shamir de 18/64 custodios se
  filtraron por coste). Ejemplo 2-de-3 **ML-DSA-87**: pk 2 592 B, firma
  4 627 B (formato FIPS 204), verificada por el verificador independiente
  RustCrypto `ml-dsa 0.1.3` (`verify_with_context=true`; ctx/mensaje
  alterados y ctx vacío fallan). Firma threshold medida: **57–66 s** en
  2 vCPU; funcional pero no apta como motor online.
- **lattice-hd-wallets** (`p-11/lattice-hd-wallets @ 461a5ed9`): 35 tests
  ML-DSA pasan sin Python, pero **solo ML-DSA-44**; Raccoon-G exige puente
  Python `thrc-py` (no ejecutado).
- **qp-rusty-crystals-hdwallet** (`Quantus-Network/qp-rusty-crystals @
  5444a5f`, 4.1.1): 56 tests lib pasan y soporta **ML-DSA-87** por defecto;
  una semilla BIP-39 deriva claves ML-DSA-87 deterministas para BTC
  (`m/44'/0'/0'/0'/0'`), ETH (`m/44'/60'/0'/0'/0'`) y SOL
  (`m/44'/501'/0'/0'/0'`) (pk 2 592 B, firma 4 627 B, verify true).
- Dovetail ya estaba verificado en la ronda anterior (113 080 B / 43,489 s
  a N=8192 en 2 vCPU).

Siguiente cuello de botella: Fase 2 (elegir y medir TALUS o
`threshold-ml-dsa` frente a los 57–66 s de qsag) y Fase 1 (integrar
qp-rusty-crystals-hdwallet en G10; no usar lattice-hd-wallets para
ML-DSA-87).

### Plan 22-12-26 actualizado — prioridades 1–4 (TALUS, HD, tamaños Dovetail, fast-ml-dsa)

Salidas reales en `evidence/` (detalle en
`resultados cold_wallet_points_G10_prioridades_1-4.md`):

- **TALUS-MPC ML-DSA-87** (`talus-layer/` → `g10_talus_bench`, vendor
  `vendor/talus-{core,mpc}`, commit `0df74b8`, Apache-2.0): 3-de-5 en 2 vCPU;
  firma online media **4,382 ms** (p50 4,208; p95 5,154; rango 4,067–5,267),
  keygen 1 340,97 ms, preprocesamiento **100 551 ms** (1 intento BCC); pk
  2 592 B, firma 4 627 B; verificada por `ml-dsa 0.1.3` independiente y
  mensaje alterado rechazado. Falsador MPC ≤50 ms: **PASA**. `talus-tee` no
  existe en el repo publicado; TEE no medible. El cuello real es el
  preprocesamiento offline (54–101 s por entrada en 2 vCPU).
- **Capa HD ML-DSA-87** (`hd-layer/` → `g10_hd_integration`, `vendor/qp-*`
  de `qp-rusty-crystals-hdwallet 4.1.1`): una semilla BIP-39 → BTC/ETH/SOL
  (`m/44'/0'/0'/0'/0'`, `m/44'/60'/0'/0'/0'`, `m/44'/501'/0'/0'/0'`),
  pk 2 592 B, firma 4 627 B, `verify_qp=true`, verificación independiente
  `fips204 0.5.2=true`, `deterministic=true`; ~18 ms/cadena. El crate
  publicado fija `serde=1.0.228`, `thiserror=2.0.18`, etc.; añadirlo al
  `Cargo.toml` principal forzaba downgrade global y recompilar
  `dovetail-proof-prover` (~35 min), por eso la capa es un workspace propio
  con el vendorizado de pines relajados (solo `Cargo.toml`; código intacto).
- **Tamaños Dovetail reales** (`g10_dovetail_sizes.json`, `--n 256|512|1024`):
  prueba **108 136 B** (256), **109 681 B** (512), **109 612 B** (1024),
  **113 080 B** (8 192), todas `verified=true`. Corrige el plan: 4 627 B es
  el tamaño de una firma ML-DSA-87, no de la prueba Dovetail; la prueba es
  ~108–113 KB total. 256 firmas ocupan 108 KB (<2 MB; ~6,92 M gas de
  calldata a 64 gas/B), así que Dovetail es viable on-chain en Ethereum
  para lotes pequeños/medianos; el patrón recomendado sigue siendo digest
  G10PQC1 de 39 B on-chain + prueba completa en recibo/capa de datos.
- **fast-ml-dsa 0.1.1** (`sign-layer/` → `g10_sign_individual`, commit
  `d39b757`): ML-DSA-87 con AVX2 local (sin AVX-512): keygen 459,8 µs,
  firma caliente **181,4 µs**, firma fría **703,1 µs**, verify 422,3 µs;
  verificada por `ml-dsa 0.1.3` independiente; umbral firma ≤1 ms:
  **PASA**.
- Prioridad 5 (T como identidad [C]) se mantiene documentada; prioridad 6
  (RutticeQCD/GEM+CSM) no ejecutada.

### Plan 22-12-26 v3 — prioridades A–F

- **A (pool TALUS)** (`talus-layer/bin/g10_talus_pool`): productor en
  segundo plano + consumidor online; 2 entradas BCC medidas:
  99 006 ms y 101 060 ms (intentos [1,1]); firmas online 11,3/4,3 ms;
  amortizado 100 033 ms/firma en 2 vCPU → extrapolado 25 008 ms/firma en
  8 vCPU (escalado lineal 4×; no hay 8 vCPU locales). Falsador ≤50 ms:
  **FALLA**; TALUS-MPC queda para custodia/baja frecuencia, no alta
  frecuencia. Verificado con `ml-dsa 0.1.3`.
- **B (TALUS-TEE/seguridad)**: `main` `0df74b8`, ramas `gh-pages`, `main`,
  `release/refactor`, tag `v0.1.0` sin assets; **no existe crate
  `talus-tee`** en ninguna rama/release. El ataque ePrint 2026/1386
  (Niot) ataca arXiv v1–v2; el README del commit actual dice que v4 quitó
  Feldman y v5 cerró el reuso cruzado de nonces; persisten la hipótesis
  sobre fuga de `s2` y el cap de firmas por clave; sin auditoría externa.
- **C (Dovetail on-chain)**: `distinct_keys` = `signers` confirmado en
  256/512/1024/8192 (`distinct_keys_verified=true`); decisión híbrida:
  G10PQC1 (39 B) on-chain + prueba off-chain por defecto; prueba completa
  en calldata de Ethereum viable ≤8192 firmas (~6,92–7,24 M gas a
  64 gas/B, estimación); en Bitcoin siempre digest on-chain.
- **D (HD memoria)**: `hd-layer` 4/4 tests, incluidos rechazo de rutas de
  17 segmentos y >256 bytes; `SensitiveBytes32/64` y `Keypair`/`SecretKey`
  sin `Clone`, `ZeroizeOnDrop` activo; solo derivación endurecida.
- **E (verificación fast-ml-dsa)**: firma aceptada por `ml-dsa 0.1.3` **y**
  `fips204 0.5.2`; mensaje alterado rechazado por ambos; fixture releído
  verificado; 174,6 µs caliente / 639,7 µs fría; ≤1 ms PASA.
- **F (RutticeQCD)**: no ejecutada (opcional; observable geométrico
  pendiente).

### Plan 22-12-26 v4 — prioridades 1–4

- **1 (talus-tee)**: clon completo (26 commits, ramas `gh-pages`, `main`,
  `release/refactor`, tag `v0.1.0` sin assets): no hay crate `talus-tee` en
  ninguna rama/commit/release ni en crates.io; no medible. Evidencia:
  `g10_talus_tee_search.json`.
- **2 (Dovetail multi-núcleo)**: sin host de 8 vCPU; medido 1 vs 2 hilos:
  `prove` 61,470 s vs 43,489 s (speedup 1,413×, eficiencia 70,7 %), prueba
  113 080 B, verify 2,603/2,775 s. Extrapolación optimista a 8 vCPU de esta
  máquina: ~10,87 s (>5 s); `medido_en_8vcpu=false` en
  `g10_dovetail_8vcpu.json`; sigue pendiente host real ≥8 vCPU.
- **3 (motor único)** `engine/g10_signing_engine`: una semilla BIP-39 →
  BTC/ETH/SOL; qp HD deriva el keypair y fast-ml-dsa importa su clave
  expandida FIPS 204 (pk_qp==fast=true en las tres): firma caliente media
  130,96 / 205,00 / 127,25 µs, p95 182,44 / 264,34 / 172,31 µs; verify
  `ml-dsa 0.1.3` y `fips204 0.5.2` true; determinista; `all_ok=true`.
- **4 (bwang729/ml-dsa-threshold)** `threshold-layer/g10_threshold_fallback`:
  2-de-3 ML-DSA-87; 62/100 éxitos (0,62); intento por fiesta 64,913 ms;
  esperado 104,698 ms/firma → falsador ≤100 ms **FALLA**; descartado para
  alta frecuencia (dos rondas de red + 44 193 B por intento no incluidos).
  Firma aceptada por `ml-dsa 0.1.3` y `fips204 0.5.2`.
- **5 (RutticeQCD)**: no ejecutada (opcional).

### Plan 22-12-26 v5 — prioridades 1–4 y propuesta TEE

- **1 (confium-tc-ml-dsa 0.10.19)** `confium-layer/g10_confium_threshold`
  (40 runs, ML-DSA-87, 2 vCPU; verificado por `ml-dsa 0.1.3` y `fips204
  0.5.2`): esquema principal 5 rondas 2-de-3 mediana **12,510 ms** / 3-de-5
  **26,504 ms** (dealer 3,8/5,5 ms) — pero su `SECURITY.md` dice que **una
  firma permite a un participante recuperar s1, s2 y t0**; no apto para
  producción. Módulo `talus` one-round (preprocesador software): 2-de-3
  preprocess_batch(16) 27,266 ms + online **11,184 ms** = 38,45 ms total;
  3-de-5 41,186 ms + 14,483 ms = 55,67 ms; 38 intentos BCC en ambos;
  falsador ≤500 ms PASA. Es un enclave modelado en software, sin auditar.
- **2 (qp-rusty-crystals-threshold PR #74)** 2-de-3 ML-DSA-87: keygen
  4,297 ms; 20 firmas completas con reintentos: mediana **94,123 ms**,
  media 104,323, máx 250,200 ms; verificado por ambos verificadores;
  falsador ≤500 ms PASA. **GPL-3.0**, solo en el merge del PR #74 (no en
  master), pila antigua (dilithium 2.5.0); no vendorizado. Se elige
  confium `talus` para el prototipo (1 ronda, total ~41 ms).
- **3 (Dovetail ≥8 vCPU)**: sin host ≥8 vCPU; se mantiene la medición
  local 1/2 hilos (61,470/43,489 s) y la extrapolación etiquetada ~10,87 s;
  pendiente real.
- **4 (motor + threshold)** `engine/g10_signing_engine_threshold`: una
  semilla → BTC/ETH/SOL (individual 196,3/446,4/242,5 µs medias, p95
  254,6/702,1/310,1 µs; verify doble; `all_ok=true`) + threshold BTC 2-de-3
  confium `talus`: dealer 3,918 ms, preprocess 30,542 ms (45 intentos),
  online **10,918 ms**, total **41,460 ms** ≤500 ms; pk coincide;
  verificado por `ml-dsa 0.1.3` y `fips204 0.5.2`.
- **Propuesta TALUS-TEE propia**: no ejecutada (sin hardware TEE; confium
  modela el enclave en software y no es TALUS-TEE; sería protocolo nuevo
  sin auditar).
- **5 (RutticeQCD)**: no ejecutada.

### Plan 22-12-26 v6 — motor threshold, qstate y modelo de amenazas

- **1 (motor threshold)** `confium-layer/src/bin/g10_threshold_engine.rs`:
  módulo `talus` one-round (confium-tc-ml-dsa 0.10.19), 2-de-3 y 3-de-5
  ML-DSA-87, 10 firmas por configuración (preprocess_batch(16) + online):
  2-de-3 total mediana **39,205 ms** / p95 53,696 ms (pre 28,373 + online
  13,480); 3-de-5 **50,644 ms** / p95 55,782 ms (pre 34,640 + online
  14,509); verify `ml-dsa 0.1.3` y `fips204 0.5.2` true; falsador ≤100 ms
  PASA en reposo. Bajo carga concurrente de compilación: 103,0 / 138,5 ms
  (>100 ms) → CPU-bound, sin margen bajo contención.
- **2 (Dovetail ≥8 vCPU)**: sigue bloqueado (sin host ≥8 vCPU); se mantiene
  la evidencia local 1/2 hilos y la extrapolación etiquetada.
- **3 (qstate 0.1.1, MIT)**: `qstate-layer/g10_qstate_eval`. El repo
  `github.com/Mattbusel/qstate` da 404 y `qstate-adapters` no está en
  crates.io; se evaluó el núcleo y puertas de digest application-level
  simuladas BTC/ETH/SOL. Suite ML-DSA-87 + SLH-DSA-SHAKE-256f: firma
  híbrida mediana **759,311 ms** (media 756,692; máx 834,091), verify
  21,389 ms; keygen 5 claves 267,983 ms; firma 54 485 B, autorización
  54 486 B (3-de-5 = 163 458 B). 3-de-5 serial 2 108,730 ms / paralelo
  2 vCPU 2 069,968 ms; verify 59,541 / 39,425 ms; t−1 y mensaje alterado
  rechazados; puertas BTC/ETH/SOL OK (firma ~2,1–2,2 s, verify ~58–62 ms).
  Falsador "firma híbrida >500 ms" **FALLA**: no viable alta frecuencia en
  2 vCPU; t-de-n no es threshold y multiplica tamaño/cómputo por t.
- **4 (RutticeQCD)**: no ejecutada (opcional).
- **5 (modelo de amenazas confium + ePrint 2026/1386)**:
  `g10_confium_threat_model.json`. SECURITY.md: el esquema principal de
  5 rondas filtra `c·s1`, `c·s2`, `c·t0` y una firma recupera `s1/s2/t0`
  (no producción). Módulo `talus`: `TalusKeyShare` no retiene `s2/t0`;
  el preprocesador software oculta `LowBits(w)` (solo publica `w1`) y el
  `combine` inspecciona `z` candidatas (abortadas no se difunden); pero
  **no documenta límite de firmas por clave, cuota ni rotación**
  (solo `MAX_SIGN_ATTEMPTS=256` por llamada; shares estáticas de por vida)
  y no hay prueba formal ni auditoría. Falsador del plan → **NO APTO para
  producción**; solo prototipo.

### Plan 22-12-26 v7 — qp-threshold auditado, cap/refresh/blame, talus-pqc.org

- **0 (https://talus-pqc.org/)**: HTTP 200. TALUS actual (v4/v5) es **dos
  rondas online**, comité 2T−1, **cap de firmas por clave en nonce ledger**,
  rotación obligatoria, **re-sharing proactivo de s1** (zero-share Shamir
  en una ronda, preserva pk) y **blame** que dispara reemplazo de clave;
  TALUS-TEE es ejemplo contrastante, no propuesto; no hay crate talus-tee.
  El módulo `talus` de confium es una variante de una ronda con enclave
  software, no TALUS completo. Evidencia: `g10_talus_site_check.json`.
- **1 (qp-threshold auditado)** `g10_qp_threshold_audited` (PR #74,
  GPL-3.0, no en master; 20 runs por configuración): 2-de-3 keygen
  5,593 ms, mediana **32,115 ms**, p95 54,818, media 32,895, máx 81,638
  (PASA ≤500 ms); 3-de-5 keygen 3,089 ms, mediana **237,893 ms**, p95
  **686,802 ms** (>500), media 341,288, máx 754,251 (mediana PASA, p95 no);
  verify `ml-dsa 0.1.3` + `fips204 0.5.2` true; fixtures externos true.
  Auditoría: el PDF en el PR es Neodyme (15-dic-2025, Dilithium+HDWallet,
  no threshold); HashCloak publica caso de estudio (30-oct-2026) de
  threshold ML-DSA-87 + DKG con hallazgo crítico corregido vía DKG
  Mithril; su PDF no está en el PR; README declara signing/DKG auditados y
  resharing no auditado; docs.quantus lista Hashcloak threshold in progress.
- **2 (cap/refresh/blame)** `confium-layer/src/bin/g10_threshold_with_refresh`:
  cap N=3 respetado (4.ª firma bloqueada), refresh Herzberg de shares con
  `refresh.rs` de confium: 2-de-3 mediana **3,977 ms** (máx 4,913);
  3-de-5 mediana **9,912 ms** (máx 15,129); pk preservada; firmas
  post-refresh verificadas por ambos verificadores; mezcla stale+nuevo
  rechazada; blame identifica al desviado (2-de-3: 1 de 3 subconjuntos;
  3-de-5: 4 de 10) y dispara rotación obligatoria; `all_ok=true`.
  Caveat: enclave software, sin auditoría; cap/rotation/blame son de la
  capa G10; SECURITY.md dice "no proactive refresh" pero el crate incluye
  `src/refresh.rs`.
- **3 (Dovetail 16 núcleos)**: sigue bloqueado (sin host de 16 núcleos);
  se mantiene la evidencia local y la extrapolación etiquetada.
- **4 (vultisig/ml-dsa-tss)** `g10_vultisig_arch.json`: Go, commit
  `502f0e86`, 92 tests, **sin licencia** (license null); InitKeyRotation
  con ModeResharePreservePK, resharing R1/R2/R3, test determinista
  post-reshare; solo referencia de arquitectura, portable a Rust; no se
  copia código.
- **5 (RutticeQCD)**: no ejecutada (opcional).

### Plan 22-12-26 — testnet v10: batch2/consolidación BTC, verify on-chain ETH, ML-DSA-44 v2 SOL

- **BTC testnet4** (todo confirmado bloque **168 135**):
  - `batch2` `3b829e7d…`: 1 input, OP_RETURN de 71 B (tag `G10PQC1` +
    2 digests de 32 B), 274 B, 766 WU, 192 vB, fee **192 sat** →
    **96 sat/firma** (−40 % vs 160 sat); falsador <120 sat **PASA**.
  - `split20` `f5557c1c…` (730 sat, 20×3 000 sat), `consolidate20`
    `da9e66bd…` (1 399 sat, 20-in-1-out) y `batch2` encima (192 sat):
    (1 399+192)/2 = **795,5 sat/firma > 200** → falsador **FALLA**;
    consolidación no rentable en testnet4 (consume 20 UTXO y solo financia
    una tx posterior).
- **ETH Sepolia**: desplegado `ZKNOX_dilithium87` (ETHDILITHIUM rama
  `mldsa87`, `d46aa70`) en `0xb7317bf2…` con helper `0x45bac211…`;
  `eth_call` true con firma real; tx `0xed7abb1e…` status 1 bloque
  **12 403 694**, **4 672 408 gas** (calldata 72 772 B → suelo 64 gas/B =
  4 657 408 gas), fee 0,0002019 ETH. Falsador >27 000 (EIP-8051)
  **FALLA**: on-chain no competitivo (≈173× el precompile).
- **SOL edgenet**: `@solana/kit@experimental` con firmante tipado
  ML-DSA-44; tx solo ML-DSA-44 `7e9cd803…` versión **2**, 3 898 B, 1 firma,
  5 000 lamports, 150 CU, err null, slot 435 875; mezcla con Ed25519
  `3d5bc453…` 4 013 B, 10 000 lamports, 300 CU, slot 434 919. Ruta
  individual viable para ML-DSA-44; ML-DSA-87 sigue no soportado.
- **Bitcoin2x**: eliminado (nodo detenido y descarga borrada).
- **Dovetail 16+ núcleos**: bloqueado (sin host); RutticeQCD no ejecutada.
- Evidencia: `g10_btc_batch{,2}.json`, `g10_btc_consolidate.json`,
  `g10_eth_verify_onchain.json`, `g10_eth_{helper,verifier}_deploy.json`,
  `g10_sol_v2_mldsa44.json` y logs; `src/bin/g10_btc_batch.rs`.

- **RBF end-to-end (v13)**: `g10_btc_rbf_replace` emite una batch2 RBF y su
  reemplazo con el mismo UTXO (1 → 2 sat/vB). Par live: original
  `2073239a…` (192 sat, desaparecida de mempool) reemplazada por
  `b5858565…` (384 sat, sequence `0xfffffffd`, aceptada).
- **RBF (v12)**: `BitcoinTx::set_sequence(0xffff_fffd)` y `g10_btc_batch`
  marcan todas las entradas con sequence `0xfffffffd` (BIP125 opt-in RBF) en
  `split20`, `consolidate20` y `batch2`; tx live
  `4e58ce2c3f830b44a10a0b0c2515cd583d2b26718693d9f6a8b264824d34b0df`
  aceptada con `sequence=0xfffffffd`, 192 sat / 2 firmas.

### Plan 22-12-26 — pruebas reales en testnet de fee mínimo (v9)

- **BTC testnet4**: tx real `1bee8980…` confirmada en bloque **168 127**
  (242 B, 638 WU, 160 vB, fee **160 sat** = 1 sat/vB; OP_RETURN 39 B
  G10PQC1+digest, −84 % vs ronda anterior). `g10_btc_multinput` peso exacto
  con witness ML-DSA-87: 5-in **37 164 WU / 9 291 vB** (witness 36 132 B),
  20-in **148 014 WU / 37 004 vB** (witness 144 522 B) → no supera 1 MB ni
  4M WU; el witness crece linealmente (no se comparte por usar la misma
  clave).
- **ETH Sepolia**: tx real `0x39a6470e…` status 1 bloque **12 403 414**,
  **14 496 gas** (12 000 autoenvío + 39 B × **64 gas/B** EIP-7976),
  effectiveGasPrice 11 322 538 wei, fee **0,0000001641315 ETH**. Falsador
  ≤5 % del plan (16 gas/B → 624 gas) FALLA con el coste real 64 gas/B
  (2 496 gas = 11,9 % de 21 000 / 20,8 % de 12 000).
- **SOL devnet**: tx real `5wsD5DMF…` 241 B, fee 5 000 lamports, 287 CU,
  slot 536 610 128, err null. **SOL edgenet** (5.0.0-alpha.2, feature-set
  1 495 167 912): airdrop 1 SOL OK; tx digest real `J7vSrwTB…` 241 B,
  5 000 lamports, 287 CU, slot 427 131, err null. Ruta ML-DSA-87 individual
  **no viable**: SIMD-0759 v2 solo firmantes `0x00 Ed25519` y
  `0x01 ML-DSA-44`; ML-DSA-87 no está soportado (aunque 7 219 B cabrían en
  8 192 B antes de cabeceras).
- **Dovetail 32 768 en 16 núcleos**: bloqueado (sin host); RutticeQCD no
  ejecutada.
- Evidencia: `g10_testnet_txs_20261224.json`, `g10_btc_multinput.{json,py}`,
  `g10_eth_digest.json`, `g10_sol_8k.json`, `g10_sol_edgenet.json`;
  `g10_pqc_tx` con `--sol-rpc`.

### Plan 22-12-26 v8 — G10-TALUS Tee/Mpc y fases 0–4

- **Quickstart oficial** (`talus` 0df74b8, v0.1.0, ML-DSA-87 3-de-5, 2
  vCPU): keygen 1,1 s; preprocess 58,6 s y 58,0 s para dos firmas (2
  intentos brutos cada una); **dos rondas online** (3,1 ms media en
  proceso); firma 4 627 B; verify accepted; tampered rejected. `cargo test
  --release -p talus-core -p talus-mpc`: **205 passed, 0 failed, 15
  ignored**, incluidos ACVP (255 casos: keygen/siggen/sigver) y
  blame/corrupción.
- **g10_talus_engine** (`confium-layer/src/bin/`), perfiles Tee y Mpc:
  - Fase 0 BCC: ML-DSA-65 **30,70 %** (esperado 31,7), ML-DSA-87 **38,73 %**
    (esperado 39,1); ok.
  - Fase 1: pk Tee == original; firma Mpc verifica con `coord.pk`; ok.
  - Fase 2 Tee (confium software, sin TEE real): dealer 2,267 ms, pre16
    19,643 ms (48 intentos), online **5,947 ms**, cap N=3 bloquea 4.ª,
    refresh 5,574 ms preserva pk; verify doble true.
  - Fase 3 Mpc (talus-mpc real): keygen 813,587 ms, preprocess **55 583
    ms**, online 2 rondas **2,085 ms**, verify interno + ml-dsa 0.1.3 +
    fips204 0.5.2 true, wrong rechazado; refresh 2,296 ms preserva pk.
  - Hardware TEE ausente: `/dev/sgx_enclave`, `/dev/sev`, `/dev/nitro_enclaves`
    no existen; no se simula atestación.
  - Integración: BTC witness 7 219 B (cabe en bloque) pero sin ML-DSA
    nativa; P2MR BIP-360 es draft sin firmas PQ. ETH calldata 115 504 gas
    (5,5× ECDSA 21k) y sin precompile (EIP-8051/8355 drafts); 7M gas/64
    gas/B no es el modelo actual. SOL: v2 = SIMD-0759 (0x82), 8 192 B =
    SIMD-0742 draft; ML-DSA-87 pk+firma 7 219 B deja 973 B antes de
    overhead; no se probó tx ML-DSA-87 real.
- Evidencia: `g10_talus_engine.{json,rs}`, fixtures Tee/Mpc + verifies,
  `g10_talus_quickstart87.txt`, `g10_talus_testfast.txt`.

## Límites conocidos

- Los adaptadores PQC son estimadores paramétricos en modo simulación:
  BIP-360 sigue en draft (~2027) y la agregación SNARK hash-based de Ethereum
  no está en producción. La sonda solo consulta RPC/exploradores; no firma.
- Tx firmadas reales ejecutadas en esta ronda: testnet4 (P2WPKH del CLI del
  cold wallet) y devnet (transferencias con memo, 285/1364/4064 B). En
  Sepolia no se pudo firmar: la wallet de prueba no tiene ETH y los faucets
  sin registro exigen ≥0,001 ETH en mainnet (Alchemy) o minería PoW (~70 H/s).
- BTC/ETH/SOL no verifican ML-DSA-87 de forma nativa (solo BTQ tiene
  P2MR/`OP_CHECKSIGDILITHIUM`): la atestación es híbrida (compromiso de 32 B
  on-chain + firma ML-DSA-87 completa en el recibo). Las tres tx quedaron
  confirmadas en testnet: BTC bloque 167827, Sepolia bloque 12 393 885 (tras
  reemplazo por base fee) y Solana slot 536087743.
- La ronda paramétrica Lemur+ (F3) usa el modelo de ePrint 2026/2054. La
  ronda REAL (`g10_lemur_real`) usa Lemur vendorizado (lemur-rs, ePrint
  2026/1161, perfil D256_K4, MIT) con criptografía real y **mide 213 108 B /
  167,85 s** a N=8192 (+271,63 % / +2065,81 % sobre el modelo): el falsador
  F3 falla en ambas dimensiones. El keygen es O(2^τ) (τ=20) y tardó
  3 967–4 135 s por clave en 2 vCPU; por eso se generan 2 claves reales y se
  replican a 8192 (igual que el bench oficial). La agregación usa fixture
  replicado y las funciones internas reales de lemur-rs para no requerir
  ~8 GB de RAM; la equivalencia byte a byte con `lemur_aggregate` se verifica
  en N=16 en cada ejecución. El tiempo real depende del hardware (2 vCPU
  aquí): no es un límite criptográfico, pero el tamaño (213 108 B) sí es
  estructural para este perfil.
- **Dovetail (ML-DSA real)**: release de investigación sin auditar;
  integración vía `vendor/dovetail` (excluido del workspace); requiere
  Akita/Jolt por git la primera vez y stacks rayon de 8 MiB. En 7 GiB de RAM
  compilar con `CARGO_PROFILE_RELEASE_LTO=false`; el `dovetail-proof-prover`
  tarda ~38 min en 2 vCPU con `codegen-units=1` (se añadió override 16 para
  el benchmark). El tiempo de prueba a N=8192 (43,49 s en 2 vCPU) supera el
  umbral de 1,5 s del plan, que asume 16–18 núcleos (paper: 0,726 s).
- **BTQ v0.6**: el explorer no difunde; se necesita `btqd -testnet` local
  (puerto 18332) sincronizado (~164 MB, 37,9k bloques). La carga de la
  testnet es baja (1–5 tx/bloque); el ratio Aggregate/FastPath es sobre los
  txid reales observados con estado espectral uniforme, no una medición de
  latencia bajo carga programable. El faucet público usa PoW sin captcha.
- **Edgenet/SIMD-0759**: sonda RPC y formato v2 documentados; no se envió una
  tx v2 ML-DSA-44 real (requiere SDK experimental y cuenta fondeada). No hay
  testnet pública de pq-orbit/EIP-8288.
- La simulación no modela red/propagación, ni forks, ni MEV, ni el coste de
  probar el SNARK (fuera de la cadena).
- Umbrales R absolutos calibrados con pesos de media 1; si se cambia la
  normalización de pesos hay que recalibrarlos (documentado en `router.rs`).
- El envejecimiento del scheduler (0,25 slot) está calibrado para bloques de
  200 M gas; con bloques de 30 M (modelo previo) 1 slot bastaba. Si cambia el
  gas limit hay que recalibrarlo con `--aging-slots`.
