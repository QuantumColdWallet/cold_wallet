# g10-pqc-optimizer

Co-procesador de scheduling espectral **G10** para agregación PQC en Bitcoin,
Ethereum y Solana. Implementa la Fase 0–5 del plan *ACTUALIZACION 22-12-26*:
núcleo G10, bucle de control 0,1 Hz, router PQC, adaptadores de cadena,
simulador de las tres configuraciones y matriz de falsadores.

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
│   ├── sim.rs           simulador determinista (a/b/c) y matriz de falsadores
│   └── bin/g10_sim.rs   CLI de simulación + exportación JSON
└── tests/falsifiers.rs  pruebas de integración de la API pública
```

## Comandos

```bash
cd crates/g10-pqc-optimizer
cargo test
cargo clippy --all-targets --all-features -- -D warnings
cargo doc --no-deps --all-features
cargo run --release --bin g10_sim -- --json informe.json
cargo run --release --bin g10_sim -- --help
```

Opciones del CLI: `--seed`, `--n`, `--utilization`, `--alpha`, `--btc-scheme`,
`--eth-batch`, `--btc-batch`, `--r-sol`, `--r-thresh`, `--aging-slots`,
`--sol-vectorized`, `--json`.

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
- **Scheduler**: prioridad por clase + resistencia + distancia de Fiedler, con
  envejecimiento de 1 slot (`SCHEDULER_AGING_SLOTS`) para evitar la inanición
  de la cola Aggregate que detectó el falsador de p99 de Ethereum con prioridad
  estricta (+108,8 % a ρ = 0,70; +31,8 % a ρ = 0,90).
- **Simulación**: 10 000 tx (30 % BTC / 40 % ETH / 30 % SOL), llegadas de
  Poisson con utilización 0,90 sobre el coste FastPath, colas por slot:
  BTC 600 s / 100 000 vB; ETH 12 s / 30 M gas; SOL 0,4 s / 48 M CU.
  Determinista por semilla (`SplitMix64`).

## Datos de referencia usados

| Dato | Valor | Fuente |
|---|---|---|
| P2MR output | 43 B (172 WU), scriptPubKey 34 B | BIP-360 |
| Witness P2MR OP_CHECKSIG | 103 + 32·m (m ≤ 7), 105 + 32·m (m ≥ 8) | BIP-360 (calibración en tests) |
| SHRINCS | stateful 548–638 B; stateless 5 777 B; pk 48 B | BIP-360 / Waystone |
| P-521 en hoja P2MR | firma 140 B (DER 139 + sighash), hoja 67 B | estimación DER |
| Falcon-512 EVM | 3,9 M gas NIST-compliant; 1,55 M EVM-friendly | ZKNox / literatura 2026 |
| XMSS-TS | firma 3 116 B (hashing-opt), pk 52 B | Drake et al. |
| Prueba hash-based en EVM | ~5 M gas + 100 KB calldata × 40 gas/B | STARK en Ethereum |
| Falcon-512 en Solana | 183 000 CU (clave preparada); 21 394 CU con SIMD-0714 | solana-falcon512 / SIMD-0714 |
| ML-DSA-44 en Solana | ~260 000 CU; firma 2 420 B; tx ~3,9 KB | mediciones 2026 |
| Lemur+ | 57 344 B (~56 KB) hasta 10⁶ firmantes; 7,75 s agregación; 0,29 s verificación con 2¹³ firmantes | ePrint 2026/2054 |

## Resultados por defecto (semilla 0x6731305051433236, n = 10 000, ρ = 0,90)

| Cadena | p99 (a) | p99 (b) | p99 (c) | Δp99 scheduling | Δp99 agregación |
|---|---|---|---|---|---|
| Bitcoin | 593,28 s | 593,28 s | 593,28 s | +0,0 % | +0,0 % |
| Ethereum | 88,93 s | 93,29 s | 17,07 s | +4,9 % | −80,8 % |
| Solana | 0,40 s | 0,42 s | 0,42 s | +3,3 % | +3,3 % |

Falsadores que **pasan**: p99 en las tres cadenas, λ2 ≥ 0,1 (mín. 1,437 en
360 ticks), coste/ledger Ethereum (−96,2 % / −52,8 %), coste/ledger Bitcoin
con P-521 (−32,6 %), ratio Aggregate/FastPath de Solana (0,404 ≤ 0,8), regla
de desactivación de Ethereum (N = 1 ratio 2,42 ⇒ desactivar; N = 64 ratio
0,038).

Falsadores que **fallan** (hallazgos, no defectos):

1. Bitcoin con SHRINCS (stateful 18,3 %; stateless 3,1 %) no alcanza el 30 %
   de reducción de vbytes por UTXO: el witness domina el peso y la agregación
   de entradas solo amortiza el overhead no-witness. La agregación de entradas
   solo se justifica con P-521 (32,6 % a lote 8; 35–37 % a lotes mayores).
2. Solana: la agregación asíncrona (Lemur+) no reduce el CU de la ruta crítica
   ni el crecimiento del ledger; su valor es de estado final del slot. El
   falsador aplicable es el ratio Aggregate/FastPath (0,404 con R_SOL = 0,43;
   con el valor inicial 0,36 daba 1,381 y fallaba).

## Límites conocidos

- Todos los adaptadores son estimadores paramétricos en modo simulación:
  BIP-360 sigue en draft (~2027) y la agregación SNARK hash-based de Ethereum
  no está en producción. No se firman ni se envían transacciones.
- La simulación no modela red/propagación, ni forks, ni MEV, ni el coste de
  probar el SNARK (fuera de la cadena).
- Umbrales R absolutos calibrados con pesos de media 1; si se cambia la
  normalización de pesos hay que recalibrarlos (documentado en `router.rs`).
