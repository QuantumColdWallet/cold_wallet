# Resultados G10 — backend real Dovetail (ML-DSA-87), BTQ testnet v0.6 y alineación 2027

Plan ejecutado: `ACTUALIZACION 22-12-26.md` (actualización del 22-12-26, tras
la falsación de F3 con Lemur real). Repositorio: `~/cold_wallet_points`,
rama `main`; publicación externa en
`https://github.com/QuantumColdWallet/cold_wallet/tree/g10-pqc-2026-12-23`.

## 0. Cambio de backend: de "Aerie ML-DSA" a Dovetail real

El plan pedía implementar "Aerie" como backend de ML-DSA-87. Verificación de
las fuentes públicas:

- `a16z/aerie` (ePrint 2026/2501) agrega **solo Falcon-512/Falcon-1024**; su
  README no expone ML-DSA.
- El paper citado de ML-DSA sin recursión (ePrint 2026/2936, Zhang & Zhang,
  "Aggregating ML-DSA Signatures Without Recursion") publica las cifras
  (32 768 ML-DSA-44 en 2,68 s a 49,2 B/firma; ML-DSA-87 en 4,13 s a
  82,7 B/firma) pero no enlaza implementación pública.
- La implementación real disponible de agregación ML-DSA-44/65/87 es
  **Dovetail** (`github.com/a16z/dovetail`, ePrint 2026/3543, publicado el
  2026-12-22, MIT OR Apache-2.0): proof de 106–117 KB para 256–65 536
  firmas; en ML-DSA-87 N=8192 reporta 113 178 B y 0,726 s en Apple M5 Max
  (18 núcleos), verificación 0,208 s a 1 hilo, RSS pico 2,10 GiB. Dovetail
  reporta agregados ~14× más pequeños que ePrint 2026/2936.
- **Decisión**: integrar Dovetail (vendorizado en `vendor/dovetail`, commit
  `fe0def4`) como backend real de `AggregateBatch` ML-DSA-87 en G10. Es
  release de investigación sin auditar (`DOVETAIL-PROOF-V1`,
  `production_admitted: false`). El entregable conserva el nombre
  `g10_aerie_round` pedido por el plan.

## 1. Prioridad 1 — `g10_aerie_round` con criptografía real

Implementación: `src/aerie.rs` + `src/bin/g10_aerie_round.rs`.
- Genera N claves ML-DSA-87 **distintas** con el cold wallet
  (`quantum_wallet::dilithium::DilithiumKeyPair::from_seed`, FIPS 204, modo
  puro, contexto vacío) y un mensaje único por registro.
- Cada registro pasa los límites acotados de Dovetail
  (`BoundedVerifyingKey::new` + `prepare`); si aparece `MatrixCapacity` o
  `ChallengeCapacity` se reintenta con otra clave determinista (se reporta
  el contador de reemplazos).
- Construye `Statement`, ejecuta `prove` real Dovetail, `verify_with_setup`
  real y mide tiempos de generación+firma, setup, prueba y verificación.

Salida real (`g10_aerie_round --n 8192 --threads 2`, 2 vCPU):

```
[aerie] generando 8192 claves y firmas ML-DSA-87 reales (cold wallet, FIPS 204)
[aerie] construyendo Statement público de Dovetail
[aerie] probando el lote de 8192 firmas ML-DSA-87 (Dovetail, 2 hilos)
[aerie] verificando la prueba agregada con Dovetail
Dovetail real (ML-DSA-87, perfil puro) — N = 8192 (2 hilos)
  backend:              dovetail 1.0.0 (github.com/a16z/dovetail @ fe0def4; ePrint 2026/3543)
  claves distintas:     8192 (reemplazos por límites acotados: 0)
  generación+firma:     16.331 s (claves del cold wallet + preparación acotada)
  setup verificador:    0.188 s
  prueba REAL:          43.489 s
  verificación REAL:    2.775 s (verified: true)
  tamaño agregado REAL: 113080 B (13.80 B/firma; crudo 37904384 B; compresión 335.2x)
  paper (N=8192, 18 núcleos): 113178 B / 0.726 s
  umbrales del plan:    <= 700000 B -> PASA | <= 1.50 s -> FALLA
```

Resumen numérico:

| magnitud | Dovetail real (2 vCPU) | paper Dovetail (18 núcleos) | Lemur real (F3) |
|---|---:|---:|---:|
| firmantes N | 8 192 | 8 192 | 8 192 |
| claves distintas | 8 192 | 8 192 | 2 (replicadas) |
| tamaño prueba | **113 080 B** | 113 178 B | 213 108 B |
| B/firma | 13,80 | 13,82 | 26,02 |
| prove | **43,489 s** | 0,726 s | 167,850 s |
| verify | 2,775 s | 0,2084 s | 0,943 s |
| generación+firma (cold wallet) | 16,331 s | — | keygen 3 967–4 135 s ×2 |
| reemplazos límites acotados | 0 | — | — |
| setup verificador | 0,188 s | — | — |

Falsadores del plan:
- Tamaño agregado ≤ ~700 KB: **PASA** (113 080 B; 6,2× menor que el
  umbral del plan y 6,0× menor frente a 82,7 B × 8192 = 677 478 B de
  ePrint 2026/2936; casi idéntico a los 113 178 B del paper, −0,09 %).
- Tiempo de agregación ≤ ~1,5 s a 8 192 firmas: **FALLA** en esta
  máquina de 2 vCPU (43,489 s); el paper obtiene 0,726 s con 18 núcleos.
  El tiempo depende del hardware; el tamaño no.
- Comparado con Lemur real: 1,88× menos tamaño y 3,86× menos tiempo
  de agregación (misma máquina de 2 vCPU).

## 2. Prioridad 2 — `g10_btq_probe` sobre BTQ Core v0.6.0-testnet (carga real)

El testnet cuántico público de BTQ es hoy **v0.6.0-testnet** (cadena
Dilithium5, nuevo génesis `000000e99ba1…`), no v0.3.0. Se ejecutó un nodo
`btqd -testnet` local (release `v0.6.0-testnet`, `/BTQ:0.6.0/`) sincronizado
hasta 37 809 bloques (IBD=false, 162 832 453 B en disco) porque el explorer
tiene la difusión deshabilitada (`503 broadcast_disabled`).

Operaciones reales completadas:
1. Faucet `https://faucet.bitcoinquantum.com` (PoW SHA-256, sin captcha:
   `captchaSiteKey: null`): sesión de ~149 s → claim tx
   `5b4dc62073b2a7521eaa86bdd1c31cf109c101db69236db4b37fa8cf7fc50dc2`,
   0,02483333 BTQ (2 483 333 sat) a la dirección P2MR
   `tbtq1zrsxjujjdn2te65httmjynex5hwl3jq8u9qdy8rf40m0p7zhx6erq4ku4au`;
   confirmada en bloque 37786 (`witness_v2_p2mr`).
2. Gasto P2MR real firmado por el cold wallet (`qwallet-testnet send
   --from p2mr`, Dilithium ML-DSA-87): tx
   `c0dae09d44d239e3033e9577fbf63d280ecf7dd07b650e954c734b9fc8761736`,
   difundida con `btq-cli sendrawtransaction` del nodo local y confirmada en
   bloque 37807 (confirmaciones ≥3). Tamaño 7 360 B, vsize 578, weight 9 235,
   fee 5 000 sat, `is_dilithium: true`, `dilithium_modes: [5]`, 3 items de
   witness; entrada P2MR 2 483 333 sat; salidas 1 000 000 sat P2WPKH +
   1 478 333 sat P2MR (cambio).
3. Sonda G10 de 200 bloques recientes (`37696..37895`, nodo en 37 895
   bloques, 163 231 660 B en disco): intervalo medio 65,73 s, p95 196 s,
   p99 275 s, máx 302 s; 270 tx en total (máx 5 por bloque); peso máximo de
   bloque 238 569 WU de un límite documentado de 8 000 000 WU (2,98 %);
   peso medio 9 764,9 WU.
4. Router G10 sobre los 270 txid reales observados en esa ventana (estado
   espectral uniforme, umbral R_THRESH=0,38, mapeo txid→vértices por
   SHA-256): **270 tx → FastPath 65, AggregateBatch 205, AggregateAsync 0,
   ratio Aggregate/FastPath = 3,154**.

Evidencia: `evidencia G10 btq probe.json` (nodo local + explorer) y
`evidencia G10 btq explorer.json` (tx y UTXO vistos por el explorer).

## 3. Prioridad 3 — alineación SIMD-0759 / pq-orbit / EIP-8288

- **Solana edgenet** (SIMD-0759, tx v2 con firmantes tipados): RPC público
  `https://edgenet.solana.com` responde `getVersion` →
  `solana-core: 5.0.0-alpha.2`, `feature-set: 1495167912`; `getHealth` → `ok`;
  `getSlot` → 527; `solana cluster-version` → `5.0.0-alpha.2`. El slot
  RPC está vivo y accesible desde esta máquina.
  Formato v2 confirmado en la especificación pública: byte de versión `0x82`,
  cada firma empieza con identificador de esquema (Ed25519 o ML-DSA-44 con
  2 420 B de firma + 1 312 B de clave pública), el txid es
  `BLAKE3("solana-tx-message-v1" || mensaje)`, y en edgenet convive con
  SIMD-0742 (límite 8 192 B). **Estado G10**: sonda RPC registrada; el envío
  de una tx v2 ML-DSA-44 real queda pendiente (requiere SDK experimental
  `@solana/kit` de Anza/cuenta fondeada en edgenet; no se envió en esta
  ronda).
- **Ethereum pq-orbit / EIP-8288**: hoja de ruta pública Q1 2027; no hay
  testnet pública accesible con agregación STARK en mempool en esta fecha.
  G10 mantiene el compromiso de 32 B (`G10PQC1`) como digest compatible con
  ese esquema; no se modificó ningún adaptador de mainnet/testnet ETH.
- Nada en `src/` del crate raíz `quantum-wallet` fue modificado
  (`git status --short src/` = 0).

## 4. Prioridad 4 — T en la capa de identidad geométrica

Sin nuevo benchmark de T como optimizador de agregación. Se mantiene la
falsación F4 documentada en la ronda anterior (reducción 0,00 % tamaño y
0,00 % tiempo; `T ≅ A4 ⊂ GL(4,Z)` queda como identidad geométrica).

## 5. Prioridad 5 — publicación

Branch `g10-pqc-2026-12-23` en `QuantumColdWallet/cold_wallet` actualizado
con esta ronda; evidencia copiada en `crates/g10-pqc-optimizer/evidence/`.

## 6. Matriz BIQF actualizada

| afirmación | nivel | evidencia |
|---|---|---|
| `a16z/aerie` solo agrega Falcon; ML-DSA de 2026/2936 sin código público | [E] | README de a16z/aerie; búsqueda de código |
| Dovetail implementa agregación real ML-DSA-44/65/87 | [E] | repo a16z/dovetail, commit `fe0def4`, vendorizado y compilado |
| Dovetail N=8192 ML-DSA-87: prueba 113 080 B, prove 43,489 s, verify 2,775 s | [E] | `evidencia G10 aerie_round.json` (salida real de `g10_aerie_round`) |
| Prueba Dovetail ≤ 700 KB a N=8192 | [E] | 113 080 B (PASA) |
| Tiempo de agregación ≤ 1,5 s a N=8192 en 2 vCPU | [E] | FALLA en 2 vCPU (43,489 s); paper 0,726 s en 18 núcleos |
| Dovetail es release de investigación sin auditar | [E] | `production_admitted: false`, `DOVETAIL-PROOF-V1`, SECURITY.md |
| BTQ v0.6.0-testnet opera BIP-360 P2MR con Dilithium5 | [E] | nodo `/BTQ:0.6.0/`, 37 809 bloques; tx P2MR confirmadas |
| Gasto P2MR real firmado con cold wallet en BTQ | [E] | tx `c0dae09d…` bloque 37807, 7 360 B, `is_dilithium: true` |
| Faucet BTQ con PoW sin captcha y explorer sin broadcast | [E] | `/api/config`, `503 broadcast_disabled`; nodo local requerido |
| Ratio Aggregate/FastPath con tx reales observadas en BTQ | [E derivado] | 270 tx reales: FastPath 65, AggregateBatch 205, ratio 3,154 |
| Edgenet SIMD-0759 vivo (Agave 5.0.0-alpha.2) | [E] | RPC `edgenet.solana.com` getVersion/getHealth |
| Envío real de tx v2 ML-DSA-44 en edgenet | [U] | pendiente SDK experimental/cuenta fondeada |
| pq-orbit / EIP-8288 disponibles en testnet | [C]/[U] | hoja de ruta Q1 2027; sin testnet pública |
| T optimiza tamaño/tiempo de agregación | [X] | F4 falsado (0,00 % / 0,00 %) |
| Evidencia publicada en branch `g10-pqc-2026-12-23` | [E] | push verificado, ver §5 |

## 7. Verificación de calidad

- `cargo fmt --all -- --check`: OK.
- `cargo clippy --all-targets --all-features -- -D warnings`: OK (0 warnings).
- `cargo test`: **85 tests OK** (76 lib + 4 `g10_pqc_tx` + 3
  `g10_testnet_probe` + 2 `tests/falsifiers.rs`). Los tests de Dovetail
  validan tamaños FIPS 204, rechazo de lotes inválidos y determinismo de
  claves/firmas sin ejecutar el proving completo.
- `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --all-features`: OK.
- `src/` del crate raíz: 0 cambios.

## 8. Límites

- Dovetail es release de investigación **sin auditar**; su prueba es
  lattice-SNARK bajo Module-SIS. No usar en producción.
- La prueba de 113 KB no cabe en una tx de Solana (4 096 B v1 / 8 192 B
  edgenet) ni en una tx estándar de Bitcoin: en cadenas sin verificación
  nativa el patrón operativo es publicar el digest/compromiso on-chain y la
  prueba completa en un recibo o capa de datos (Ethereum calldata si cabe:
  113 178 B × 64 gas/B ≈ 7,2 M gas, dentro del bloque de 200 M gas).
- El tiempo de prueba depende del número de núcleos (2 vCPU aquí vs 18 del
  paper) y del RSS pico (~2,1 GiB para N=8192 ML-DSA-87).
- BTQ: el explorer no difunde; se requiere nodo local. La carga de la testnet
  es baja (1–5 tx/bloque); el ratio Aggregate/FastPath se calcula sobre los
  txid reales observados, no es una prueba de latencia bajo carga
  programable.
- Edgenet: sonda RPC y formato v2 documentados; el envío real de tx v2
  ML-DSA-44 no se ejecutó.
- La ronda Lemur real sigue siendo el histórico de F3 (213 108 B / 167,85 s);
  este backend la sustituye para `AggregateBatch` ML-DSA-87.

## 9. Archivos

- Código nuevo: `src/aerie.rs`, `src/bin/g10_aerie_round.rs`,
  `src/bin/g10_btq_probe.rs`, `vendor/dovetail/` (sin pdf/bench/.git),
  `vendor/dovetail/README.g10.md`; deps en `Cargo.toml` y lock actualizado.
- Evidencia: `evidencia G10 aerie_round.json`,
  `evidencia G10 btq probe.json`, `evidencia G10 btq explorer.json`
  (copias en `crates/g10-pqc-optimizer/evidence/`).
- Comandos:
```
cd ~/cold_wallet_points/crates/g10-pqc-optimizer
cargo build --release --bin g10_aerie_round --bin g10_btq_probe   # LTO=false en 7 GiB
./target/release/g10_aerie_round --n 8192 --threads 2 --json aerie_round.json
# con btqd -testnet local en :18332
BTQ_RPC_USER=... BTQ_RPC_PASS=... ./target/release/g10_btq_probe \
  --blocks 200 --tx c0dae09d44d239e3033e9577fbf63d280ecf7dd07b650e954c734b9fc8761736 --json btq.json
```
