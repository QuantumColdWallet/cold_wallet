# Resultados G10 — Lemur real y actualización BIQF (ronda 23-12-2026)

Plan ejecutado: `ACTUALIZACION 22-12-26.md` (actualización del 22-12-26).
Repositorio: `~/cold_wallet_points`, rama `main` (commit `2c56f8a`);
publicación externa en
`https://github.com/QuantumColdWallet/cold_wallet/tree/g10-pqc-2026-12-23`
(branch nuevo sobre el repo existente; el remoto `origin`
`QuantumColdWallet/cold_wallet_points` sigue sin existir).

## 1. Qué se ha hecho

- Se sustituye la ronda paramétrica Lemur+ (F3) por **Lemur real**:
  `lemur-rs` vendorizado en `crates/g10-pqc-optimizer/vendor/lemur-rs`
  (github.com/lemur-sig/lemur, commit `0a32529de1b14dfc20af1065c38c075921e9044e`,
  licencia MIT; solo crate de librería, `rustfmt` aplicado, `[profile.release]`
  eliminado, excluido del workspace para clippy).
- Nuevo módulo `src/lemur_real.rs` y binario `bin/g10_lemur_real.rs`
  con perfil embarcado real `D256_K4` (d=256, k=4, τ=20, N=1024).
- Ronda real N=8192 firmantes (2 claves reales replicadas, igual que el
  benchmark oficial del proyecto lemur-rs): firma con estado BDS08 desde
  slot 0, agregación real, serialización `agg_sig_encode`/`decode` y
  verificación `lemur_avrfy`.
- Como materializar 8192 aperturas HVC completas ocupa ~8 GB de RAM (la
  máquina tiene 7,2 GB), la agregación llama a las **mismas funciones
  internas reales** de lemur-rs (`hash_to_randomizers_pub`,
  `aggregate_kots_z`, `aggregate_openings_any`, `lemur_ivrfy`, `lemur_avrfy`)
  usando las N entradas reales sin duplicar las aperturas; se comprueba en
  cada ejecución que el resultado es **byte a byte igual a `lemur_aggregate`**
  en N=16 (`equivalence_n16_ok: true`).
- Comprobación de los repositorios públicos de Lemur: la organización
  `lemur-sig` solo publica `lemur` (lemur-rs) y `lemur-anon`; **no hay
  implementación pública de Lemur+** (ePrint 2026/2054).

## 2. Resultados reales (salida de `g10_lemur_real --n 8192 --unique 2`)

```
Lemur real (lemur-rs, perfil d256_k4) — N = 8192
  implementación:        lemur-rs 0.1.0 (github.com/lemur-sig/lemur @ 0a32529)
  firmantes:             8192 (2 claves reales replicadas)
  pk:                    2752 B | firma individual: 80064 B
  keygen (s):            [4134.64, 3967.23]
  firma con estado (s):  [0.03, 0.03]
  agregación REAL:       167.850 s (attempt 2)
  tamaño agregado REAL:  213108 B (predicción codec: 213081 B)
  avrfy REAL:            0.943 s (verificado: true, roundtrip: true, equivalencia N=16 con lemur_aggregate: true)
  modelo Lemur+ (param.): 57344 B / 7.75 s -> desviación +271.63 % tamaño, +2065.81 % tiempo
  falsador F3 (<= 57344 B y <= 7.75 s): tamaño FALLA / tiempo FALLA
  veredicto: Lemur real (lemur-rs, D256_K4) N=8192: agregado 213108 B, agregación 167.850 s, avrfy 0.943 s. Modelo Lemur+ (parámetro): 57344 B / 7.75 s -> desviación +271.63 % tamaño, +2065.81 % tiempo. Falsador F3 (<= 57344 B y <= 7.75 s): NO SE SOSTIENE con Lemur real (tamaño FALLA / tiempo FALLA)
```

Detalle numérico del JSON (`evidencia G10 lemur_real.json`):

| campo | valor |
|---|---|
| `keygen_secs` | 4134.637194766 s y 3967.230440848 s |
| `stateful_sign_secs` | 0.027702434 s y 0.025496248 s |
| `pk_bytes` / `individual_sig_bytes` | 2752 B / 80064 B |
| `aggregation_secs` / `attempt` | 167.850371625 s / 2 |
| `aggregate_bytes` / `predicted_aggregate_bytes` | 213108 B / 213081 B |
| `avrfy_secs`, `verified`, `encoding_roundtrip`, `equivalence_n16_ok` | 0.943214327 s, true, true, true |
| `lemur_plus_model_bytes` / `lemur_plus_model_secs` | 57344 B / 7.75 s |
| `size_deviation_pct` / `time_deviation_pct` | +271.630859375 % / +2065.8112467741935 % |
| `size_ok_model_threshold` / `time_ok_model_threshold` | false / false |

Hardware: 2 vCPU, 7,2 GB RAM (el keygen de Lemur es O(2^20) y tardó
~69 y ~66 minutos por clave). El tiempo de agregación depende del hardware;
el tamaño es estructural para este perfil.

## 3. Interpretación y falsador F3

- **Falsador F3 (≤ 57 344 B y ≤ 7,75 s a 2^13 firmantes): FALLA en tamaño y
  en tiempo** con Lemur real. El modelo Lemur+ del paper no se sostiene con
  la única implementación pública disponible: 213 108 B frente a 57 344 B
  (+271,63 %) y 167,85 s frente a 7,75 s (+2065,81 %).
- 213 108 B (≈ 208 KB) excede los límites de una tx de Bitcoin (varios KB),
  el límite de tx de Solana (4 096 B) y el umbral de 56 KiB del criterio
  original: no es un backend operativo on-chain para 2^13 firmantes.
- El modelo Lemur+ se conserva solo como comparativa teórica
  (`g10_lemur_round`); `g10_lemur_real` queda como línea base ejecutable real.
- La verificación agregada real es rápida (0,943 s) y correcta, pero el
  coste de agregación y el tamaño dominan el veredicto.

## 4. Matriz BIQF actualizada (resumen)

| afirmación | nivel | evidencia |
|---|---|---|
| Lemur real existe y es ejecutable (Rust, MIT) | [E] | repo `lemur-sig/lemur` commit `0a32529`; vendorizado y compilado |
| Lemur real D256_K4 a N=8192: 213 108 B, 167,85 s, avrfy 0,943 s | [E] | `evidencia G10 lemur_real.json`; verificado y roundtrip OK |
| Lemur+ (modelo paper): 57 344 B / 7,75 s a N=8192 | [E paramétrico] | `g10_lemur_round` (modelo ePrint 2026/2054); sin implementación pública |
| Lemur+ como backend operativo a 2^13 | [X] | F3 falla con Lemur real (tamaño y tiempo) |
| Equivalencia de la agregación con fixture replicado | [E] | byte a byte vs `lemur_aggregate`, N=16, en cada ejecución |
| Router G10 sobre tx híbridas reales (F2) | [E] | `evidencia G10 route_receipt.json` (BTC/ETH AggregateBatch; SOL FastPath) |
| `T` mejora tamaño/tiempo de agregación (F4) | [X] | 0,00 % / 0,00 %, falsador FALSADO; se relega a identidad geométrica |
| Tx híbridas ML-DSA-87 con fee menor en BTC/ETH/SOL | [E] | tx confirmadas en testnet4/Sepolia/devnet; recibos en `evidencia G10 PQC txs.json` |
| Verificación nativa ML-DSA-87 en BTC/ETH/SOL | [U] | no existe verifier; BIP-360 en draft; atestación híbrida de 39 B |
| Validación con carga real BTQ testnet / clúster Anza 18k TPS | [T]/[U] | faucet BTQ devuelve 404 (sin fondos); clúster Anza no público; API del explorer BTQ alcanzable (`explorer.bitcoinquantum.com`), pendiente de fondos/acceso |
| Plan B Ethereum `pq-orbit`, precompiles y SIMD-0759 | [C]/[E objetivo] | `pq-orbit` y precompiles no disponibles en testnets actuales; SIMD-0759 es propuesta |
| Publicación externa de la evidencia | [E] | branch `g10-pqc-2026-12-23` en `QuantumColdWallet/cold_wallet` |

## 5. Verificación de calidad

- `cargo fmt --all -- --check`: OK.
- `cargo clippy --all-targets --all-features -- -D warnings`: OK (0 warnings;
  el vendor Lemur está excluido del workspace y solo se le aplicó rustfmt).
- `cargo test`: **82 tests OK** (73 lib + 4 `g10_pqc_tx` + 3
  `g10_testnet_probe` + 2 `tests/falsifiers.rs`; los tests de Lemur real
  validan configuración inválida y la predicción de tamaño, sin ejecutar
  keygen O(2^20)).
- `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --all-features`: OK.
- `src/` del crate raíz `quantum-wallet`: 0 cambios.

## 6. Archivos y comandos

- Código: `crates/g10-pqc-optimizer/src/lemur_real.rs`,
  `src/bin/g10_lemur_real.rs`, `vendor/lemur-rs/` (+ `README.g10.md`),
  `Cargo.toml` (`lemur-rs` path dep, `rayon`, `exclude`), `src/lib.rs`
  (`pub mod lemur_real`).
- Evidencia: `evidencia G10 lemur_real.json` (y copia en
  `crates/g10-pqc-optimizer/evidence/g10_lemur_real.json`).
- Reproducir (release; el keygen tarda ~2 h en esta máquina):

```
cd ~/cold_wallet_points/crates/g10-pqc-optimizer
cargo build --release --bin g10_lemur_real
./target/release/g10_lemur_real --n 8192 --unique 2 --json lemur_real.json
```

## 7. Límites

- La ronda real usa 2 claves reales replicadas a 8192 (no 8192 keygens);
  es el mismo procedimiento del bench oficial y permite medir tamaño,
  agregación y verificación con criptografía real.
- La agregación con fixture replicado usa las funciones internas de lemur-rs
  y verifica equivalencia byte a byte con `lemur_aggregate` en N=16; no se
  ejecutó `lemur_aggregate` directamente a N=8192 por límite de 7,2 GB de RAM
  (~8 GB de aperturas HVC).
- El tiempo de agregación (167,85 s) es dependiente del hardware (2 vCPU);
  el tamaño (213 108 B) no.
- No hay implementación pública de Lemur+ para contrastar el modelo del
  paper; el falsador se evalúa contra la implementación real disponible
  (Lemur / lemur-rs).
