# Resultados G10 — Fase 0 (verificación de dependencias PQC)

Fecha: 23-12-2026. Rama: `g10-pqc-2026-12-23`. Base: `2509f2c` (ronda Dovetail + BTQ).
Plan ejecutado: `ACTUALIZACION 22-12-26.md`, Fase 0 (semana 1–2) y adelanto de Fase 1.
Evidencia: `crates/g10-pqc-optimizer/evidence/g10_fase0.json` y fixture
`g10_qsag_mldsa87.txt` (copia en el Escritorio: `evidencia G10 fase0.json`).

## 1. Resumen

Fase 0 queda ejecutada con salidas reales:

1. **Dovetail** (`a16z/dovetail`, commit `fe0def4`): ya verificado en la ronda
   anterior con ML-DSA-87 real (N=8192, prueba 113 080 B, prove 43,489 s,
   verify 2,775 s, `verified=true`). No se repite aquí.
2. **qsag** (`emberian/qsag`, commit `98878d53`): compila en release; 3 tests
   de umbral pasan; se generó una firma **threshold ML-DSA-87 (2-de-3)** de
   4 627 B y pk de 2 592 B, aceptada por el verificador independiente
   **RustCrypto `ml-dsa` 0.1.3 (FIPS 204)**. Falsador de Fase 2: **PASA**.
   Hallazgo serio: la firma threshold ML-DSA-87 medida tarda **57–66 s** en
   esta máquina de 2 vCPU (dos ejecuciones), muy lejos de los 2–5 ms que
   anuncia TALUS. qsag sirve como referencia funcional/verificación Lean, no
   como motor de bajas latencias.
3. **lattice-hd-wallets** (`p-11/lattice-hd-wallets`, commit `461a5ed9`):
   35 tests ML-DSA pasan (sin Python) + 1 doctest. **Solo implementa
   ML-DSA-44**, no ML-DSA-87 (`KeyPair<MlDsa44>`, `ml-dsa 0.0.4`). La
   derivación no endurecida Raccoon-G existe pero va por puente Python
   (`thrc-py`), no ejecutado en esta ronda.
4. **qp-rusty-crystals-hdwallet** (`Quantus-Network/qp-rusty-crystals`,
   commit `5444a5f`, crate 4.1.1): 56 tests lib pasan (2 ignorados) y
   soporta **ML-DSA-87** por defecto. Adelanto de Fase 1: una misma semilla
   BIP-39 deriva claves ML-DSA-87 para BTC, ETH y SOL de forma determinista
   y verificable (`verify=true`, `deterministic=true`).

## 2. Fase 0 — qsag (threshold ML-DSA-44/65/87)

- Repositorio: `https://github.com/emberian/qsag`, commit
  `98878d53cfdddbbe171fc13a63c0d8e0059ce82b`, licencia Apache-2.0 OR MIT.
- Rust: el workspace fija `rust-version = 1.99.1`; toolchain 1.99.1 ya
  presente en el equipo. Compilación release de `qsag-cred` y su test de
  integración: `5m11s`, 1 warning `dead_code` en `qsag-agg` (`PAR_MIN`).
- Resultado de `cargo test -p qsag-cred --test mldsa_threshold --release`:
  5 tests; **3 pasan** (76,17 s en total), 2 filtrados por su coste
  (Shamir de 18 y 64 custodios):
  - `default_build_generates_a_key_and_signs_without_a_dealer` ... ok
  - `standard_fips204_remains_available` ... ok
  - `two_custodians_cannot_run_the_three_party_rejection_test` ... ok
  - `eighteen_custodians_hold_shamir_shares_and_any_five_sign` ... no
    completado (filtrado)
  - `sixty_four_custodians_enroll_and_three_sign` ... no completado
    (filtrado)
- Ejemplo propio `crates/qsag-cred/examples/g10_mldsa87.rs` (código en
  `evidence/g10_qsag_mldsa87.rs`): DKG sin dealer 2-de-3 a nivel
  `MlDsa87`, firma con contexto `G10-QSAG-87`:
  - `level=MlDsa87 pk_len=2592 sig_len=4627 kg_ms=374.966 sign_ms=65931.639
    internal_verify=true`
  - Segunda ejecución directa: `kg_ms=333.312 sign_ms=56956.052`.
  - Fixture: `evidence/g10_qsag_mldsa87.txt`
    (sha256 `39b40a3c3d1143c7ef391b210c0cb2258d83b6ba81b28d6437e60fccd44cda81`).
- Verificación independiente (`evidence/g10_verify87.rs` + binario
  `ml-dsa 0.1.3`, FIPS 204): `{"verifier":"RustCrypto ml-dsa 0.1.3 (FIPS 204)",
  "pk_len":2592,"sig_len":4627,"msg_len":70,"ctx_len":11,
  "verify_with_context":true,"wrong_ctx":false,"wrong_msg":false,
  "empty_ctx":false}`. El verificador no comparte código con qsag.
- Lectura: la firma threshold es **bit a bit FIPS 204** y verificable sin
  modificar el verificador, que era el falsador de Fase 2. La latencia de
  57–66 s, en cambio, hace inviable usar esta ruta de qsag como motor de
  firma online; hay que medir TALUS / `threshold-ml-dsa` u optimizar qsag.

## 3. Fase 0 — lattice-hd-wallets (HD PQC)

- Repositorio: `https://github.com/p-11/lattice-hd-wallets`, commit
  `461a5ed9b6d57e3bf8c381be3bb79325ab21d906`.
- `cargo test --no-default-features` (ML-DSA, sin Python): **35 passed;
  0 failed**, más 1 doctest; el demo imprime y verifica firmas de 2 420 B
  (ML-DSA-44): `verify=true` en `m/44'` y `m/44'/0'/0'/1'`.
- Límite real: la implementación usa `KeyPair<MlDsa44>` y `ml-dsa 0.0.4`.
  No hay ML-DSA-87 en este repositorio; por tanto no puede ser la fuente de
  claves ML-DSA-87 para el cold wallet sin portar/reescribir el código.
- Raccoon-G (derivación no endurecida, watch-only) está presente como
  puente Python (`src/raccoon/thrc-py`, `uv sync`); no se ejecutó en esta
  ronda. Los tests sin Python solo cubren el stub del puente (7 tests) y
  ML-DSA-44.

## 4. Adelanto Fase 1 — una semilla, tres cadenas (ML-DSA-87)

Con `qp-rusty-crystals-hdwallet 4.1.1` (commit `5444a5f`):
- `cargo test -p qp-rusty-crystals-hdwallet --lib`: **56 passed; 0 failed;
  2 ignored** (23,41 s), incluyendo `ml_dsa_87::derivation_is_deterministic_and_matches_seed_entrypoint`,
  `derived_key_signs_and_verifies`, etc.
- Semilla BIP-39 de prueba (vector estándar "abandon ... about"), todas las
  rutas BIP-44 endurecidas; firmas de 4 627 B verificadas y derivación
  repetida idéntica:

| cadena | ruta | pk_len | prefijo pk (16 B) | firma | verify | determinista |
|---|---|---:|---|---:|---|---|
| BTC | `m/44'/0'/0'/0'/0'` | 2 592 | `4b77be99018676763123cc121fac84ee` | 4 627 | true | true |
| ETH | `m/44'/60'/0'/0'/0'` | 2 592 | `900c1204c1331b289ce2b7421353ac3a` | 4 627 | true | true |
| SOL | `m/44'/501'/0'/0'/0'` | 2 592 | `5ae090d1dea985883025a69a8a46fca1` | 4 627 | true | true |

- El observable de Fase 1 ("semilla maestra → claves ML-DSA-87 para BTC, ETH
  y SOL; derivación determinista y reproducible") queda **cumplido a nivel de
  componente** con qp-rusty-crystals-hdwallet. Falta integrarlo en
  `crates/g10-pqc-optimizer` y decidir su política de custodia/zeroize
  (la crate usa `SensitiveBytes` y borra secretos).

## 5. Matriz BIQF de esta ronda

| pieza | operación | estado | evidencia / puente faltante |
|---|---|---|---|
| Dovetail | agregación ML-DSA-87 | [E] | N=8192: 113 080 B, 43,489 s (2 vCPU), verify 2,775 s; sin auditar |
| qsag-cred | threshold ML-DSA-87 2-de-3 | [E] funcional | firma 4 627 B verificada por `ml-dsa 0.1.3`; 57–66 s/firma en 2 vCPU; sin auditoría externa |
| TALUS | threshold ML-DSA-87 exacto | [E] declarado | 2,27–5,02 ms (MPC T=3) según paper; **no compilado ni medido aquí** |
| threshold-ml-dsa 0.5.1 | threshold bit a bit FIPS 204 | [E] declarado | threshold completo solo ML-DSA-44; **no probado aquí** |
| lattice-hd-wallets | HD PQC (Raccoon-G) | [E] parcial | 35 tests ML-DSA-44; sin ML-DSA-87; Raccoon-G requiere Python |
| qp-rusty-crystals-hdwallet | HD ML-DSA-87 BIP-32/39/44 | [E] | 56 tests; una semilla → BTC/ETH/SOL determinista; no integrado aún en G10 |
| fast-ml-dsa | firma individual ML-DSA-87 | [E] declarado | **no compilado ni medido aquí** |
| TKE/TetraUnified | identidad φ(T) | [C] | sin auditoría; no usado |
| T como optimizador | reducción tamaño/tiempo | [X] falsado | 0,00 %/0,00 % (ronda previa) |

## 6. Falsadores y pendientes concretos

- Fase 2 (threshold): el falsador "firma aceptada por verificador FIPS 204
  estándar" **PASA** con qsag. El siguiente falsador es de rendimiento:
  qsag midió 57–66 s por firma ML-DSA-87 2-de-3; TALUS declara 2–5 ms.
  Hay que compilar y medir TALUS o `threshold-ml-dsa` antes de elegir el
  motor; si ninguno baja de milisegundos en ML-DSA-87, replantear el uso de
  threshold (los umbrales de latencia del plan no se cumplen con qsag).
- Fase 1: integrar `qp-rusty-crystals-hdwallet` en G10; no usar
  lattice-hd-wallets para ML-DSA-87 (solo ML-DSA-44). Si se requiere
  watch-only con Raccoon-G, hay que probar el puente Python o portar
  Raccoon-G (fuera de alcance inmediato).
- Fase 0 no exige tocar `src/` de `quantum-wallet`; los cambios de esta
  ronda son evidencia, informe y documentación (no se añadieron dependencias
  al crate G10).
- Reproducibilidad: clonar los commits indicados en `scratch/fase0`;
  `evidence/g10_qsag_mldsa87.rs`, `g10_verify87.rs` y `g10_qp_hd_chains.rs`
  están copiados en `evidence/`. Los clones no se versionan en el repo.

## 7. Verificación de calidad

- No se modificó `src/` del crate `quantum-wallet` ni `src/` del crate
  `g10-pqc-optimizer` en esta ronda; los checks de la ronda anterior
  (fmt, clippy `-D warnings`, 85 tests, doc `-D warnings`) siguen vigentes.
- Evidencia nueva: `evidence/g10_fase0.json`,
  `evidence/g10_qsag_mldsa87.txt`, `evidence/g10_verify87.rs`,
  `evidence/g10_qsag_mldsa87.rs`, `evidence/g10_qp_hd_chains.rs`,
  `evidence/g10_verify87.out.json`.
- `src/` del crate raíz: `git status --short src/` = 0 cambios.
