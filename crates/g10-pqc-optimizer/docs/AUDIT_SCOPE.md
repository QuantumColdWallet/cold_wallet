# Alcance de auditoría — G10PQC2 (v2)

Fecha: 24-12-2026.

## Commit de congelación de v1

- Tag: **`v1-audit-frozen`**
- Commit: **`c17253300a0291c4ca11ac51901f31b105493a61`**
- Regla: a partir de este tag no se modifica `src/attest.rs`,
  `src/bin/g10_pqc_tx.rs`, `src/bin/g10_btc_batch.rs` ni
  `src/bin/g10_verify_binding.rs`. Cualquier cambio en v1 invalida la
  auditoría y se trata como nueva versión.

## En alcance (v2)

- `src/attest_v2.rs`
- `src/bin/g10_verify_binding_v2.rs`
- `src/bin/g10_pqc_tx_v2.rs`
- `src/bin/g10_btc_batch_v2.rs`
- `tests/vectors/g10pqc2_btc_vector.json`
- `tests/g10pqc2_vector.rs`
- `docs/G10PQC2.md`
- `docs/KNOWN_LIMITATIONS_V2.md`
- `docs/AUDIT_SCOPE.md`

## Fuera de alcance

- `src/attest.rs` (v1, congelado)
- `src/bin/g10_pqc_tx.rs` (v1, congelado)
- `src/bin/g10_btc_batch.rs` (v1, congelado)
- `src/bin/g10_btc_rbf_replace.rs` (v1, congelado)
- `src/bin/g10_verify_binding.rs` (v1, congelado)
- Dependencias criptográficas `ml-dsa 0.1.3` y `fips204 0.5.2` (se asumen
  correctas; el auditor puede revisar su uso, no su implementación).
- Resto de módulos G10 (topología, Lemur, Dovetail, etc.) y BTQ.
- Prerrequisitos mainnet listados en `docs/KNOWN_LIMITATIONS_V2.md`.

## Vector normativo congelado

- Fichero: `tests/vectors/g10pqc2_btc_vector.json`
- SHA-256 del fichero:
  **`34238344353a3cd1ae8617e08ed8f0d6f6dfe0d7ebdd6d25d7062d53992b774c`**
- Digest normativo: `7e58bb7cb287e6bb9fa686513acd121848ed1285ae952f0f359cb93998a0eb05`
- Test de inmutabilidad: `tests/g10pqc2_vector.rs` (falla si cambia el
  fichero, el mensaje, el digest o el payload).

## Compromisos de build

- `rustc 1.99.1` (toolchain usado por el build de auditoría; entorno
  interactivo reporta `stable` 1.100.1, el `Cargo.lock` fija dependencias).
- Target: `x86_64-unknown-linux-gnu`.
- Features por defecto: `testnet` (`default = ["testnet"]`); `mainnet` solo
  con `--no-default-features --features mainnet`. `mainnet` + `testnet`
  juntos produce `compile_error!`.
- `Cargo.lock` commiteado y pineado: verificación con `cargo build --locked`.
- Dependencias criptográficas fijadas con versión exacta:
  `fips204 = "=0.5.2"`, `ml-dsa = "=0.1.3"`.
- Lints: `#![deny(clippy::unwrap_used, clippy::expect_used)]` en
  `attest_v2.rs`, `g10_verify_binding_v2.rs`, `g10_pqc_tx_v2.rs` y
  `g10_btc_batch_v2.rs` (tests exentos).
- Sin `TODO`, `FIXME`, `unimplemented!()`, `todo!()` ni `panic!()` en los
  ficheros en alcance.

## Criterios audit-ready

```
cargo build --locked
cargo test --locked
cargo clippy --lib --bins -- -D warnings          # default feature testnet
cargo fmt --all -- --check
cargo check --locked --no-default-features --features mainnet --bin g10_pqc_tx_v2
grep -rnE "TODO|FIXME|unimplemented!|todo!\(|panic!" \
  src/attest_v2.rs src/bin/g10_verify_binding_v2.rs \
  src/bin/g10_pqc_tx_v2.rs src/bin/g10_btc_batch_v2.rs   # vacío
sha256sum tests/vectors/g10pqc2_btc_vector.json            # == arriba
cargo run --bin g10_verify_binding_v2 -- --json ...
```

Script local: `scripts/audit_v2_checks.sh`.

## Commit de auditoría

- Tag: **`v2-audit-candidate`** = commit
  **`c0c4968dcbb884332542bab04ee4db021d207cbc`** (inmutable; verificado
  en remoto `refs/tags/v2-audit-candidate`).
- `Cargo.lock` en ese commit:
  `sha256 = 234f9091cab3044932ea491030d156cd7919a9dae91804b7543545883a46070f`.
- `tests/vectors/g10pqc2_btc_vector.json`:
  `sha256 = 34238344353a3cd1ae8617e08ed8f0d6f6dfe0d7ebdd6d25d7062d53992b774c`.
- Fecha de congelación: 2026-12-24.
- Cualquier cambio posterior en los ficheros en alcance `.rs` requiere nueva
  auditoría. Los cambios de metadatos del documento de alcance no modifican
  el código y se etiquetan aparte (`v2-audit-candidate-r2`, solo docs).

## Reproducibilidad del build (entorno auditor)

Comando de auditoría (target `x86_64-unknown-linux-gnu`, rustc 1.99.1):

```bash
cargo build --locked --release \
  --bin g10_pqc_tx_v2 --bin g10_btc_batch_v2 --bin g10_verify_binding_v2
sha256sum target/release/g10_pqc_tx_v2 \
          target/release/g10_btc_batch_v2 \
          target/release/g10_verify_binding_v2
```

Notas de reproducibilidad:

- El build `--locked` en debug se verificó en esta máquina (2 vCPU, 7 GB);
  el build `--release` con `lto = true` no se ejecutó aquí por tiempo/RAM y
  queda para el entorno del auditor. El `Cargo.lock` fijado arriba debe
  usarse sin cambios.
- Si el target del auditor no es `x86_64-unknown-linux-gnu`, documentar la
  diferencia y los hashes obtenidos; los hashes de binarios no son
  comparables entre targets.
- `rustc` de referencia: `1.99.1 (58cf8f9c3 2026-10-13)`; el shell interactivo
  de esta máquina reporta `stable 1.100.1`, por lo que el auditor debe fijar
  explícitamente el toolchain 1.99.1 para comparar.

## Preguntas abiertas del auditor (respuestas)

1. **¿Validación semántica de `network`/`fee_unit` redundante con la
   criptográfica?** En v2 ambos campos están dentro del mensaje canónico
   firmado (`network_id` u16, `fee_unit_code` u8) y además se validan contra
   la tabla de registro (`validate_registry`); la validación semántica no
   sustituye a la firma, la refuerza. Un cambio de red o unidad cambia el
   mensaje y rompe firma y digest.
2. **¿Robustez ante campos extra o faltantes?** Campos faltantes requeridos
   fallan al deserializar (`serde`); campos extra desconocidos en el JSON
   son ignorados actualmente por `serde` (no `deny_unknown_fields`), por lo
   que no invalidan el recibo. Los 21 casos cubren manipulaciones, no
   campos extra. Si el auditor exige rechazo estricto de campos extra, es
   un delta fix posterior a `c0c4968` (añadir `#[serde(deny_unknown_fields)]`
   o parser canónico estricto) y requiere nueva auditoría/delta-review.
3. **¿RBF en BTC v2 cubierto?** `g10_btc_batch_v2` sí marca todas las
   entradas con `sequence = 0xfffffffd` (BIP125 opt-in RBF); la tx v2
   `a9e0937a…` confirmada en bloque **168192** tiene `vin[0].sequence =
   0xfffffffd`. No existe aún un comando de reemplazo en v2; el flujo
   completo de reemplazo (original → reemplazo → confirmación) está validado
   en v1 con `g10_btc_rbf_replace` (`2073239a…` → `b5858565…`, bloque
   168165). Si el auditor lo considera crítico para v2, es candidato
   post-auditoría.

- Cualquier cambio posterior en los ficheros en alcance requiere nueva
  auditoría y nuevo tag.
