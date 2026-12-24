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

- Tag candidato: **`v2-audit-candidate`** (se crea al cerrar la secuencia;
  resolver el commit exacto con `git rev-parse v2-audit-candidate^{commit}`).
- Cualquier cambio posterior en los ficheros en alcance requiere nueva
  auditoría y nuevo tag.
