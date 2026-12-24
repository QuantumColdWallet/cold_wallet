# Alcance de auditoría — G10PQC2 (v2)

Fecha: 24-12-2026.

## Commit de congelación de v1

- Tag: **`v1-audit-frozen`**
- Commit: **`c17253300a0291c4ca11ac51901f31b105493a61`**
- Regla: a partir de este tag no se modifica `src/attest.rs`,
  `src/bin/g10_pqc_tx.rs`, `src/bin/g10_btc_batch.rs` ni
  `src/bin/g10_verify_binding.rs`. Cualquier cambio en v1 invalida la
  auditoría y se trata como nueva versión.

## En alcance (código)

- `src/attest_v2.rs`
- `src/bin/g10_verify_binding_v2.rs`
- `src/bin/g10_pqc_tx_v2.rs`
- `src/bin/g10_btc_batch_v2.rs`
- `tests/vectors/g10pqc2_btc_vector.json`
- `tests/g10pqc2_vector.rs`

## En alcance (especificación)

- `docs/G10PQC2.md`: el auditor revisa que el código implementa lo que el
  documento describe, no la corrección del documento como texto.

## Fuera de alcance (documentación auxiliar)

- `docs/KNOWN_LIMITATIONS_V2.md`, `docs/AUDIT_SCOPE.md`, `README.md`.

## Fuera de alcance (código)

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

- **Toolchain fijado por `rust-toolchain.toml`** (en la raíz y en
  `crates/g10-pqc-optimizer/`): `channel = "1.99.1"`,
  `components = ["rustfmt", "clippy"]`, `targets = ["x86_64-unknown-linux-gnu"]`,
  `profile = "minimal"`. Verificar con `rustc --version` antes de compilar
  (`rustc 1.99.1 (58cf8f9c3 2026-10-13)`); si el auditor no usa el toolchain
  fijado, los hashes de binarios no son comparables.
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

- Build `--release` **ejecutado localmente con éxito** con el toolchain
  fijado (`rustc 1.99.1`), `CARGO_BUILD_JOBS=1`, 2 vCPU / 7 GB RAM;
  tardó ~25 min 28 s y usó ~5,3 GB de RAM en el pico. Recomendación para el
  auditor: >= 8 GB RAM y ~30 min con un job; el target
  `x86_64-unknown-linux-gnu` debe coincidir.
- Hashes SHA-256 de referencia (build local, target x86_64-unknown-linux-gnu,
  Cargo.lock `234f9091…`):

```text
57c02b6c0303286c0268a979db75f74e5d1204475f76e848418d5bdfd0db3d25  g10_pqc_tx_v2
f68452bd65d7f4aed813fbd65a8b31ed2517202721a500a713bd8c8d2ddc3ad4  g10_btc_batch_v2
1e39ba1c8015f72d58b2c7c40e107ebc777834dbe98885ab2723b4bd3306b372  g10_verify_binding_v2
```

Estos hashes corresponden al tag `v2-audit-candidate-r2` (código con
`deny_unknown_fields`, `rust-toolchain.toml`, y fix clippy 1.99 en
`src/lemur.rs`). El tag `v2-audit-candidate` (`c0c4968`) queda como baseline
inmutable; el delta es G3 + toolchain + clippy y requiere delta-review.

- Si el target o el toolchain del auditor no coincide, documentar la
  diferencia y los hashes obtenidos; los hashes de binarios no son
  comparables entre targets/toolchains.
- `rustc` de referencia fijado por `rust-toolchain.toml`: `1.99.1
  (58cf8f9c3 2026-10-13)`; sin este toolchain los hashes de binarios no son
  comparables.
- `g10_verify_binding_v2` release ejecutado: `all_ok=true`,
  `all_rejected=true`, `extra_field_rejected=true`,
  `missing_field_rejected=true`, `total_casos=21`.

## Tabla de error codes (G4)

Códigos estables; no se renumeran. Variantes nuevas se añaden con código
>= 18.

| Código | Variante | Cuándo |
|---:|---|---|
| 1 | `WrongSchema` | schema/magic/payload no es G10PQC2 (incluye G10PQC1) |
| 2 | `UnsupportedFormatVersion` | `format_version != 1` |
| 3 | `UnknownChainId` | `chain_id` fuera de {1,2,3} |
| 4 | `UnknownNetworkId` | `network_id` fuera del registro de la cadena |
| 5 | `FeeUnitMismatch` | `fee_unit_code` no corresponde a la cadena |
| 6 | `InvalidAddressBytes` | `from`/`to` con bytes no válidos para la cadena |
| 7 | `NonceInvalidLength` | nonce distinto de 32 bytes |
| 8 | `InvalidEncoding` | hex no canónico, decimal inválido o mensaje truncado/no canónico |
| 9 | `AmountOutOfRange` | `amount` > máximo de la cadena |
| 10 | `FeeOutOfRange` | `fee` > máximo de la cadena |
| 11 | `MessageReconstructionMismatch` | `message_hex` no coincide con los metadatos |
| 12 | `PayloadInvalid` | payload no canónico (excepto G10PQC1, que es código 1) |
| 13 | `PayloadDigestMismatch` | digest del payload no coincide con firma/pk/mensaje o `digest_hex` |
| 14 | `PubkeyInvalid` | pk ML-DSA-87 con longitud/formato inválido |
| 15 | `SignatureInvalid` | ambas implementaciones rechazan la firma |
| 16 | `SignatureDisagreement` | una implementación acepta y la otra rechaza |
| 17 | `DisplayMismatch` | `display` no coincide con los campos firmados |

Mapa de los 21 casos de `g10_verify_binding_v2` → `error_code` observado
(varios casos comparten código porque una comprobación anterior los rechaza;
el orden de verificación de §6 es parte del contrato):

| Caso | Código | Caso | Código |
|---|---:|---|---:|
| schema | 1 | message_hex | 1 |
| format_version | 2 | payload_hex | 13 |
| chain_id | 5 | digest_hex | 13 |
| network_id | 11 | pubkey | 13 |
| fee_unit_code | 5 | signature | 13 |
| from_bytes_hex | 11 | display_chain | 17 |
| to_bytes_hex | 11 | display_network | 17 |
| amount | 11 | display_fee_unit | 17 |
| fee | 11 | uppercase_payload_hex | 8 |
| timestamp_unix | 11 | payload_g10pqc1 | 1 |
| nonce_hex | 11 | | |

Además `extra_field_rejected` y `missing_field_rejected` son `true` en el
JSON de evidencia (`deny_unknown_fields` y campos requeridos).

## Preguntas abiertas del auditor (respuestas)

1. **¿Validación semántica de `network`/`fee_unit` redundante con la
   criptográfica?** En v2 ambos campos están dentro del mensaje canónico
   firmado (`network_id` u16, `fee_unit_code` u8) y además se validan contra
   la tabla de registro (`validate_registry`); la validación semántica no
   sustituye a la firma, la refuerza. Un cambio de red o unidad cambia el
   mensaje y rompe firma y digest.
2. **¿Robustez ante campos extra o faltantes?** `AttestationV2` y
   `DisplayV2` llevan `#[serde(deny_unknown_fields)]`: un campo extra como
   `"verified": true` o `"ml_dsa87_verified": true` hace fallar la
   deserialización, y un campo requerido faltante también. Se comprueba en
   el test `unknown_or_missing_json_fields_rejected` y en el JSON de
   `g10_verify_binding_v2` (`extra_field_rejected=true`,
   `missing_field_rejected=true`). El recibo JSON no es fuente de verdad:
   el consumidor debe verificar digest on-chain y firma aunque el parseo
   acepte el objeto.
3. **¿RBF en BTC v2 cubierto?** `g10_btc_batch_v2` sí marca todas las
   entradas con `sequence = 0xfffffffd` (BIP125 opt-in RBF); la tx v2
   `a9e0937a…` confirmada en bloque **168192** tiene `vin[0].sequence =
   0xfffffffd`. No existe aún un comando de reemplazo en v2; el flujo
   completo de reemplazo (emisión → reemplazo → confirmación) está validado
   en v1 con `g10_btc_rbf_replace` (`2073239a…` → `b5858565…`, bloque
   168165) usando el mismo esquema de `sequence`. La lógica de reemplazo de
   v1 no ha cambiado; si el auditor requiere un binario v2 de reemplazo, es
   candidato post-auditoría. Emitir RBF-opt-in sin comando de reemplazo en
   v2 no es un riesgo de doble gasto: una tx RBF sigue siendo una tx
   estándar final una vez confirmada; el reemplazo solo aplica mientras
   esté en mempool.

- Cualquier cambio posterior en los ficheros en alcance requiere nueva
  auditoría y nuevo tag.
