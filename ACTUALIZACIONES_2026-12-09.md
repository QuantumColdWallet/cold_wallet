# Actualizaciones — cold_wallet_points

Fecha: 2026-12-09
Ámbito: cartera `quantum-wallet` (0.7.0) + sidecar `points` (hasta 0.5.1)

Este documento recoge todo lo actualizado hasta ahora: qué cambió, por qué,
cómo se verificó y qué queda abierto. Los detalles históricos completos están
en `points/CHANGELOG.md`; este archivo es la vista consolidada.

---

## 1. Estado en una vista

| Elemento | Estado |
| --- | --- |
| Cartera `quantum-wallet` | **0.7.0** construida, empaquetada y firmada. **No publicada** en GitHub |
| Programa on-chain (devnet) | `GqoG6pzkAPqDejVP6q3iH9xpVNrd1Mut4YrmKaX8rARb` |
| Última actualización del programa | slot **531 359 722**, `.so` 358 096 B (SBPF v3) |
| Sidecar `points` | 0.5.1 en CHANGELOG; 107 tests en verde |
| Warnings propios | **0** (build, tests y clippy con `-D warnings`) |
| Bloqueos | Ninguno de código |
| Pendientes | KMS/HSM, indexador propio, publicar release 0.7.0 |

---

## 2. Cartera — 0.6.0 → 0.7.0

### 2.1 `sign --btq`

Se añadió el flag `--btq` a `qwallet-testnet sign`. Firma con la clave
**BTQ ML-DSA-87** (la que deriva la dirección P2MR) en lugar de la clave
maestra.

Motivo: `qwallet-testnet sign` sin flag firmaba con la clave maestra y el
backend rechazaba la compra con `AddressBindingMismatch`, porque solo la clave
BTQ deriva la P2MR que se usa como identidad en el programa de puntos.

Salida del comando (verificada desde el tarball 0.7.0):

- `Public key (2592 bytes)`
- `Signature (4627 bytes)`
- verificación Ed25519/ML-DSA: `Valid: true`

El flag es **aditivo**: no cambia la derivación de claves, seeds, direcciones
P2MR, PSBT ni firmas existentes. Los tests de compatibilidad de cartera
(`backend/tests/wallet_compat.rs`) siguen exigiendo que ambas
implementaciones deriven la misma dirección.

### 2.2 Versión y artefactos

- `Cargo.toml`: `0.6.0` → `0.7.0`.
- `README.md`, `SECURITY.md` y `CHANGELOG.md` actualizados (badge, aviso de
  testnet, ejemplos con `--btq`).
- Paquete: `dist/quantum-wallet-testnet-0.7.0-linux-x86_64.tar.gz`
  - `.asc` firmado con GPG `24E8C29A7E978F0EA73CF72DA346CE966D59115D`
  - `SHA256SUMS` regenerado (incluye 0.5.0, 0.6.0 y 0.7.0) + `SHA256SUMS.asc`
    y `SHA256SUMS.signed`
  - `sha256sum -c` y las cuatro firmas GPG verifican

La release **no se subió**: la última publicada sigue siendo v0.6.0.

---

## 3. Programa de puntos — cierre de pendientes

### 3.1 `tx_count` desde el indexador (bloque #1)

- Nuevo `points/backend/src/verifier.rs`: consulta
  `GET /api/v1/address/<addr>/txs?limit=1` y usa el campo `total`.
- `authorize_purchase` ya no acepta un `tx_count` libre: el valor se obtiene
  de la cadena (`TxCountSource::Verified`) o lo aporta el servidor ya
  consultado (`Provided`).
- El flag de CLI `--tx-count` exige `--allow-cli-tx-count` (solo tests/local).
- Fail-closed: si el indexador falla o no devuelve `total`, se rechaza con
  `TxCountUnavailable`; no se firma nada.
- Verificado con el indexador real: dirección con 0 tx → `InsufficientTxCount`
  (`tx_count=0`). Antes se podía pasar `10` a mano.

### 3.2 Servidor HTTP e IP del request (bloque #5)

- `points/backend/src/server.rs` (axum + tokio): `POST /v1/challenge`,
  `POST /v1/authorize`, `GET /health`.
- La IP se toma del socket. `X-Forwarded-For` / `X-Real-IP` solo se aceptan
  con `--trust-proxy`.
- `--ip` en la CLI exige `--allow-cli-ip`.
- Los flags se validan **antes** de consumir el challenge: una configuración
  errónea ya no quema el challenge.
- Probado con indexador mock:
  - sin `--trust-proxy`, una XFF `3.5.0.1` se ignora y la compra se aprueba;
  - con `--trust-proxy`, esa misma XFF da `VpnDetected`;
  - XFF limpia + `--trust-proxy` aprueba.

### 3.3 Persistencia SQLite (bloque #6)

- `Store::open` usa SQLite para rutas `.db`/`.sqlite`: tablas `challenges` y
  `registrations`, guardado transaccional.
- El JSON v0 sigue abriéndose para compatibilidad (con migración al guardar).
- Ruta por defecto: `~/.config/quantum-points/store.db`.
- 4 tests de reinicio: challenge pendiente sobrevive, sigue siendo de un solo
  uso, los registros y el lookback por IP sobreviven, el esquema se crea solo.

### 3.4 Rotación de `backend_signer` (bloque #7)

- Nuevo comando `multiplier-buyer rotate-signer` (con `--dry-run`).
- Runbook: `points/docs/BACKEND_KEY_ROTATION.md`.
- 2 tests `ProgramTest`:
  - tras rotar, la clave vieja falla con `UnauthorizedSigner` (6005);
  - solo el admin puede rotar (`Unauthorized`, 6007);
  - la clave nueva autoriza compras.

### 3.5 Reglas on-chain (recordatorio)

| Tier | Precio | Duración |
| --- | --- | --- |
| x3 | 3 USDC | 7 días |
| x5 | 5 USDC | 15 días |
| x10 | 10 USDC | 30 días |
| x20 | 20 USDC | 30 días |

- 10 acreditaciones por día UTC; sin acumulación de tiempo; sin downgrade
  mientras el multiplicador está activo; renovación desde `expires_at`.
- Layouts: Config 193 B, PointCounter 158 B, MultiplierRecord 126 B
  (+8 B de discriminador).
- PDAs con `sha256(btq_address)` (límite de 32 B por seed); el programa
  re-verifica en cadena (`AddressHashMismatch`).

### 3.6 Despliegue en devnet

- Program id: `GqoG6pzkAPqDejVP6q3iH9xpVNrd1Mut4YrmKaX8rARb`.
- Build SBPF **v3** (devnet/Agave 4.5 con SIMD-0500 solo acepta v3):
  `anchor build --arch v3 --tools-version v1.58` + `touch` previo de la lib
  (`--arch` no entra en la huella de cargo).
- Deploy con CLI 4.5: el 2.3 calcula mal el buffer del loader nuevo.
- Última actualización: slot **531 359 722**; `readelf` flags `0x3`;
  Data Length 358 096 B; IDL 7 instrucciones.
- Config `7HhZ1rtv…`, contador `BrphsDJB…` para la P2MR de `wallets/qw-rotated`,
  tesorería `DoD7cntw9HEtD2e7HS5QJ2wvMvZjAq3GYpCLjLnTvoc8`,
  mint USDC devnet `4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU`.

### 3.7 Flujo de compra verificado

- E2E local (`solana-test-validator` 4.5) solo con CLI:
  `sign --btq` → `authorize` → `buy` → `status` (x10, 10 USDC, 30 días,
  tesorería +10).
- Rechazos comprobados: `tx_count=5` → `InsufficientTxCount`; IP de VPN →
  `VpnDetected`; replay → `ChallengeAlreadyUsed` (0x177e); downgrade → 
  `CannotDowngradeMultiplier` (0x1779). Ningún rechazo emite autorización.
- Compra en devnet con USDC real registrada en `CHANGELOG` 0.4.0
  (tx `27YrfyR7…`, x10, 30 días, tesorería +10).

---

## 4. Calidad: cero warnings (0.5.1)

Se eliminaron todos los warnings propios. No se usó `allow` indiscriminado.

| Warning | Origen | Corrección |
| --- | --- | --- |
| `unexpected cfg value` ×14 (`custom-heap`, `custom-panic`, `anchor-debug`, `target_os="solana"`) | Expansión de macros de Anchor 0.31 | `[lints.rust] unexpected_cfgs` en `programs/quantum-points/Cargo.toml` |
| `AccountInfo::realloc` deprecado | Macro `#[program]` (Anchor/Solana 2.3) | `#![allow(deprecated)]` documentado, solo en el crate del programa |
| `solana_sdk::system_instruction` deprecado | Tests | Import desde `solana_system_interface::instruction` (nueva dev-dependency) |
| `variable does not need to be mutable` | `tests/common/mod.rs` | `mut` eliminado |
| `too_many_arguments` (clippy) | `authorize_purchase` | `#[allow]` justificado: los 8 parámetros son la puerta de seguridad |
| `unwrap()` en serialización | `backend/src/server.rs` | Devuelve 500 con mensaje interno, sin panic |

Además, `scripts/verify.sh` exporta `RUSTFLAGS=-D warnings`: un warning nuevo
rompe la verificación.

Verificación:

- `cargo check --workspace --all-targets` → 0 warnings.
- `cargo clippy --workspace --all-targets -- -D warnings` → pasa.
- `bash scripts/verify.sh` → `OK`, 107/107.
- Cartera (raíz): `cargo check --all-targets` → 0 warnings.

Nota: queda una línea de Cargo, que **no es un warning de rustc**:
`proc-macro-error2 v2.0.1` será rechazado por una versión futura de Rust
(lint E0365: re-exporta `extern crate proc_macro` privado). Entra por
`aquamarine` → `solana-runtime` → `solana-program-test` (dev-dependency); no
está en el `.so` desplegado. `cargo update` **no lo resuelve**: 2.0.1 es la
última versión publicada (comprobado con `cargo info`). Solo desaparecerá con
una release upstream, o parcheando la dependencia con `[patch.crates-io]`
(no recomendado para una cartera).

---

## 5. Tests

Total: **107**

| Suite | Tests |
| --- | --- |
| `points-core` (reglas, layouts, mensajes, P2MR) | 34 |
| `points-backend` (verifier, server, store, anti-sybil, compra, rotación) | 49 |
| `multiplier-buyer` (cuentas, PDAs, estado) | 4 |
| `quantum-points` ProgramTest (CPI USDC real, reloj virtual) | 20 |

Desglose ProgramTest: 1 `test_id` + 3 `daily_limit` + 5 `increments` +
2 `key_rotation` + 9 `multiplier_ttl`.

Desglose backend: 10 lib (server + verifier) + 10 `authorize_sybil` +
7 `purchase_flow` + 5 `store_compat` + 4 `store_sqlite` + 11 `sybil_rules` +
2 `wallet_compat`.

---

## 6. Comandos

```bash
cd /home/aethel117/cold_wallet_points/points

# Verificación completa (falla si hay warnings)
bash scripts/verify.sh

# Clippy estricto
cargo clippy --workspace --all-targets -- -D warnings

# Servidor
export POINTS_BACKEND_SECRET_HEX="$(cat ~/.config/quantum-points/backend.secret)"
cargo run -p points-backend -- serve --listen 127.0.0.1:8080 \
  --store ~/.config/quantum-points/store.db

# Estado on-chain
solana program show GqoG6pzkAPqDejVP6q3iH9xpVNrd1Mut4YrmKaX8rARb
```

```bash
# Cartera
cd /home/aethel117/cold_wallet_points
cargo build --release --bin qwallet-testnet
./target/release/qwallet-testnet --version   # 0.7.0
./target/release/qwallet-testnet sign --btq --wallet wallets/qw-rotated \
  --message "purchase:<btq>:10:<challenge>:<nonce>"
```

---

## 7. Archivos principales tocados

| Archivo | Cambio |
| --- | --- |
| `Cargo.toml` (raíz) | versión 0.7.0 |
| `README.md`, `SECURITY.md`, `CHANGELOG.md` (raíz) | 0.7.0 y `sign --btq` |
| `src/bin/quantum-wallet-testnet/main.rs` | flag `--btq` |
| `points/backend/src/verifier.rs` | `tx_count` desde el indexador |
| `points/backend/src/server.rs` | axum, IP del request, sin `unwrap` |
| `points/backend/src/store.rs` | SQLite + JSON v0 |
| `points/backend/src/authorize.rs` | gating IP/tx_count, `TxCountSource` |
| `points/backend/src/sybil.rs` | reglas anti-sybil intactas |
| `points/client/src/main.rs` | `rotate-signer` |
| `points/programs/quantum-points/src/lib.rs` | `allow(deprecated)` documentado |
| `points/programs/quantum-points/Cargo.toml` | lints `unexpected_cfgs`, dev-dep |
| `points/programs/quantum-points/tests/common/mod.rs` | imports y `mut` |
| `points/scripts/verify.sh` | `RUSTFLAGS=-D warnings` |
| `points/docs/DEPLOY_DEVNET.md` | estado devnet y receta v3 |
| `points/docs/MULTIPLIER.md` | flujo con anti-sybil e IP |
| `points/docs/BACKEND_KEY_ROTATION.md` | runbook de rotación |
| `points/CHANGELOG.md` | entradas 0.4.0, 0.5.0 y 0.5.1 |
| `points/README.md` | estado, tests y slot |

---

## 8. Pendientes

1. **Publicar la release v0.7.0** (artefactos listos y firmados; falta
   `gh release create`).
2. **KMS/HSM** para la seed Ed25519 del backend (operativo; hoy fichero 600).
3. **Indexador propio o réplica**: hoy se depende del indexador público para
   `tx_count`; si cae, las compras se rechazan (fail-closed).
4. **Nota de despliegue**: los cambios de 0.5.1 son lints, tests y backend; no
   alteran el bytecode. No hace falta reconstruir ni redesplegar el programa.

---

## 9. Referencias

- `points/CHANGELOG.md` — historial detallado.
- `points/docs/DEPLOY_DEVNET.md` — despliegue y operación.
- `points/docs/MULTIPLIER.md` — reglas y flujo de compra.
- `points/docs/BACKEND_KEY_ROTATION.md` — rotación de clave.
- `points/docs/AUDIT_SCOPE.md` — alcance de auditoría.
