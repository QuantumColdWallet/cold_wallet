# Changelog — programa de puntos (sidecar)

## Sin publicar — observabilidad on-chain

Cierra el gap de auditoría "¿cómo verifico la Config on-chain?" sin depender de
`solana account` + decodificar a mano.

- `points-backend config-status [--rpc URL] [--program-id ID] [--json]`: lee la
  PDA `["config"]` con `getProgramAccounts` + `memcmp` del discriminator y
  decodifica admin, backend_signer, mint, ATA de tesorería, tiers y bump.
- `points-backend counter-status --btq-address … [--rpc] [--program-id]
  [--json]`: lee la PDA `PointCounter` filtrando por `sha256(btq_address)` a
  través del `memcmp` del string (offset 44), con fallback a escanear todos los
  contadores si el offset no coincide.
- `backend/src/onchain.rs`: RPC JSON-RPC bloqueante (reqwest), cursor con
  comprobación de límites (la data del RPC no se confía) y tests de los dos
  layouts, discriminadores Anchor y truncamiento.
- `counter-status` incluye `daily_limit` (10) en la vista JSON: es la constante
  `points_core::DAILY_LIMIT` que aplica el programa, así que el auditor no
  necesita abrir el código para saber el límite diario.
- Verificado contra devnet: Config `7HhZ1rtv…` con admin `2n6a2sv6…`, mint
  `4zMMC9sr…`, ATA `DoD7cntw…` y tiers 3/7, 5/15, 10/30, 20/30; PointCounter
  `BrphsDJB…` con `points=0`, `tx_count=0`, bump 255.

## 0.5.1 — 2026-12-09

Calidad: cero warnings propios.

- `programs/quantum-points/Cargo.toml` declara los `cfg` que expanden los
  macros de Anchor (`custom-heap`, `custom-panic`, `anchor-debug`,
  `target_os = "solana"`) vía `[lints.rust] unexpected_cfgs`.
- El crate del programa silencia solo el `deprecated` de
  `AccountInfo::realloc` que genera `#[program]` (Anchor 0.31 / Solana 2.3);
  los warnings propios siguen visibles.
- Los tests usan `solana_system_interface::instruction` en vez del módulo
  deprecado `solana_sdk::system_instruction`, y sin `mut` innecesario.
- Los cuatro manifests heredan `repository.workspace = true`; cargo 1.100
  avisaba de `unused field repository in workspace.package`.
- `scripts/verify.sh` compila con `RUSTFLAGS=-D warnings`: un warning nuevo
  rompe la verificación. `cargo clippy --workspace --all-targets -D warnings`
  también pasa.
- Queda una sola nota de Cargo (no es warning de rustc): `proc-macro-error2
  v2.0.1` será rechazado por una versión futura de Rust; entra por
  `solana-program-test` (dev-dependency), no por el artefacto SBF.

## 0.5.0 — 2026-12-09

Cierre de los pendientes #1, #3, #5, #6 y #7 del plan de beta.

Añadido:

- **#1 — `tx_count` desde el indexador**: `backend/src/verifier.rs` consulta
  `GET /api/v1/address/<addr>/txs?limit=1` y usa `total`. `authorize` ya no
  acepta un `tx_count` libre: el flag exige `--allow-cli-tx-count` (tests) y,
  si el indexador falla, rechaza con `TxCountUnavailable` (fail-closed).
  Verificado: la dirección de prueba (0 tx) es rechazada con el indexador real.
- **#5 — IP desde el request**: `points-backend serve` (axum) expone
  `/health`, `/v1/challenge` y `/v1/authorize`. La IP sale del socket o, solo
  con `--trust-proxy`, de `X-Forwarded-For`/`X-Real-IP`. `--ip` en la CLI
  exige `--allow-cli-ip`. Probado: con `--trust-proxy` una XFF de AWS da
  `VpnDetected`; sin él, la XFF se ignora.
- **#6 — persistencia SQLite**: `Store::open` usa SQLite para `.db`/`.sqlite`
  (tablas `challenges` y `registrations`, transacción por guardado) y mantiene
  el JSON v0 para compatibilidad. 4 tests de reinicio.
- **#7 — rotación de `backend_signer`**: comando
  `multiplier-buyer rotate-signer`, runbook `docs/BACKEND_KEY_ROTATION.md` y
  2 tests `ProgramTest` (la clave vieja queda invalidada; solo el admin rota).

Cambiado:

- `SybilContext` ya no lleva `tx_count`; el valor se obtiene en
  `authorize_purchase` (variante `Verified`) o lo aporta el servidor ya
  consultado (`Provided`).
- El store por defecto pasa a `~/.config/quantum-points/store.db`.
- `points-backend authorize` valida los flags antes de consumir el challenge:
  una configuración errónea ya no quema el challenge.

Verificado:

- E2E local y devnet siguen pasando con el flujo nuevo (el override de test se
  usa solo con `--allow-cli-*`).
- 107/107 tests (34 core + 49 backend + 4 cliente + 20 ProgramTest).

Abierto:

- KMS/HSM para la seed del backend (operativo, no bloquea auditoría).
- Repaquetado del binario 0.7.0 con `--btq` (hecho en la cartera).

## 0.4.0 — 2026-12-09

Cierre de los bloques A, B y C del plan de beta.

Añadido:

- **A — `qwallet-testnet sign --btq`**: firma con la clave BTQ (ML-DSA-87, la
  dueña de la dirección P2MR) y emite `Public key (2592 bytes)` +
  `Signature (4627 bytes)`. El flujo de compra ya no necesita el helper
  `backend/examples/btq_sign.rs`, que se eliminó.
- **B — `points-backend/src/authorize.rs`**: puerta de compra que verifica
  ML-DSA-87 + binding P2MR, aplica las 4 reglas anti-sybil (IP única, ≥10 tx,
  atestación, VPN/datacenter) y **solo entonces** firma la autorización
  Ed25519. Un rechazo no emite autorización (fail-closed).
- **B — CLI `authorize`**: flags obligatorios `--ip` y `--tx-count`, más
  `--allow-vpn` (solo local) y `--salt`.
- **C — `programs/quantum-points/tests/daily_limit.rs`**: 3 tests del límite
  diario: 10 OK + 11º con `DailyTxLimitReached` (Custom 6013), borde
  23:59:59 → 00:00:01 y 10+10 en días consecutivos.

Cambiado:

- `purchase_authorizer` se dividió en `verify_intent` (criptografía) e
  `issue_authorization` (firma); `authorize()` sigue existiendo para tests y
  código que no pasa por anti-sybil.
- `errors` del programa pasa a `pub mod` para poder comprobar el código de
  error exacto desde los tests.

Verificado:

- E2E en `solana-test-validator` 4.5 solo con el CLI: `sign --btq` →
  `authorize --ip 203.0.113.7 --tx-count 10` → `buy` → `status` (x10, 10 USDC,
  30 días, tesorería +10).
- Rechazos por CLI: `tx_count=5` → `InsufficientTxCount`; IP `3.5.0.1` →
  `VpnDetected`. Ninguno emite autorización.
- Compra en devnet con USDC real: tx `27YrfyR7…` (x10, 10 USDC, 30 días,
  tesorería +10). Replay → `ChallengeAlreadyUsed` (0x177e); downgrade x10→x3 →
  `CannotDowngradeMultiplier` (0x1779).
- 89/89 tests en verde (34 core + 33 backend + 4 cliente + 18 ProgramTest).

Abierto:

- `tx_count` debe venir de un indexer BTQ en producción; hoy es un flag.

## 0.3.0 — 2026-12-09

Desplegado en devnet y flujo de compra verificado end-to-end.

Añadido:

- `backend/examples/btq_sign.rs`: firma de un mensaje con la clave BTQ
  (ML-DSA-87) a partir de `pq_seed.hex`, para probar el flujo sin modificar la
  cartera.
- `README`: receta de build/deploy SBPF v3 y estado on-chain de devnet.

Cambiado:

- Build: devnet corre Agave 4.5 con SIMD-0500 activo, así que **solo acepta
  SBPF v3** (`--arch v3`). El default de `anchor build 0.31` (v0) y los builds
  v1/v2 se rechazan con `Detected sbpf_version required by the executable which
  are not enabled`.
- Deploy: hay que usar el CLI 4.5 (`agave-install init 4.5.0-rc.1`); el CLI 2.3
  calcula mal el tamaño del buffer del loader nuevo (`Buffer account data size
  … smaller than the minimum size`) y `cargo-build-sbf` ya no viene incluido en
  Agave 4.5.
- `--arch` no entra en la huella de cargo: sin `touch` de la lib, `anchor build`
  reutiliza el `.so` anterior con el flag viejo.

Verificado:

- Deploy devnet: program `GqoG6pz…` slot 531 336 664, `.so` 358 096 B
  (SBPF v3, `readelf` flags 0x3), rent ~0.92 SOL.
- `init-config`, `init-counter` y ATA de tesorería creados en devnet con el
  mint USDC `4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU`; config de 201 B.
- Compra end-to-end en `solana-test-validator` 4.5: x10 por 10 USDC, TTL 30 d,
  tesorería cobró, `last_challenge_hex` guardado, replay rechazado por el
  store. Tx `4VcschLs…`.
- Suites: 78/78 en verde.

Abierto:

- `qwallet-testnet sign` firma con la clave PQ maestra, no con la clave BTQ que
  posee la dirección P2MR; el flujo de compra necesita esta última. La cartera
  deberá exponer firma con la clave BTQ (o un `sign --btq`) antes de producción.
- Sin USDC de devnet no se puede repetir la compra contra el cluster público.

## 0.2.0 — 2026-12-09

Cierre de los tres bloques que quedaban abiertos.

Añadido:

- `programs/quantum-points/tests/`: 15 tests `ProgramTest` con el `entry` real,
  SPL Token real (CPI `transfer_checked`), reloj virtual y validación de estado
  tras cada rechazo. Descubrieron y cerraron un bug real: el PDA del contador
  usaba la dirección (58 B) como semilla, por encima del máximo de 32 B.
- `backend/src/sybil.rs`: motor anti-sybil (1 wallet/IP con ventana de lookback,
  10 tx on-chain, VPN/datacenter por CIDR, atestación ML-DSA-87 obligatoria,
  hash de IP con salt). 11 tests.
- `client/`: `multiplier-buyer` con `buy` (tx de dos instrucciones), `status`,
  `init-counter` e `init-config`, más `build_purchase_instructions` testeado.
- `scripts/deploy-devnet.sh`, `scripts/verify.sh`, `Anchor.toml`.
- `core::ix::initialize_config_data`.

Cambiado:

- `init_counter(btq_address, btq_hash)`: la semilla del PDA es
  `sha256(btq_address)`. Rompe layouts previos (no desplegados).
- `idl-build` incluye `anchor-spl/idl-build` (sin eso el IDL no compila).

Verificado:

- Build SBF: `anchor 0.31.3` + `solana-cli 2.3.13` + `platform-tools v1.58`,
  `--arch 0`. `.so` 376 008 B, IDL con 7 instrucciones.
- `anchor keys sync` → `GqoG6pzkAPqDejVP6q3iH9xpVNrd1Mut4YrmKaX8rARb`.
- Deploy devnet: ELF aceptado; solo falta saldo (0.968666075 SOL + fee).
- 78 tests en verde (34 + 25 + 4 + 15).

## 0.1.0 — 2026-12-09

Primera entrega del programa de puntos, aislada de la cartera.

Añadido:

- `points-core` (no_std): tabla de tiers x3/x5/x10/x20 con TTL individual,
  máquina de compra (no acumulable, sin degradación vigente, TTL justo,
  antirreplay), acreditación por transacción con límite de 10/día UTC, valor
  efectivo, layouts de cuenta, mensajes canónicos + serialización del
  precompilado Ed25519, data de instrucciones y derivación P2MR.
- `points-backend` (std): store con challenges single-use y compatibilidad con
  el `store.json` v0 del motor anti-sybil, verificación ML-DSA-87 reutilizando
  `quantum-wallet::dilithium`, emisión de autorizaciones Ed25519, CLI
  `tiers / challenge / authorize / points`.
- `programs/quantum-points`: programa Anchor que delega las reglas en
  `points-core` y solo valida cuentas, introspección Ed25519 y CPI de USDC.
- 47 tests (33 core + 14 backend), incluida la igualdad de derivación P2MR
  contra la pubkey de una cartera real del repositorio.

Compatibilidad:

- No se modifica ningún fichero de `quantum-wallet`: la suite de la cartera
  sigue en 187/187.
- El store del backend anterior se abre sin migración (campos nuevos con
  `#[serde(default)]`, `purpose` ausente = `Registration`).

No incluido (requiere toolchain o decisión):

- Build/deploy SBF (no hay `anchor`/`solana` en la máquina).
- Tests de `ProgramTest` con CPI de USDC y reloj virtual.
- Motor anti-sybil (IP/VPN/tx_count) y cliente `multiplier-buyer`.
