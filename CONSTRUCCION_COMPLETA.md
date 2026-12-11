# Construcción completa — cartera 0.7.0 + programa de puntos

Fecha: 2026-12-09
Alcance: `quantum-wallet` 0.6.0 → **0.7.0** y sidecar `points` hasta **0.5.1**
Estado: verificado, sin warnings propios, sin cambios pendientes en el `.so`.

Documento de conjunto: qué se construyó, en qué orden, con qué decisiones,
cómo se verificó y qué queda abierto. El detalle incremental está en
`points/CHANGELOG.md` y `ACTUALIZACIONES_2026-12-09.md`.

---

## 1. Resumen

Se construyó un programa de puntos on-chain (Anchor/Solana) que paga
multiplicadores x3/x5/x10/x20 con USDC, y se conectó con la cartera
post-cuántica `quantum-wallet` sin tocar su derivación de claves.

La cartera firma la intención de compra con su clave **BTQ ML-DSA-87** (la que
deriva la dirección P2MR). Un backend verifica esa firma, aplica reglas
anti-sybil, y solo entonces emite una autorización **Ed25519** que el programa
consume. El programa cobra USDC por CPI, escribe el multiplicador y acredita
puntos.

| Elemento | Valor |
| --- | --- |
| Cartera | `quantum-wallet` **0.7.0** (`sign --btq`) |
| Programa on-chain | `GqoG6pzkAPqDejVP6q3iH9xpVNrd1Mut4YrmKaX8rARb` |
| Red | devnet (Agave 4.5, SBPF v3) |
| Último deploy | slot **531 359 722**, `.so` 358 096 B |
| Tests cartera | **187/187** (`ml-dsa 0.1.3`, rustc 1.100.1) |
| Tests programa de puntos | **107/107** (34 + 49 + 4 + 20) |
| Warnings propios | **0** (build, tests, clippy con `-D warnings`) |
| Toolchain | rustc/cargo **1.100.1** |

---

## 2. Línea de tiempo

1. **Base (0.3.0)** — programa desplegado en devnet; flujo de compra E2E con
   USDC real; receta SBPF v3 descubierta y documentada.
2. **Bloques A/B/C (0.4.0)** — `sign --btq` en la cartera; puerta de
   autorización con ML-DSA-87 + binding P2MR + anti-sybil; límite diario con
   tests de reloj.
3. **Pendientes #1/#5/#6/#7 (0.5.0)** — `tx_count` real desde el indexador;
   servidor HTTP con IP del request; persistencia SQLite; rotación de la clave
   del backend.
4. **Publicación de la cartera (0.7.0)** — versión, paquete, firmas GPG y
   `SHA256SUMS`; `sign --btq` verificado desde el tarball.
5. **Calidad (0.5.1)** — eliminación de todos los warnings; `verify.sh` con
   `-D warnings`; clippy limpio.
6. **Actualización de entorno** — rustup a rustc 1.100.1; `cargo update` en la
   cartera (incluye `ml-dsa 0.1.3`); re-verificación completa (187/187 y
   107/107) y corrección del aviso de manifiestos (`repository`).

---

## 3. Arquitectura

```
┌─────────────────────┐
│  Cartera (offline)  │  quantum-wallet 0.7.0
│  clave BTQ ML-DSA-87│  sign --btq -m "purchase:..."
└─────────┬───────────┘
          │ pubkey 2592 B + firma 4627 B
          ▼
┌─────────────────────┐   1. verifica ML-DSA-87 y binding pubkey→P2MR
│  points-backend     │   2. pide tx_count al indexador (fail-closed)
│  authorize_purchase │   3. reglas anti-sybil (IP, ≥10 tx, atestación, VPN)
│                     │   4. solo si todo pasa: firma Ed25519 (64 B)
└─────────┬───────────┘
          │ autorización Ed25519
          ▼
┌─────────────────────┐   5. instrucción ed25519 nativa (precompile)
│  quantum-points     │   6. CPI TransferChecked USDC → tesorería
│  (Anchor, devnet)   │   7. escribe MultiplierRecord + PointCounter
└─────────────────────┘
```

Regla de aislamiento: el sidecar **no** altera derivación de claves, seeds,
direcciones P2MR, PSBT ni firmas de la cartera. El único cambio en la cartera
es el flag aditivo `--btq` y el número de versión.

---

## 4. Qué se construyó

### 4.1 Cartera `quantum-wallet` 0.7.0

- **`qwallet-testnet sign --btq`**: firma con la clave BTQ ML-DSA-87 (la dueña
  de la P2MR), no con la clave maestra.
  - Motivo: sin el flag, el backend rechazaba con `AddressBindingMismatch`.
  - Salida verificada: `Public key (2592 bytes)`, `Signature (4627 bytes)`,
    verificación `Valid: true`.
  - Aditivo: el flujo anterior sigue funcionando; no se tocó la derivación.
- **Release**: `dist/quantum-wallet-testnet-0.7.0-linux-x86_64.tar.gz` con
  `.asc`, `SHA256SUMS` (+`.asc`, `.signed`), firmado con
  `24E8C29A7E978F0EA73CF72DA346CE966D59115D`.
  - `sha256sum -c` y las cuatro firmas GPG verifican.
  - **No publicada** en GitHub (la última release es v0.6.0).

### 4.2 `points-core` (no_std + alloc)

Crate que se enlaza dentro del programa on-chain y se testea en host, para que
las reglas no puedan divergir entre host y cadena.

- Tabla de tiers: x3 3 USDC/7 d, x5 5 USDC/15 d, x10 10 USDC/30 d,
  x20 20 USDC/30 d.
- Semántica de multiplicador: sin acumulación, sin downgrade activo,
  renovación desde `expires_at`, expiración exclusiva.
- Límite de 10 acreditaciones por día UTC.
- Layouts on-chain: Config 193 B, PointCounter 158 B, MultiplierRecord 126 B
  (+8 B discriminador).
- Mensajes canónicos con prefijos distintos:
  `purchase:{btq}:{mult}:{challenge}:{nonce}` y `purchase_authorized:...`,
  `increment:...`.
- Verificación P2MR: prefijos y forma de hoja, rechazo de claves que no son
  ML-DSA-87.
- Overflow de puntos reportado, nunca envuelto.
- Decodificación tolerante a padding pero estricta con corrupción.

### 4.3 Programa Anchor `quantum-points`

- Instrucciones (IDL de 7): `initialize_config`, `init_counter`,
  `purchase_multiplier`, `increment_points`, `update_backend_signer`,
  `update_prices`, `withdraw_treasury`.
- PDAs con `sha256(btq_address)` (la dirección P2MR mide ~58 B y no cabe como
  seed de 32 B). El hash se pasa como argumento y se re-verifica en cadena
  (`AddressHashMismatch`).
- Pago: CPI real a SPL Token `TransferChecked` contra la ATA de tesorería;
  el precio y la duración salen de la tabla de tiers.
- Autorización: exige la instrucción nativa `ed25519` en la misma transacción
  y comprueba firma, mensaje, nonce y `backend_signer` vigente.
- Errores propios con códigos estables (6000–6013), usados por los tests:
  `UnauthorizedSigner` 6005, `Unauthorized` 6007, `DailyTxLimitReached` 6013,
  `ChallengeAlreadyUsed` 0x177e, `CannotDowngradeMultiplier` 0x1779.
- Rotación de `backend_signer`: solo el admin; la clave vieja deja de valer
  inmediatamente.

### 4.4 `points-backend`

- **`verifier.rs`** — `tx_count` real:
  `GET /api/v1/address/<addr>/txs?limit=1` → campo `total`. Si falla o no hay
  `total`: `TxCountUnavailable` (fail-closed).
- **`authorize.rs`** — orden estricto: firma ML-DSA-87 → binding P2MR →
  `tx_count` → reglas anti-sybil → firma Ed25519. Un rechazo nunca emite
  autorización. El challenge se consume aunque se rechace.
- **`sybil.rs`** — cuatro reglas: una wallet por IP (con lookback), ≥10
  transacciones on-chain, atestación de dispositivo, y bloqueo de
  VPN/datacenter. IP inválida o no evaluable → rechazo.
- **`store.rs`** — SQLite para `.db`/`.sqlite` (tablas `challenges` y
  `registrations`, guardado transaccional) con compatibilidad de lectura del
  JSON v0. Ruta por defecto `~/.config/quantum-points/store.db`.
- **`server.rs`** — axum/tokio: `POST /v1/challenge`, `POST /v1/authorize`,
  `GET /health`. IP del socket; `X-Forwarded-For`/`X-Real-IP` solo con
  `--trust-proxy`. Sin `unwrap` en el camino de respuesta.
- **CLI** — `tiers`, `challenge`, `authorize`, `points`, `sybil-check`,
  `serve`. `--ip` exige `--allow-cli-ip`; `--tx-count` exige
  `--allow-cli-tx-count`; los flags se validan antes de consumir el challenge.

### 4.5 `multiplier-buyer` (cliente)

- `buy`, `status`, `pda`, `init-config`, `init-counter`, `rotate-signer`
  (`--dry-run` incluido).
- Tests de orden de cuentas (coincide con el struct del programa), PDAs
  deterministas derivadas del hash, decodificación del estado y composición de
  la transacción (dos instrucciones en orden: autorización + compra).

### 4.6 Documentación y scripts

- `points/docs/DEPLOY_DEVNET.md` — estado devnet, receta SBPF v3, init,
  flujo de compra, prueba local.
- `points/docs/MULTIPLIER.md` — reglas, tiers y flujo con anti-sybil.
- `points/docs/BACKEND_KEY_ROTATION.md` — runbook de rotación.
- `points/docs/AUDIT_SCOPE.md` — alcance de auditoría.
- `points/scripts/verify.sh` — verificación completa con `-D warnings`.
- `points/scripts/deploy-devnet.sh`, `package-testnet.sh`.
- `ACTUALIZACIONES_2026-12-09.md` — resumen de cambios por bloque.

### 4.7 Calidad

- **Cero warnings propios**. Se corrigieron, no se silenciaron en bloque:
  - cfgs que expanden los macros de Anchor → declarados en
    `[lints.rust] unexpected_cfgs` del crate del programa;
  - `AccountInfo::realloc` deprecado (interno del macro) → `allow` documentado
    solo en ese crate;
  - `solana_sdk::system_instruction` deprecado en tests → import desde
    `solana_system_interface`;
  - `mut` innecesario y `unwrap` en serialización → corregidos;
  - `too_many_arguments` en la puerta de seguridad → `allow` justificado;
  - `repository` sin usar en `[workspace.package]` (cargo 1.100) → los cuatro
    manifests lo heredan.
- `verify.sh` exporta `RUSTFLAGS=-D warnings`: un warning nuevo rompe la
  verificación.
- `cargo clippy --workspace --all-targets -- -D warnings` pasa.
- Única línea restante: nota de Cargo sobre `proc-macro-error2 2.0.1`
  (lint E0365, upstream, dev-dependency de `solana-program-test`; no está en
  el `.so`). `cargo update` no la resuelve: 2.0.1 es la última publicada.

---

## 5. Modelo de seguridad

- **Fail-closed** en toda la cadena: cripto → indexador → anti-sybil → firma.
  Cualquier fallo o dato ausente rechaza; nunca se firma "por defecto".
- **Separación de claves**: la seed ML-DSA-87 de la cartera nunca sale de ella;
  el backend solo tiene una seed Ed25519 en fichero `600`
  (`~/.config/quantum-points/backend.secret`) o `POINTS_BACKEND_SECRET_HEX`.
  Nunca en `argv` ni en el repo. En producción: KMS/HSM.
- **Anti-replay**: challenge de un solo uso, ligado a propósito y con TTL;
  el mismo challenge no se puede reutilizar ni cambiar de compra a incremento.
- **Binding**: la pubkey ML-DSA-87 debe derivar la dirección P2MR declarada;
  el programa re-verifica el hash de la dirección en la PDA.
- **Límites**: 10 acreditaciones/día UTC, sin acumulación de tiempo, sin
  downgrade mientras está activo.
- **Aislamiento**: el programa de puntos no puede mover fondos de la cartera;
  solo cobra USDC al comprador y paga a la tesorería.

---

## 6. Estado on-chain (verificado)

```
Program Id:            GqoG6pzkAPqDejVP6q3iH9xpVNrd1Mut4YrmKaX8rARb
Owner:                 BPFLoaderUpgradeab1e...
ProgramData:           HGbXZ2FF9RT2LQS4azm9JrP2Q2Yv2Vb9UL1PoTsthRga
Authority:             2n6a2sv67QWaCteydvsAfQEHfPriYQepTCTg9XcdH9Tq
Last Deployed In Slot: 531359722
Data Length:           358096 bytes (SBPF v3, readelf flags 0x3)
Balance:               0.922542675 SOL
```

- Config `7HhZ1rtv…`, contador `BrphsDJB…` para la P2MR de `wallets/qw-rotated`.
- Tesorería `DoD7cntw9HEtD2e7HS5QJ2wvMvZjAq3GYpCLjLnTvoc8`.
- Mint USDC devnet `4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU`.
- Compra E2E en devnet con USDC real registrada en CHANGELOG 0.4.0
  (tx `27YrfyR7…`, x10, 10 USDC, 30 días, tesorería +10).
- **El `.so` no ha cambiado desde este deploy.** Todo lo posterior (0.5.0,
  0.5.1, manifests, tests, backend) es off-chain o metadatos.

---

## 7. Verificación

### 7.1 Comandos

```bash
cd /home/aethel117/cold_wallet_points/points
bash scripts/verify.sh                       # 107 tests, -D warnings
cargo clippy --workspace --all-targets -- -D warnings
```

```bash
cd /home/aethel117/cold_wallet_points
cargo test --lib                             # 187 tests de la cartera
cargo build --release --bin qwallet-testnet  # 0.7.0
```

### 7.2 Matriz de tests

| Suite | Tests |
| --- | --- |
| Cartera `quantum-wallet` (lib) | 187 |
| `points-core` | 34 |
| `points-backend` | 49 |
| `multiplier-buyer` | 4 |
| `quantum-points` ProgramTest | 20 |

Desglose backend: 10 lib + 10 `authorize_sybil` + 7 `purchase_flow` +
5 `store_compat` + 4 `store_sqlite` + 11 `sybil_rules` + 2 `wallet_compat`.

Desglose ProgramTest: 1 `test_id` + 3 `daily_limit` + 5 `increments` +
2 `key_rotation` + 9 `multiplier_ttl`.

### 7.3 Evidencias de la última corrida

- `verify.sh` → `OK`, exit 0, **107/107**, con rustc 1.100.1; único aviso, la
  nota de `proc-macro-error2`.
- Clippy `-D warnings` → exit 0 (rebuild completo, 28m 19s).
- Cartera: `cargo test --lib` → **187/187** con `ml-dsa 0.1.3`.
- E2E local repetido tras cada refactor: `auth_ok 10`, compra x10 por 10 USDC,
  tesorería +10, estado x10/30 días.
- E2E devnet: tx `27YrfyR7…`; replay → `ChallengeAlreadyUsed`; downgrade →
  `CannotDowngradeMultiplier`.

---

## 8. Decisiones técnicas clave

1. **SBPF v3 obligatorio en devnet**: Agave 4.5 con SIMD-0500 rechaza v0/v1/v2.
   Build con `anchor 0.31.3 --arch v3 --tools-version v1.58`; deploy con CLI
   4.5 (el 2.3 calcula mal el buffer del loader nuevo). `--arch` no entra en
   la huella de cargo: hay que `touch` la lib antes de construir.
2. **Firma con la clave BTQ, no la maestra**: solo la BTQ deriva la P2MR que
   el programa usa como identidad.
3. **PDA = `sha256(btq_address)`**: la dirección no cabe en una seed de 32 B;
   el hash se verifica on-chain.
4. **Indexador como fuente de `tx_count`**: sin confianza en el cliente; si el
   indexador cae, se rechaza (fail-closed). Pendiente: réplica propia.
5. **SQLite por defecto**: sobrevive reinicios; el JSON v0 se mantiene para no
   romper stores existentes.
6. **`-D warnings` en `verify.sh`**: la calidad no depende de revisar el log a
   mano; un warning nuevo falla la verificación.
7. **Divergencia deliberada de `ml-dsa`**: cartera en 0.1.3 (tras `cargo
   update`), sidecar en 0.1.2. No se fuerza el mismo patch en el programa
   porque cambiar cripto exige re-verificar toda la suite; ambos están
   verificados en su propio lock.

---

## 9. Tamaño del código

| Área | Ficheros `.rs` | Líneas |
| --- | --- | --- |
| Cartera (`src/`) | 64 | 12 853 |
| Sidecar (`points/`, sin `target/`) | 36 | 7 450 |

---

## 10. Pendientes

1. **Publicar la release v0.7.0** — artefactos listos y firmados; falta
   `gh release create` (decisión del usuario).
2. **KMS/HSM** para la seed Ed25519 del backend (operativo; no bloquea
   auditoría).
3. **Indexador propio o réplica** de `tx_count` (hoy dependencia externa).
4. **Repo**: el directorio de trabajo no tiene `.git`; si se publica, decidir
   qué entra (el `.so`, `dist/` y secretos no).
5. **`proc-macro-error2`**: esperar release upstream (E0365). No bloquea.

---

## 11. Referencias

- `points/CHANGELOG.md` — historial detallado por versión.
- `ACTUALIZACIONES_2026-12-09.md` — resumen de cambios.
- `points/docs/DEPLOY_DEVNET.md` — despliegue y operación.
- `points/docs/MULTIPLIER.md` — reglas y flujo de compra.
- `points/docs/BACKEND_KEY_ROTATION.md` — rotación de clave.
- `points/docs/AUDIT_SCOPE.md` — alcance de auditoría.
- `points/README.md` — estado y estructura del sidecar.
