# Programa de puntos — Quantum Cold Wallet

Sistema de puntos **sidecar**: acredita puntos por cada transacción de una
dirección BTQ (`tbtq1z…`) y aplica multiplicadores x3 / x5 / x10 / x20 pagados
en USDC en Solana.

Regla de oro: **no toca la cartera**. No cambia derivación de claves, seeds,
direcciones P2MR, PSBT ni firmas. Vive en su propio workspace (`points/`), con
sus propias dependencias, y el crate de la cartera no lo referencia.

## Estado

| Pieza | Estado |
|---|---|
| Reglas de puntos y multiplicadores | Implementadas y testeadas (34 tests) |
| Backend anti-sybil + store + autorizaciones | Implementado y testeado (49 tests) |
| Anti-sybil cableado a `authorize` | Implementado: 4 reglas + 10 tests de integración |
| `tx_count` desde el indexador BTQ | Implementado; el override CLI exige `--allow-cli-tx-count` |
| IP del request HTTP (no de un flag) | Implementado: `serve`; `--ip` exige `--allow-cli-ip` |
| Persistencia del store | SQLite (`.db`) con supervivencia a reinicios; JSON v0 sigue abriendo |
| Rotación de `backend_signer` | Runbook + 2 tests `ProgramTest` |
| Firma de compra con el CLI (`sign --btq`) | Implementada; e2e sin herramienta externa |
| Límite diario de puntos | 3 tests `ProgramTest` (incluye borde 23:59:59 → 00:00:01) |
| Programa Anchor | Compila, IDL generado, `.so` SBF construido |
| Tests `ProgramTest` (CPI USDC real, reloj virtual, replay) | 20 tests en verde |
| Cliente `multiplier-buyer` | Implementado y testeado (4 tests) |
| Deploy a devnet | **Hecho**: `GqoG6pz…` (SBPF v3, 358 096 B); última actualización slot 531 359 722 |
| Config + contador + ATA de tesorería en devnet | Inicializados (USDC devnet `4zMMC9…`) |
| Compra end-to-end en validator local | **Verificada**: x10, 10 USDC, +30 d, tesorería cobró |
| Compra en devnet con USDC real | **Verificada**: tx `27YrfyR7…`, x10, 10 USDC, 30 d |

Program id:
`GqoG6pzkAPqDejVP6q3iH9xpVNrd1Mut4YrmKaX8rARb`

Artefactos: `target/deploy/quantum_points.so` (SBPF v3, 358 096 B;
`readelf -h` → `Flags: 0x3`), `target/idl/quantum_points.json` (7 instrucciones).

## Garantías de no-regresión (verificadas, no prometidas)

| Garantía | Cómo se comprueba |
|---|---|
| La dirección P2MR de una cartera existente no cambia | `backend/tests/wallet_compat.rs` deriva la dirección con *ambas* implementaciones (`quantum-wallet` y `points-core`) sobre la pubkey real de `wallets/*/pq_public_key.hex` y exige igualdad exacta |
| El store del backend anterior sigue abriendo | `store_compat.rs` carga un `store.json` v0 (sin `purpose` ni `schema_version`) y lo consume sin migración |
| La cartera sigue compilando y pasando su suite | `cargo test --lib` en la raíz: 187/187 |
| Ningún fichero de la cartera se modifica | `find . -newermt … -not -path './points*'` vacío |
| El programa hace lo que dicen las reglas | `ProgramTest` ejecuta el `entry` real con SPL Token de verdad |

## Estructura

```
points/
├── core/                       # no_std: TODAS las reglas (se enlaza on-chain)
│   ├── tiers.rs                #   precios y TTL por tier
│   ├── purchase.rs             #   compra/renovación: no acumula, no degrada, TTL justo
│   ├── points.rs               #   puntos por tx, límite diario UTC, valor efectivo
│   ├── record.rs               #   layout de bytes de las cuentas (contrato público)
│   ├── authz.rs                #   mensajes canónicos + data del precompilado Ed25519
│   ├── ix.rs                   #   data de instrucción (discriminador + Borsh)
│   └── p2mr.rs                 #   derivación de dirección BTQ idéntica a la cartera
├── backend/                    # std: CLI/servidor off-chain
│   ├── store.rs                #   challenges single-use (JSON v0 + SQLite)
│   ├── sybil.rs                #   1 wallet/IP, 10 tx, VPN/datacenter, atestación
│   ├── verifier.rs             #   tx_count desde el indexador BTQ (fail-closed)
│   ├── authorize.rs            #   puerta: cripto + anti-sybil; solo entonces firma
│   ├── server.rs               #   HTTP: IP del request, /v1/challenge, /v1/authorize
│   └── purchase_authorizer.rs  #   verifica ML-DSA-87 y emite autorización Ed25519
├── client/                     # multiplier-buyer: buy, status, init-*, rotate-signer
├── programs/quantum-points/    # programa Anchor (envoltorio fino sobre core)
│   └── tests/                  #   20 tests ProgramTest
├── scripts/                    #   verify.sh, deploy-devnet.sh
├── Anchor.toml
└── docs/                       # MULTIPLIER.md, DEPLOY_DEVNET.md, AUDIT_SCOPE.md,
                                # BACKEND_KEY_ROTATION.md
```

## Tiers

| Tier | Precio | TTL |
|------|--------|-----|
| x3  | 3 USDC  | 7 días  |
| x5  | 5 USDC  | 15 días |
| x10 | 10 USDC | 30 días |
| x20 | 20 USDC | 30 días |

El multiplicador **no se acumula** (x10 + x10 = x10, TTL extendido), no se puede
degradar mientras está vigente, y vuelve a x1 al expirar. Máximo 10
acreditaciones por dirección y día UTC.

## Verificación

```bash
cd points
bash scripts/verify.sh        # 107 tests + tipo-check del programa
```

Reparto actual: 34 (core) + 49 (backend) + 4 (cliente) + 20 (ProgramTest) = **107 en verde**.

### Compra end-to-end (validator local, verificada)

El flujo completo se probó contra `solana-test-validator` 4.5 (mismo runtime que
devnet, sin gastar SOL reales), **solo con el CLI**:

1. deploy del `.so` v3 + `init-config` con un mint de prueba (6 decimales).
2. `points-backend challenge` → challenge de 32 B single-use.
3. `qwallet-testnet sign --btq` firma `purchase:{btq}:10:{challenge}:1` con la
   clave BTQ de la cartera y emite pubkey + firma.
4. `points-backend authorize --ip … --tx-count 10` verifica ML-DSA-87, binding
   P2MR y anti-sybil; solo entonces emite la autorización Ed25519.
5. `multiplier-buyer buy` → 10 USDC a la tesorería.
6. `status` on-chain: `multiplier=10`, `expires_at=purchased_at+30 d`,
   `amount_paid=10 000 000`, `effective_multiplier=10`.

Resultado: tesorería +10 USDC, comprador −10, registro y replay guardados
(`last_challenge_hex`). Devnet no se usó para esto porque el mint USDC real no
se puede acuñar desde aquí.

**Dos claves PQ**: `sign` (sin flag) usa la clave maestra
(`QuantumWallet ML-DSA-87 keygen`); `sign --btq` usa la clave BTQ
(`QuantumWallet BTQ ML-DSA-87 keygen`), que es la dueña de la dirección P2MR y
la única que satisface el binding del backend.

Límite diario: `tests/daily_limit.rs` cubre 10 OK + 11º rechazado con
`DailyTxLimitReached` (Custom 6013), el borde 23:59:59 → 00:00:01 y dos días
consecutivos completos.

## Build y deploy

Devnet corre Agave **4.5** y tiene activo SIMD-0500: **solo acepta SBPF v3**.
Los ELF v0/v1/v2 fallan con `Detected sbpf_version required by the executable
which are not enabled`. Además, Agave 4.5 ya no incluye `cargo-build-sbf` y el
CLI 2.3 no entiende el tamaño de cuenta del loader nuevo.

Receta verificada en esta máquina:

```bash
# CLI 4.5 para desplegar (agave-install init 4.5.0-rc.1)
export PATH="$HOME/.local/share/solana/install/active_release/bin:$PATH"
solana --version    # 4.5.0-rc.1

# compilar SBPF v3: anchor 0.31.3 con el cargo-build-sbf de 2.3.13 + platform-tools v1.58
export PATH="$HOME/.local/share/solana/install/releases/v2.3.13/bin:$HOME/.local/bin:$PATH"
cd points
touch programs/quantum-points/src/lib.rs   # --arch no entra en la huella de cargo
anchor build --arch v3 --tools-version v1.58
readelf -h target/deploy/quantum_points.so | grep Options   # 0x3

# desplegar con el CLI 4.5 (exige --program-id explícito)
~/.local/share/solana/install/active_release/bin/solana program deploy \
  target/deploy/quantum_points.so \
  --program-id target/deploy/quantum_points-keypair.json --url devnet
```

Un build con `--arch v0` (el default de `anchor build` en 0.31) o con el CLI
2.3 no se puede desplegar en devnet. El `.so` v3 mide 358 096 B y el deploy
costó ~0.92 SOL de rent.

Estado devnet tras el deploy:

```
program            GqoG6pzkAPqDejVP6q3iH9xpVNrd1Mut4YrmKaX8rARb
config             7HhZ1rtvZCxyakt2NVFgpKg1YbF7nhxajVh1HdRjHxid
treasury_authority 8xnbju87i6c7jWxDfqkeoB6273AxKJqVGofQzo44Z1Xz
treasury_usdc_ata  DoD7cntw9HEtD2e7HS5QJ2wvMvZjAq3GYpCLjLnTvoc8
usdc_mint (devnet) 4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU
backend signer     5323d89f8b7a5d2d08b823ac363ae3860dd48e8fe478d3afe3d90a819afa477c
```

El secreto del backend (seed Ed25519 de 32 B) está en
`~/.config/quantum-points/backend.secret` (600). En producción va a KMS/HSM.

Después del deploy, una sola vez por cluster:

```bash
cargo run -p multiplier-buyer -- init-config \
  --keypair ~/.config/solana/id.json \
  --usdc-mint <MINT_USDC> --treasury-ata <ATA_TESORERIA> \
  --backend-signer-hex <PUBKEY_ED25519_DEL_BACKEND>
```

Y por cada wallet BTQ:

```bash
cargo run -p multiplier-buyer -- init-counter --btq-address tbtq1z...
```

## Uso

```bash
# Tabla activa
cargo run -p points-backend -- tiers

# 1. Challenge para comprar (10 min, single-use)
cargo run -p points-backend -- challenge --btq-address tbtq1z... --purpose purchase

# 2. La cold wallet firma purchase:{btq}:{mult}:{challenge}:{nonce} con
#    `qwallet-testnet sign --btq` (clave BTQ, la de la dirección P2MR)

# 3. Backend: ML-DSA-87 + binding + anti-sybil; solo entonces firma Ed25519
cargo run -p points-backend -- authorize --intent intent.json \
  --backend-secret-hex <64 hex> --ip 203.0.113.7 --allow-cli-ip \
  --tx-count 10 --allow-cli-tx-count   # solo tests; en producción `serve`

# 4. Compra
cargo run -p multiplier-buyer -- buy --multiplier 10 --btq-address tbtq1z... \
  --authorization auth.json --keypair ~/.config/solana/id.json --treasury-ata <ata>

# Estado on-chain del multiplicador
cargo run -p multiplier-buyer -- status --btq-address tbtq1z...

# Estado on-chain del programa (auditoría): Config y PointCounter
# (getProgramAccounts + decodificación de los layouts de state.rs; no necesita
#  solana-cli ni decodificar a mano)
cargo run -p points-backend -- config-status          # --json para máquina
cargo run -p points-backend -- counter-status --btq-address tbtq1z...
# ambos aceptan --rpc <url> y --program-id <id> (por defecto devnet)

# Anti-sybil (1 wallet/IP, 10 tx, VPN)
cargo run -p points-backend -- sybil-check --btq-address tbtq1z... --ip 203.0.113.7 \
  --tx-count 10 --device-verified

# Puntos efectivos (vista)
cargo run -p points-backend -- points --base-points 100 --multiplier 10 --expires-at 1790000000

# Servidor HTTP (producción): la IP sale del request, no de un flag
POINTS_BACKEND_SECRET_HEX=<64 hex> cargo run -p points-backend -- serve \
  --listen 127.0.0.1:8080 --store ~/.config/quantum-points/store.db
# POST /v1/challenge  {"btq_address":"tbtq1z..."}
# POST /v1/authorize  {"intent":{...}}
# detrás de un proxy: añadir --trust-proxy para leer X-Forwarded-For
```

## Decisiones abiertas

1. **Modelo de puntos**: los puntos base se acumulan on-chain y el multiplicador
   se aplica al leer (`efectivo = base × mult`), así que comprar x20 revaloriza
   también los puntos ya ganados. Si se prefiere acreditar `base × mult` por
   transacción, hay que añadir `effective_points` al `PointCounter` (cambio de
   layout, solo viable antes del deploy).
2. **Clave del backend**: hoy es una seed Ed25519 pasada por CLI (válido para
   devnet). En producción va a KMS/HSM y se rota con `update_backend_signer`.
3. **`server_salt`** de los hashes de IP: debe ser secreto y estable; si cambia,
   se pierde la correlación histórica de IPs.
4. **`tx_count` on-chain**: `authorize` lo consulta al indexador BTQ
   (`/api/v1/address/<addr>/txs` → `total`). El flag `--tx-count` solo se
   acepta con `--allow-cli-tx-count` (tests). La IP de `--ip` solo con
   `--allow-cli-ip`; en producción se usa `serve`, que la toma del request.

## Nota para publicación

`points/` vive dentro del paquete `quantum-wallet`. `cargo build/test` lo
ignoran, pero `cargo package/publish` lo incluiría. Si algún día se publica el
crate, añadir `exclude = ["points/**"]` al `Cargo.toml` de la raíz.
