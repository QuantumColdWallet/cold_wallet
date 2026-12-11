# Programa de puntos — estado y comandos (2026-12-09)

Documento de traspaso: qué está desplegado, qué se verificó y cómo arrancar.
Todo lo que aparece aquí se ejecutó y comprobó en esta máquina.

## 1. Resumen

- Programa Anchor `quantum_points` desplegado en **devnet**.
- Configuración global, contador de una wallet BTQ y ATA de tesorería ya
  inicializados en devnet con el mint USDC oficial de devnet.
- Compra end-to-end verificada en `solana-test-validator` 4.5 (mismo runtime
  que devnet, sin gastar SOL), solo con el CLI: challenge → `sign --btq` →
  `authorize` (ML-DSA-87 + binding + anti-sybil) → `buy` → `status`.
- Suites: **107/107** en verde (`bash scripts/verify.sh` → `OK`).
- Compra en **devnet con USDC real** verificada: tx `27YrfyR7…` (x10, 10 USDC,
  30 días). Replay y downgrade rechazados on-chain.
- La cartera no se modificó: el programa de puntos vive en `points/` y no toca
  derivación de claves, direcciones P2MR, PSBT ni firmas.

## 2. Direcciones y artefactos

```
program id         GqoG6pzkAPqDejVP6q3iH9xpVNrd1Mut4YrmKaX8rARb
deploy slot        531 336 664 (actualizado: 531 350 627 → 531 359 722 tras 0.5.0)
.so                358 096 B, SBPF v3 (readelf: Flags 0x3)
IDL                target/idl/quantum_points.json (7 instrucciones)

config             7HhZ1rtvZCxyakt2NVFgpKg1YbF7nhxajVh1HdRjHxid   (201 B)
treasury_authority 8xnbju87i6c7jWxDfqkeoB6273AxKJqVGofQzo44Z1Xz
treasury_usdc_ata  DoD7cntw9HEtD2e7HS5QJ2wvMvZjAq3GYpCLjLnTvoc8
usdc_mint (devnet) 4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU

backend signer     5323d89f8b7a5d2d08b823ac363ae3860dd48e8fe478d3afe3d90a819afa477c
seed del backend   ~/.config/quantum-points/backend.secret (chmod 600)

wallet de deploy   2n6a2sv67QWaCteydvsAfQEHfPriYQepTCTg9XcdH9Tq
saldo restante     ~3.09 SOL en devnet
```

PDA de la wallet BTQ usada en las pruebas
(`tbtq1zyj8f6tz8gq6t0tvraqp676eunr067554ytwwwshff5pnwven5e9qznknxj`,
la P2MR de `wallets/qw-rotated`):

```
counter            BrphsDJBmZmnFN2uJeuNHN7r1BfhKnAPg2AsyFAmz7f
multiplier         CD9BWGZ27iJRADtcUPwLU3PhY3u3po5BLExD1ftFeVVf
```

> Nunca imprimir `pq_seed.hex` ni `backend.secret`. Las direcciones y pubkeys
> son públicas; las seeds no.

## 3. Por qué el build no es el "estándar"

Devnet corre **Agave 4.5** con SIMD-0500 activo:

- Solo se puede desplegar **SBPF v3**. Un ELF v0/v1/v2 falla con
  `Detected sbpf_version required by the executable which are not enabled`.
- Agave 4.5 **ya no incluye `cargo-build-sbf`**.
- El CLI 2.3 calcula el tamaño de buffer del loader viejo y falla con
  `Buffer account data size … smaller than the minimum size`. Hay que
  desplegar con el CLI 4.5.
- `--arch` no entra en la huella de cargo: si no se toca la lib, `anchor build`
  reutiliza el `.so` anterior con la arquitectura vieja.

## 4. Comandos para empezar

### 4.1 Toolchain

```bash
# CLI 4.5 (una vez; ya instalado en esta máquina)
agave-install init 4.5.0-rc.1
export PATH="$HOME/.local/share/solana/install/active_release/bin:$HOME/.local/bin:$PATH"
solana --version            # 4.5.0-rc.1

# compilador SBF: el cargo-build-sbf de 2.3.13 + platform-tools v1.58
export PATH="$HOME/.local/share/solana/install/releases/v2.3.13/bin:$HOME/.local/bin:$PATH"
```

### 4.2 Build y deploy

```bash
cd /home/aethel117/cold_wallet_points/points

# --arch no entra en la huella de cargo: forzar recompilación
touch programs/quantum-points/src/lib.rs
anchor build --arch v3 --tools-version v1.58
readelf -h target/deploy/quantum_points.so | grep Options   # debe ser 0x3

# desplegar con el CLI 4.5 (exige --program-id explícito)
~/.local/share/solana/install/active_release/bin/solana program deploy \
  target/deploy/quantum_points.so \
  --program-id target/deploy/quantum_points-keypair.json --url devnet

solana program show GqoG6pzkAPqDejVP6q3iH9xpVNrd1Mut4YrmKaX8rARb --url devnet
```

### 4.3 Verificación

```bash
cd /home/aethel117/cold_wallet_points/points
bash scripts/verify.sh     # 89 tests + tipo-check; termina en "OK"
```

### 4.4 Inicialización (ya hecha en devnet; solo una vez por cluster)

```bash
cd /home/aethel117/cold_wallet_points/points

# config global (admin = wallet de deploy)
cargo run -p multiplier-buyer -- init-config \
  --keypair ~/.config/solana/id.json \
  --program-id GqoG6pzkAPqDejVP6q3iH9xpVNrd1Mut4YrmKaX8rARb \
  --usdc-mint 4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU \
  --treasury-ata DoD7cntw9HEtD2e7HS5QJ2wvMvZjAq3GYpCLjLnTvoc8 \
  --backend-signer-hex 5323d89f8b7a5d2d08b823ac363ae3860dd48e8fe478d3afe3d90a819afa477c

# ATA de tesorería (authority = PDA)
spl-token create-account 4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU \
  --owner 8xnbju87i6c7jWxDfqkeoB6273AxKJqVGofQzo44Z1Xz \
  --fee-payer ~/.config/solana/id.json --url devnet

# contador por wallet BTQ
cargo run -p multiplier-buyer -- init-counter \
  --btq-address tbtq1zyj8f6tz8gq6t0tvraqp676eunr067554ytwwwshff5pnwven5e9qznknxj \
  --keypair ~/.config/solana/id.json \
  --program-id GqoG6pzkAPqDejVP6q3iH9xpVNrd1Mut4YrmKaX8rARb
```

### 4.5 Compra de multiplicador (flujo real)

```bash
cd /home/aethel117/cold_wallet_points/points
BTQ=tbtq1zyj8f6tz8gq6t0tvraqp676eunr067554ytwwwshff5pnwven5e9qznknxj
STORE=/tmp/points_store.json

# 1. challenge single-use (10 min)
cargo run -p points-backend -- challenge --btq-address $BTQ \
  --purpose purchase --store $STORE

# 2. la cold wallet firma purchase:{btq}:{mult}:{challenge}:{nonce}
#    con la clave BTQ (la dueña de la dirección P2MR)
qwallet-testnet sign --wallet ../wallets/qw-rotated --btq \
  --message "purchase:$BTQ:10:<challenge_hex>:1"

# 3. intent.json con btq_address, multiplier, challenge_hex, nonce,
#    device_pubkey_hex y device_signature_hex (las dos líneas del paso 2)

# 4. backend: ML-DSA-87 + binding P2MR + anti-sybil; solo entonces firma Ed25519
cargo run -p points-backend -- authorize \
  --intent /tmp/points_intent.json \
  --backend-secret-hex "$(cat ~/.config/quantum-points/backend.secret)" \
  --ip 203.0.113.7 --allow-cli-ip \
  --tx-count 10 --allow-cli-tx-count \
  --store $STORE

# 5. compra on-chain (lee la autorización del paso 4)
cargo run -p multiplier-buyer -- buy \
  --multiplier 10 --btq-address $BTQ \
  --authorization /tmp/points_auth.json \
  --keypair ~/.config/solana/id.json \
  --treasury-ata DoD7cntw9HEtD2e7HS5QJ2wvMvZjAq3GYpCLjLnTvoc8 \
  --usdc-mint 4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU \
  --rpc https://api.devnet.solana.com

# 6. estado
cargo run -p multiplier-buyer -- status --btq-address $BTQ \
  --program-id GqoG6pzkAPqDejVP6q3iH9xpVNrd1Mut4YrmKaX8rARb
```

### 4.5.1 Verificación on-chain de lo desplegado

```bash
# Config real: admin, backend_signer, mint, ATA de tesorería y tiers
cargo run -p points-backend -- config-status

# PointCounter de una dirección BTQ
cargo run -p points-backend -- counter-status --btq-address $BTQ
```

Ambos aceptan `--rpc`/`--program-id` y `--json`. Leen con `getProgramAccounts`
y decodifican los layouts de `state.rs`; si el RPC no permite esa llamada, el
comando falla con el error del RPC en vez de inventar datos.

### 4.6 Prueba end-to-end local (sin devnet, sin USDC reales)

```bash
export PATH="$HOME/.local/share/solana/install/active_release/bin:$HOME/.local/bin:$PATH"
L=/tmp/points-validator
solana-test-validator --reset --ledger "$L" --rpc-port 8899 --quiet &
solana airdrop 10 --url http://127.0.0.1:8899

cd /home/aethel117/cold_wallet_points/points
solana program deploy target/deploy/quantum_points.so \
  --program-id target/deploy/quantum_points-keypair.json \
  --url http://127.0.0.1:8899

# mint de prueba de 6 decimales
spl-token create-token --url http://127.0.0.1:8899 --decimals 6
# crear ATA del comprador y de la tesorería, mintar saldo, luego
# init-config/init-counter apuntando a --rpc http://127.0.0.1:8899
# y repetir el flujo 4.5 con ese mint y esa tesorería.
```

Resultado de la última ejecución: x10 por 10 USDC, `expires_at` +30 días,
tesorería +10, comprador −10, `last_challenge_hex` guardado, replay rechazado.
Tx `4VcschLsepREPHhXajf8GBQXUbpSCgLPWazG3u4pGoDhk3EZFFrB5BdMkzSWaqXXxsieMyHQjwRvWDzR2amgri9T`
en el validator local.

### 4.7 Compra en devnet con USDC real (hecha)

- Tx: `27YrfyR75hkwLdgptYyxZ5awK26fckWXbPgWSRCkkFmeezcNiiVvGzMMPrNcVx2CEhaPZamcoi3PMTWFvjsAyuhT`
  (slot 531 350 868).
- `status`: multiplicador 10, `amount_paid` 10 000 000, `expires_at` +30 días.
- Tesorería `DoD7…`: 10 USDC. Comprador: 10 (tenía 20).
- Replay de la misma autorización → `0x177e` (`ChallengeAlreadyUsed`).
- Downgrade x10→x3 con autorización válida → `0x1779`
  (`CannotDowngradeMultiplier`); no cobra.

### 4.8 Servidor HTTP (IP real y store SQLite)

```bash
export POINTS_BACKEND_SECRET_HEX="$(cat ~/.config/quantum-points/backend.secret)"
cargo run -p points-backend -- serve \
  --listen 127.0.0.1:8080 \
  --store ~/.config/quantum-points/store.db
# detrás de un proxy propio: --trust-proxy (lee X-Forwarded-For / X-Real-IP)
```

- `POST /v1/challenge` `{"btq_address":"tbtq1z…"}` → challenge.
- `POST /v1/authorize` `{"intent":{…}}` → autorización o rechazo anti-sybil.
- La IP sale del socket; sin `--trust-proxy` los headers se ignoran. La CLI
  `authorize` solo acepta `--ip` con `--allow-cli-ip` y `--tx-count` con
  `--allow-cli-tx-count` (tests).
- `.db` usa SQLite; `--store …/store.json` sigue abriendo el formato viejo.

## 5. Qué clave firma la intención (resuelto)

La cartera tiene dos claves PQ con domain tags distintos:

```
maestra   "QuantumWallet ML-DSA-87 keygen"        → sign (sin flag)
BTQ       "QuantumWallet BTQ ML-DSA-87 keygen"    → dueña de la dirección P2MR
```

`qwallet-testnet sign --btq` firma con la clave BTQ y emite el pubkey y la
firma que el backend necesita, así que el usuario ya no depende de herramientas
externas. El cambio es aditivo (nuevo flag + rama en `cmd_sign`): no altera
derivación, direcciones ni firmas existentes. El helper de desarrollo
`backend/examples/btq_sign.rs` se eliminó tras verificar el flujo sin él.

## 6. Abierto

1. Mover la seed Ed25519 del backend a KMS/HSM (operativo, no bloquea la
   auditoría; ver `docs/BACKEND_KEY_ROTATION.md`).
2. Dependencia operativa del indexador público
   (`explorer.bitcoinquantum.com`): si cae, las compras se rechazan
   (`TxCountUnavailable`). Para producción, indexador propio o réplica.
3. El servidor `serve` debe ir detrás de un proxy que fije `X-Forwarded-For`
   y arrancarse con `--trust-proxy`; sin proxy, no lo actives.
4. `points/` sigue dentro del paquete `quantum-wallet`, pero el crate raíz ya
   lo excluye (`exclude = ["points/**"]`).
