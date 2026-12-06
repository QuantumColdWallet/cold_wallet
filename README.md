# Quantum Wallet — cold_wallet

[![CI](https://github.com/QuantumColdWallet/cold_wallet/actions/workflows/ci.yml/badge.svg)](https://github.com/QuantumColdWallet/cold_wallet/actions/workflows/ci.yml)
![Release](https://img.shields.io/badge/release-v0.6.0-blue)
![License](https://img.shields.io/badge/license-Apache--2.0-green)
![Status](https://img.shields.io/badge/status-testnet%20%C2%B7%20audit--ready-orange)

Wallet frío **post-cuántico** en Rust: firmas ML-DSA (Dilithium, FIPS 204),
backup Shamir 4-of-4, derivación HD y soporte nativo para **BTQ** (Bitcoin
Quantum) con direcciones **P2MR** (BIP 360) y multisig Dilithium m-of-n
coordinado por PSBT.

> ⚠️ **v0.6.0 es testnet/regtest — "listo para auditoría", NO mainnet-ready.**
> El CLI rechaza mainnet por diseño. No usar con fondos reales hasta
> completar la auditoría externa (ver [`AUDIT_SCOPE.md`](AUDIT_SCOPE.md)).

## Características

| Componente | Estado |
|------------|--------|
| Core PQ: ML-DSA-87 (wallet + BTQ on-chain) | ✅ |
| Backup Shamir 4-of-4 sobre GF(256) | ✅ |
| HD BIP32 + migración BIP39 + HD Dilithium con vectores | ✅ |
| Aislamiento de claves clásicas por red (BIP-44/84, BTQ account=1) | ✅ |
| BTQ P2MR: witness v2, bech32m, hoja acumuladora m-of-n, sighash BIP-342 epoch 0x00 | ✅ validado on-chain en testnet |
| BTQ-PSBT v1 (campos tipados 0x19/0x1A/0x1B) + workflow 2-of-3 con nodo btq-core | ✅ tx confirmada en testnet |
| Monitoreo de exposición PQ (BTC/ETH/SOL) + reportes en vivo | ✅ `monitoring::live` + CLI `monitor` |
| Keystore argon2id + AES-GCM, zeroize de secretos | ✅ |
| CI: build + test + clippy `-D warnings` + fmt + cargo audit | ✅ |
| Android JNI | 🟡 stub (StrongBox simulado, no production-ready) |
| iOS / GUI desktop / hardware wallet externa | ❌ roadmap |
| QKD / p-bits / side-channel | 🧪 features experimentales |

## Inicio rápido

### Sin compilar nada (Windows, macOS, Linux)

Descarga el binario de tu sistema en [Releases](https://github.com/QuantumColdWallet/cold_wallet/releases)
(`qwallet-testnet-windows-x86_64.zip`, `…-macos-arm64.tar.gz`,
`…-macos-x86_64.tar.gz`, `…-linux-x86_64.tar.gz`), verifícalo con
`SHA256SUMS` + `SHA256SUMS.asc` y ejecútalo **sin argumentos**:

```bash
tar -xzf qwallet-testnet-linux-x86_64.tar.gz && cd qwallet-testnet-*-linux-x86_64
./qwallet-testnet        # Windows: qwallet-testnet.exe
```

El tarball de Linux incluye el binario **estático** (sin dependencia de glibc,
`libssl` ni librerías del sistema: funciona en Ubuntu 20.04+, Debian 11+,
RHEL/Rocky 8+, Arch y Alpine) más `README.md`, `LICENSE` y `TESTNET.md`.

Abre un menú numerado (crear cartera, ver direcciones, saldo, enviar, ayuda)
en español o inglés. Guía completa para principiantes:
[`QUICKSTART_ES.md`](QUICKSTART_ES.md) · [English](QUICKSTART.md).

No hay binario para iOS/Android: un CLI de escritorio no se ejecuta en móvil
(la vía móvil es la librería JNI de Android, en roadmap).

### Compilando desde el código

```bash
# Compilar el CLI (Rust estable)
cargo build --release --bin qwallet-testnet
QW=./target/release/qwallet-testnet

# 1. Crear wallet (seed aleatorio de 48 B; respaldar OFFLINE, nunca en git)
$QW init --out-dir ./qwallet

# 2. Addresses de recepción
$QW receive --network bitcoin-quantum-testnet --wallet ./qwallet   # P2WPKH + P2MR
$QW receive --network bitcoin-testnet4        --wallet ./qwallet   # P2WPKH

# 3. Enviar (solo testnet; requiere --confirm; amount y fee en sats)
$QW send --network bitcoin-quantum-testnet --wallet ./qwallet \
    --to tbtq1z… --amount 10000 --fee 1000 --from p2mr --confirm

# 4. Monitoreo de exposición PQ (solo lectura; reportes en ~/.qwallet/reports/)
$QW monitor --wallet ./qwallet \
    --networks bitcoin-testnet4,bitcoin-quantum-testnet
```

Monitoreo periódico (cron cada 6 h):

```cron
0 */6 * * * /ruta/qwallet-testnet monitor --wallet /ruta/qwallet >> ~/.qwallet/reports/cron.log 2>&1
```

Redes disponibles (`--network`): `bitcoin-testnet4`, `bitcoin-testnet3`,
`bitcoin-regtest`, `bitcoin-quantum-testnet`, `ethereum-sepolia`,
`ethereum-holesky`, `solana-devnet`, `solana-testnet` (mainnet bloqueado en
el CLI hasta v1.0 post-auditoría).

## BTQ multisig + PSBT

El multisig de producción usa la **hoja acumuladora** de btq-core
(`OP_0` + n×(`OP_TOALTSTACK <pk> OP_CHECKSIGDILITHIUM OP_FROMALTSTACK OP_ADD`)
+ `OP_m OP_GREATERTHANOREQUAL`), no el opcode legacy. Witness en orden
reverso de claves con slots vacíos para no firmantes; control block `0xc1`;
sighash BIP-342 con epoch `0x00` y solo `SIGHASH_ALL`.

- Diseño normativo: [`doc-btq/DILITHIUM_PSBT_DESIGN.md`](doc-btq/DILITHIUM_PSBT_DESIGN.md)
- Evidencia on-chain: [`docs/evidence/`](docs/evidence/) y
  [`docs/FASES_IMPLEMENTADAS.md`](docs/FASES_IMPLEMENTADAS.md) §6
- Interop contra nodo real: `tests/btq_interop_tests.rs` +
  `scripts/btq-interop-test.sh` (regtest aislado)

## Seguridad

- Política de divulgación: [`SECURITY.md`](SECURITY.md) (canal privado:
  GitHub Security Advisories).
- Modelo de amenazas: [`THREAT_MODEL.md`](THREAT_MODEL.md).
- Alcance de auditoría: [`AUDIT_SCOPE.md`](AUDIT_SCOPE.md).

**Incidente de seeds (resuelto):** seeds de prueba publicados en el
historial git fueron purgados (reescritura completa verificada), el wallet
se rotó y los fondos de addresses comprometidas se barrieron on-chain
(2026-11-20). El repo previo fue eliminado por el dueño de la cuenta.
Detalle y txids en [`SECURITY.md`](SECURITY.md). `wallets/` y `backups/`
están gitignored: **nunca commitees material de wallet**.

## Tests y calidad

```bash
cargo test --all-features                          # 266 tests, 0 fallos
cargo clippy --all-targets --all-features -- -D warnings
cargo doc --no-deps --all-features
cargo fmt --all --check
```

Tests de integración live (env-gated, se omiten por defecto):

```bash
# Interop contra nodo btq-core (regtest/testnet propio)
BTQ_RPC_URL=… BTQ_RPC_USER=… BTQ_RPC_PASSWORD=*** BTQ_RPC_WALLET=… \
  cargo test --test btq_interop_tests --all-features
# Monitoreo contra endpoints públicos (solo lectura)
MONITOR_LIVE=1 cargo test --all-features --lib monitoring::live
```

## Releases

- Tag firmado `v0.6.0` (GPG `24E8C29A7E978F0EA73CF72DA346CE966D59115D`).
- Artefactos en [`dist/`](dist/): tarball linux-x86_64 + `SHA256SUMS` +
  `SHA256SUMS.asc` (firma detached; también `SHA256SUMS.signed` clearsigned) +
  `.asc` del tarball. Clave pública: `quantum-wallet-release.asc`. Verificar:

```bash
cd dist && sha256sum -c SHA256SUMS --ignore-missing
gpg --verify SHA256SUMS.signed
gpg --verify quantum-wallet-testnet-0.6.0-linux-x86_64.tar.gz.asc \
             quantum-wallet-testnet-0.6.0-linux-x86_64.tar.gz
```

Cada asset publicado lleva además su propio `<asset>.sha256`, para verificar
una sola descarga sin tropezar con los ficheros de las otras plataformas.

- Notas: [`RELEASE_NOTES.md`](RELEASE_NOTES.md) · [`CHANGELOG.md`](CHANGELOG.md).

## Estructura del repositorio

```text
src/
  btq.rs / btq_multisig.rs / btq_psbt.rs   # P2MR, multisig, PSBT (BTQ)
  dilithium.rs / hd_dilithium.rs           # ML-DSA-87, HD PQ
  hd.rs / bip39_migration.rs               # BIP32, migración BIP39
  shamir.rs / gf256.rs                     # backup 4-of-4
  monitoring.rs / monitoring/live.rs       # exposición PQ + reportes live
  chains/ tx/ rpc/ address/ wallet/        # BTC/ETH/SOL, envío, RPCs
  android.rs                               # JNI (stub)
  bin/quantum-wallet-testnet/              # CLI
tests/                                     # integración (interop BTQ, etc.)
doc-btq/                                   # diseño normativo PSBT
docs/                                      # fases, roadmap, evidencia
scripts/                                   # interop, empaquetado, hardening
dist/                                      # artefactos de release + checksums
```

## Documentación

| Documento | Contenido |
|-----------|-----------|
| [`docs/ROADMAP.md`](docs/ROADMAP.md) | Prioridades post-v0.6.0 (auditoría, mainnet, producto) |
| [`docs/FASES_IMPLEMENTADAS.md`](docs/FASES_IMPLEMENTADAS.md) | Fases 1.1–3 cerradas + workflow PSBT validado |
| [`docs/TESTNET.md`](docs/TESTNET.md) | Guía de testers |
| [`doc-btq/DILITHIUM_PSBT_DESIGN.md`](doc-btq/DILITHIUM_PSBT_DESIGN.md) | Formato normativo BTQ-PSBT v1 |
| [`SECURITY.md`](SECURITY.md) / [`THREAT_MODEL.md`](THREAT_MODEL.md) / [`AUDIT_SCOPE.md`](AUDIT_SCOPE.md) | Paquete de seguridad/auditoría |
| [`CONTRIBUTING.md`](CONTRIBUTING.md) | Cómo contribuir, gates de CI, reglas de secretos |
| [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) | Contributor Covenant 2.1 |

## Licencia

Apache-2.0 (ver `Cargo.toml`). Texto completo en [`LICENSE`](LICENSE) y en
<https://www.apache.org/licenses/LICENSE-2.0>.
