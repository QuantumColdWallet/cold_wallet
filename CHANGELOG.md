# Changelog

Todos los cambios notables de este proyecto se documentan aquí.
Formato basado en [Keep a Changelog](https://keepachangelog.com/);
versionado [SemVer](https://semver.org/).

## [Unreleased]

### Fixed

- **Binario Linux estático** (`x86_64-unknown-linux-musl` + `crt-static`). El
  tarball anterior se compilaba en `ubuntu-22.04` y exigía `GLIBC_2.34`, así que
  moría con `version 'GLIBC_2.34' not found` en Ubuntu 20.04, Debian 11 y
  RHEL/Rocky 8. El binario nuevo no depende de glibc ni de `libssl` y se
  prueba en CI dentro de `ubuntu:20.04`, `debian:11`, `rockylinux:8` y
  `alpine:3.20` antes de publicarse.
- **Verificación de descargas**: `SHA256SUMS` lista los cuatro assets, por lo
  que `sha256sum -c SHA256SUMS` fallaba en cualquier máquina que hubiera
  bajado una sola plataforma. Ahora se publica también `<asset>.sha256` por
  archivo y las guías usan `sha256sum -c SHA256SUMS --ignore-missing`.
- **Contenido del tarball**: incluye `README.md`, `LICENSE` y `TESTNET.md`
  dentro de `qwallet-testnet-<versión>-<plataforma>/`, con permisos
  normalizados (755 binario, 644 docs) y propietario 0/0 en lugar de
  `runner/runner`.

## [0.6.0] — 2026-12-02

Migración de consenso a **BTQ Core v0.6.0-testnet (Dilithium5-only, fresh
genesis)**. ⚠️ BREAKING: las firmas P2MR pasan de ML-DSA-44 (Dilithium2) a
**ML-DSA-87 (Dilithium5)** — pubkey 2 592 B, firma cruda 4 627 B (+1 de
sighash). Claves y direcciones derivadas con 0.5.0 no son válidas en la nueva
testnet de BTQ.

### Changed

- `BtqDilithiumKeyPair` y todas las rutas P2MR (`src/btq.rs`, multisig, PSBT,
  `src/tx/btq.rs`, CLI `sign-raw-p2mr`) usan ML-DSA-87.
- Domain tag de derivación BTQ: `QuantumWallet BTQ ML-DSA-87 keygen`; las
  claves derivadas de un mismo seed cambian respecto a 0.5.0.
- WIF BTQ: SK expandida 4 896 B + PK 2 592 B; witness single-key 2 596 B.
- `doc-btq/DILITHIUM_PSBT_DESIGN.md` v1.1 y documentación de auditoría
  (`AUDIT_SCOPE.md`, `SECURITY.md`, `THREAT_MODEL.md`) alineadas a v0.6.0.

### Added

- Evidencia on-chain ML-DSA-87 P2MR (receive + spend confirmados en BTQ
  v0.6.0-testnet): `docs/evidence/btq-dilithium5-p2mr-validated.md`.

## [0.5.0] — 2026-11-20

Release de cierre de fases testnet: **"listo para auditoría"**, NO
mainnet-ready. Mainnet sigue bloqueado en el CLI hasta auditoría externa.

### Added

- **Fase 1.1 — Aislamiento de claves clásicas por red**: `classical_for(network)`
  con paths BIP-44/84 (BTC m/84'/coin'/0'/0/0, ETH m/44'/60'/0'/0/0,
  SOL m/44'/501'/0'/0/0, BTQ m/44'/coin'/1'/0/0). ⚠️ BREAKING: todas las
  addresses P2WPKH/ECDSA cambian respecto a versiones anteriores; P2MR no cambia.
- **Fase 1.2 — HD Dilithium**: derivación determinista ML-DSA desde seed con
  vectores de test (`src/hd_dilithium.rs`, feature `hd-dilithium`).
- **Fase 1.3 — CI**: GitHub Actions (build + test + clippy `-D warnings` +
  fmt + `cargo audit`).
- **Fase 2 — BTQ multisig + PSBT**: hoja acumuladora m-of-n Dilithium,
  addresses P2MR (witness v2, bech32m), sighash BIP-342 epoch 0x00, control
  block 0xc1, witness en orden reverso; PSBT con typed fields BTQ
  (0x19/0x1A/0x1B); cliente RPC de nodo (`btq_node.rs`) con las formas de
  respuesta reales de btq-core v0.5.0. Validado end-to-end en testnet con
  tx 2-of-3 financiada y confirmada on-chain; interop byte-match contra nodo
  real (`tests/btq_interop_tests.rs`).
- **Fase 3 — Monitoreo PQ**: evaluación de exposición cuántica por cadena
  (BTC script types, ETH nonce, SOL pubkey expuesta) con reportes y alertas
  de migración (`src/monitoring.rs`).
- **Fase 3 live — Monitoreo en vivo**: `monitoring::live` con clientes
  read-only Esplora (BTC), JSON-RPC (ETH/SOL) y UTXOs BTQ; `Reporter` que
  persiste `~/.qwallet/reports/YYYY-MM-DD.{json,txt}` y alerta si hay fondos
  en direcciones PQ-vulnerables. Nuevo subcomando CLI `qwallet-testnet monitor`
  (pensado para cron cada 6 h). 10 tests nuevos + test live env-gated
  (`MONITOR_LIVE=1`).
- Documentación de seguridad: `SECURITY.md`, `THREAT_MODEL.md`,
  `AUDIT_SCOPE.md`, `docs/ROADMAP.md`, `docs/FASES_IMPLEMENTADAS.md`.

### Changed

- `refactor(gf256)`: Add/Sub en GF(2^n) implementados como BitXor
  (semántica correcta de característica 2; elimina falso positivo clippy).
- CLI `send`: `BtqSource` explícito (`--from auto|p2mr|p2wpkh`) con fallback
  P2WPKH→P2MR; validación temprana de address destino; mainnet rechazado.
- Dependencias revertidas a versiones estables (lockfile).

### Security

- **Purga de historial de seeds**: los `pq_seed.hex` (seeds reales de prueba,
  48 B) y backups que estuvieron publicados en el historial fueron
  eliminados por reescritura completa (filter-branch). Verificado: ningún
  commit contiene `pq_seed*`, `wallets/` ni `backups/`.
- `.gitignore` endurecido: `/wallets/`, `/backups/`, `*.hex`, `pq_seed*`,
  `*.tar.gz.gpg` — el material de wallet no puede re-commitearse.
- **Rotación + barrido**: wallet `qw-rotated` con seed fresco (2026-11-19);
  fondos de addresses comprometidas barridos el 2026-11-20 (BTQ testnet tx
  `e6f51634…`, BTC testnet4 tx `dafc36d4…`). Los seeds antiguos se consideran
  comprometidos permanentemente. Detalles en `SECURITY.md`.

### Known limitations

- Mainnet no soportado operativamente (requiere auditoría + nodo mainnet).
- Android JNI es stub con StrongBox **simulado** (keypair en software).
- Sin iOS, sin GUI desktop, sin recovery flow de usuario final.
- PSBT: solo una hoja TapTree; sin annex; account=0 en la mayoría de paths.
- ~~`doc-btq/DILITHIUM_PSBT_DESIGN.md` pendiente~~ → redactado (normativo v1,
  ver `AUDIT_SCOPE.md` §8).

## [0.4.0] — 2026-10-29

- CLI testnet público, artefactos firmados en `dist/`.
- Derivación clásica previa al aislamiento por red (addresses distintas a
  v0.5.0; el binario 0.4.0/0.5.0-pre-1.1 en `dist/` permite barrer fondos
  antiguos si hiciera falta).