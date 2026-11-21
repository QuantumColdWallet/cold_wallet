# Quantum Wallet v0.5.0 — Release Notes

**Fecha:** 2026-11-20
**Estado:** testnet/regtest — LISTO PARA AUDITORÍA. **NO mainnet-ready.**

## Resumen

Cierre de las fases 1.1, 1.2, 1.3, 2 y 3 del roadmap post-cuántico, más la
integración live de monitoreo y el cierre del incidente de seguridad de
seeds expuestos.

## Lo nuevo

- **BTQ multisig Dilithium + PSBT (Fase 2)**: hoja acumuladora m-of-n,
  addresses P2MR (witness v2, bech32m), sighash BIP-342 epoch 0x00, control
  block 0xc1, witness en orden reverso. Workflow PSBT 2-of-3 financiado
  **confirmado on-chain en BTQ testnet**; interop byte-match contra nodo
  btq-core v0.5.0 real.
- **HD Dilithium (Fase 1.2)** con vectores de test deterministas.
- **Aislamiento de claves clásicas por red (Fase 1.1)**: paths BIP-44/84
  por cadena; BTQ con account=1. ⚠️ BREAKING: las addresses P2WPKH/ECDSA
  cambian respecto a builds anteriores (P2MR no cambia).
- **Monitoreo PQ en vivo (Fase 3 live)**: `qwallet-testnet monitor` consulta
  Esplora (BTC), JSON-RPC (ETH/SOL) y UTXOs BTQ en modo solo lectura,
  persiste reportes `~/.qwallet/reports/YYYY-MM-DD.{json,txt}` y alerta si
  hay fondos en direcciones PQ-vulnerables. Listo para cron cada 6 h.
- **CI (Fase 1.3)**: build + test + clippy `-D warnings` + fmt + cargo audit.

## Seguridad (incidente de seeds — cerrado)

- Seeds de prueba publicados en el historial git fueron **purgados**
  (reescritura completa; verificado cero rutas sensibles en todo commit).
- Wallet rotado `qw-rotated` con seed fresco; material antiguo archivado
  fuera del repo con permisos 700.
- **Fondos barridos** de addresses comprometidas (2026-11-20):
  - BTQ testnet P2MR → rotado: tx `e6f516342f2ba47941c3ba52b722eff0bbddcce673c3ae895e68a220901603e9` (confirmada).
  - BTC testnet4 → rotado: tx `dafc36d43dd289ab389bf7330d71feb39897519391634b66f7294ff07cc5177f`.
- `.gitignore` endurecido contra re-commit de material de wallet.
- Política de divulgación: `SECURITY.md`. Modelo de amenazas: `THREAT_MODEL.md`.

## Calidad

- **266 tests pasando, 0 fallos** (`cargo test --all-features`; 2 ignorados
  env-gated: interop BTQ con nodo real y live monitoring, activables con
  `BTQ_RPC_*` y `MONITOR_LIVE=1`).
- Gates verdes: `clippy --all-targets --all-features -- -D warnings`,
  `cargo doc --no-deps --all-features` (0 warnings), `cargo build --release`,
  `cargo fmt --check`.

## Artefactos

- `dist/quantum-wallet-testnet-0.5.0-linux-x86_64.tar.gz` (regenerado desde
  el código de este release; incluye el subcomando `monitor`).
- `dist/SHA256SUMS` + firma GPG (`.asc`).
- Tag firmado `v0.5.0`.

## Limitaciones conocidas

- Mainnet bloqueado en el CLI hasta auditoría externa + nodo mainnet.
- Android JNI: StrongBox **simulado** (no production-ready). Sin iOS/GUI.
- PSBT: una sola hoja TapTree, sin annex, account=0.
- Diseño normativo: `doc-btq/DILITHIUM_PSBT_DESIGN.md` (incluido en el
  paquete de auditoría; ver `AUDIT_SCOPE.md` §8).

## Próximos pasos

Ver `docs/ROADMAP.md`: force-push de la historia purgada, auditoría externa
BTQ, preparación mainnet con límites operativos, bug bounty.