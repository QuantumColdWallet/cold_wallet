# Quantum Wallet v0.6.0 — Release Notes

**Fecha:** 2026-12-02
**Estado:** testnet/regtest — LISTO PARA AUDITORÍA. **NO mainnet-ready.**

## Resumen

Migración de consenso a **BTQ Core v0.6.0-testnet (Dilithium5-only, fresh
genesis)**. Toda la ruta on-chain de BTQ P2MR pasa de ML-DSA-44 (Dilithium2)
a **ML-DSA-87 (Dilithium5)**.

## ⚠️ Breaking changes

- **Firmas P2MR**: pubkey 2 592 B, firma cruda 4 627 B, firma+sighash 4 628 B
  (antes 1 312 / 2 420 / 2 421 B). El leaf script single-key mide 2 596 B.
- **Derivación de claves:** cambia el domain tag HMAC del wallet BTQ a
  `ML-DSA-87 keygen` (antes `ML-DSA-44 keygen`). Un mismo seed produce claves
  y direcciones distintas a las de 0.5.0; los wallets 0.5.0 no interoperan.
- **WIF BTQ**: payload SK expandida 4 896 B + PK 2 592 B.
- La nueva testnet de BTQ arranca con **fresh genesis** (2026-11-24), por lo
  que los fondos/UTXOs de la testnet anterior no existen en esta red.

## Lo nuevo

- `BtqDilithiumKeyPair` migrado a `MlDsa87`; multisig acumulador m-of-n,
  PSBT, `sign-raw-p2mr` y el cliente RPC usan exclusivamente ML-DSA-87.
- **Evidencia on-chain** en BTQ v0.6.0-testnet:
  - receive (faucet → P2MR) `721ca1f8…` confirmada, 5 547 vB.
  - spend (P2MR → P2MR + change) `3a2a5f39…` confirmada, 590 vB.
  - Detalle: `docs/evidence/btq-dilithium5-p2mr-validated.md`.
- `doc-btq/DILITHIUM_PSBT_DESIGN.md` **v1.1** (normativo para auditoría):
  parámetros ML-DSA-87 y nodo de referencia v0.6.0-testnet. La evidencia
  histórica ML-DSA-44 se conserva con nota explícita.
- Documentación de auditoría (`AUDIT_SCOPE.md`, `SECURITY.md`,
  `THREAT_MODEL.md`, `README.md`) alineada a v0.6.0.

## Calidad

- **266 tests pasando, 0 fallos** (`cargo test --all-features`).
- Gates verdes: `cargo clippy --all-targets --all-features -- -D warnings`,
  `cargo fmt --check`, `cargo build --release --bin qwallet-testnet`.

## Artefactos

- `dist/quantum-wallet-testnet-0.6.0-linux-x86_64.tar.gz` (compilado desde
  el código de este release).
- `dist/SHA256SUMS` + `SHA256SUMS.asc` (detached) + `SHA256SUMS.signed`
  (clearsigned); `.asc` del tarball. Clave: `dist/quantum-wallet-release.asc`.

## Limitaciones conocidas

- Mainnet bloqueado en el CLI hasta auditoría externa + nodo mainnet.
- Android JNI: StrongBox **simulado** (no production-ready). Sin iOS/GUI.
- PSBT: una sola hoja TapTree, sin annex, account=0.
- El monitoreo live depende de explorers/RPC públicos de terceros.

## Próximos pasos

Ver `docs/ROADMAP.md`: auditoría externa BTQ (consensus-critical), preparación
mainnet con límites operativos, bug bounty.
