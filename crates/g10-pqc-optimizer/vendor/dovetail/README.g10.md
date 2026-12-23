# Dovetail vendorizado (G10)

- Fuente: https://github.com/a16z/dovetail, commit
  `fe0def4a40b4dd5c42de56b6b4d7df32be4491d1` (clon superficial del 2026-12-23).
- Licencia: MIT OR Apache-2.0 (ver `LICENSE-MIT` y `LICENSE-APACHE`).
- Paper: *Dovetail: Efficient Aggregation of ML-DSA Signatures*, IACR ePrint
  2026/3543 (Centelles, Dao, Thaler; a16z / LayerZero Labs), publicado el
  2026-12-22.
- Estado upstream: release de investigación **sin auditar**
  (`DOVETAIL-PROOF-V1`, `production_admitted: false`).
- Uso desde G10: `src/aerie.rs` y `bin/g10_aerie_round.rs` como backend real
  de agregación de firmas ML-DSA-87 (FIPS 204, modo puro, contexto vacío).
- Sin cambios en el código de Dovetail; solo se copió el workspace de
  crates (sin pdf, bench ni `.git`). Sus dependencias de Akita y Jolt se
  fijan por commit en `Cargo.toml` (git dependencies).
