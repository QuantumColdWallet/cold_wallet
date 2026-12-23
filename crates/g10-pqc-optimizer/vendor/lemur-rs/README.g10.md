# lemur-rs vendorizado (G10)

- Fuente: https://github.com/lemur-sig/lemur (`lemur-rs/`), commit
  `0a32529de1b14dfc20af1065c38c075921e9044e` (main, 2026-12-22).
- Licencia: MIT (ver `LICENSE`).
- Paper: *Lemur: Scalable Post-Quantum Synchronized Multi-Signatures*,
  IACR ePrint 2026/1161.
- Cambios respecto al upstream: se copió el crate de librería (src/, sin
  bins), se eliminó la sección `[profile.release]` del Cargo.toml (Cargo
  ignora perfiles de dependencias) y se aplicó `rustfmt` (solo formato; sin
  cambios de lógica) para que `cargo fmt --all -- --check` pase. El crate
  está excluido del workspace (`exclude = ["vendor/lemur-rs"]`), por lo que
  clippy no linta el vendor.
- Uso desde G10: `src/lemur_real.rs` y `bin/g10_lemur_real.rs` para la ronda
  real de agregación (perfil embarcado `D256_K4`, τ=20).
