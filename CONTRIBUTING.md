# Contribuir a Quantum Wallet

Gracias por tu interés en contribuir. Este proyecto es software de código abierto
bajo [Apache-2.0](LICENSE). Las contribuciones se aceptan vía pull request a `main`.

## Antes de empezar

- Rust toolchain **stable** con componentes `rustfmt` y `clippy`.
- Dependencias de sistema: `pkg-config`, `libssl-dev`, `libclang-dev` (Linux) o
  `openssl`, `pkg-config` (macOS).
- Lee [SECURITY.md](SECURITY.md), [THREAT_MODEL.md](THREAT_MODEL.md) y
  [AUDIT_SCOPE.md](AUDIT_SCOPE.md). El código es material criptográfico: los cambios
  en derivación, scripts, firma o PSBT afectan a fondos reales.

## Regla de oro: nunca comites material de wallet

`.gitignore` bloquea `/wallets/`, `/backups/`, `*.hex` y `pq_seed*`. No lo relajes.
No pegues seeds, mnemonics, claves privadas ni direcciones de wallets reales en
issues, PRs, logs ni tests. Para tests usa únicamente vectores públicos estándar
(p. ej. `abandon abandon ... about`). Si encuentras material sensible en el
historial o en un PR, trátalo como incidente de seguridad y sigue
[SECURITY.md](SECURITY.md).

## Verificación local (comandos literales de CI)

Ejecuta exactamente lo que corre `.github/workflows/ci.yml`:

```bash
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo build --release --bin qwallet-testnet
cargo test --all-features

WALLET_DIR=$(mktemp -d)
./target/release/qwallet-testnet init --out-dir "$WALLET_DIR"
./scripts/verify-key-isolation.sh "$WALLET_DIR"
rm -rf "$WALLET_DIR"

RUSTDOCFLAGS='-D warnings' cargo doc --no-deps --all-features
```

Los tests de interoperabilidad con btq-core están env-gated; sin las variables
`BTQ_RPC_*` se omiten y no bloquean CI. No los actives contra fondos reales sin
revisión explícita.

Si tu cambio toca formato BTQ-PSBT o multisig, actualiza también
[`doc-btq/DILITHIUM_PSBT_DESIGN.md`](doc-btq/DILITHIUM_PSBT_DESIGN.md): es el
documento normativo que citan los tests y el paquete de auditoría.

## Pull requests

1. Crea una rama desde `main` con un alcance acotado.
2. Incluye tests para cualquier cambio de comportamiento. No debilites un gate de
   CI para hacer pasar un cambio; discútelo en el issue.
3. Describe en la PR qué invariantes criptográficos cambian (y cuáles no). Si no
   cambia ninguno, dilo explícitamente.
4. `main` exige PR, checks verdes e historial lineal. No fuerces pushes.
5. Firma tus commits/tags con GPG si puedes; la clave de release es
   `24E8C29A7E978F0EA73CF72DA346CE966D59115D` (exportada en
   `dist/quantum-wallet-release.asc`).

## Reportar vulnerabilidades

No abras un issue público. Sigue el procedimiento de divulgación en
[SECURITY.md](SECURITY.md).

## Código de conducta

La participación se rige por [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
