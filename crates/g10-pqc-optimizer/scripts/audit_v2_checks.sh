#!/usr/bin/env bash
# Comprobaciones locales equivalentes al CI de auditoría G10PQC2 (D6/D8/D14/D15).
set -euo pipefail
cd "$(dirname "$0")/.."

echo "[1/7] fmt"
cargo fmt --all -- --check

echo "[2/7] Cargo.lock bloqueado + tests/vector"
cargo test --locked --lib attest_v2::tests
cargo test --locked --test g10pqc2_vector

echo "[3/7] clippy sin warnings (default testnet)"
cargo clippy --locked --lib --bins -- -D warnings

echo "[4/7] sin TODO/FIXME/unimplemented/todo!/panic! en v2"
files=(src/attest_v2.rs src/bin/g10_verify_binding_v2.rs src/bin/g10_pqc_tx_v2.rs src/bin/g10_btc_batch_v2.rs)
if grep -nE 'TODO|FIXME|unimplemented!|todo!\(|panic!' "${files[@]}"; then
  echo "ERROR: marcador prohibido en ficheros de alcance" >&2
  exit 1
fi

echo "[5/7] vector normativo inmutable"
sha256sum -c <<'EOF'
34238344353a3cd1ae8617e08ed8f0d6f6dfe0d7ebdd6d25d7062d53992b774c  tests/vectors/g10pqc2_btc_vector.json
EOF

echo "[6/7] build bloqueado"
cargo build --locked --bin g10_verify_binding_v2
cargo build --locked --bin g10_pqc_tx_v2
cargo build --locked --bin g10_btc_batch_v2

echo "[7/7] feature mainnet excluye v1 y v2 compila"
cargo check --locked --no-default-features --features mainnet --bin g10_pqc_tx_v2
if cargo check --locked --no-default-features --features mainnet --bin g10_pqc_tx 2>/dev/null; then
  echo "ERROR: binario v1 compiló en mainnet" >&2
  exit 1
fi

echo "OK: audit_v2_checks"
