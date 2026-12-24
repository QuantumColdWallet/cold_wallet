#!/usr/bin/env bash
# Build de auditoría G10PQC2 y hashes de los binarios v2 (entorno auditor).
set -euo pipefail
cd "$(dirname "$0")/.."
cargo build --locked --release \
  --bin g10_pqc_tx_v2 --bin g10_btc_batch_v2 --bin g10_verify_binding_v2
sha256sum target/release/g10_pqc_tx_v2 \
          target/release/g10_btc_batch_v2 \
          target/release/g10_verify_binding_v2
