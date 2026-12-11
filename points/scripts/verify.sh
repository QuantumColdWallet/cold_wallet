#!/usr/bin/env bash
# Verificación completa del programa de puntos (sin red, sin toolchain SBF).
set -euo pipefail
cd "$(dirname "$0")/.."

# Los warnings son errores: un warning nuevo no puede colarse en main.
export RUSTFLAGS="${RUSTFLAGS:-} -D warnings"

echo "==> core: reglas, layouts, autorizaciones"
cargo test -p points-core

echo "==> backend: store, compat de cartera, ML-DSA-87, anti-sybil"
cargo test -p points-backend

echo "==> cliente: orden de cuentas y decodificación de estado"
cargo test -p multiplier-buyer

echo "==> programa: tipo-check de host"
cargo check -p quantum-points

echo "==> programa: tests ProgramTest (CPI USDC real, reloj virtual)"
cargo test -p quantum-points

echo "OK"
