#!/usr/bin/env bash
# Compila el CLI del core y lo copia como sidecar con el sufijo del target.
#
# Uso: ./scripts/prepare-sidecar.sh [ruta-al-core] [target-triple]
#   ruta-al-core   por defecto $CORE_PATH o ../cold_wallet_points
#   target-triple  por defecto el host de rustc
set -euo pipefail

CORE="${1:-${CORE_PATH:-$HOME/cold_wallet_points}}"
TRIPLE="${2:-$(rustc -vV | awk '/^host:/{print $2}')}"

if [[ ! -f "$CORE/Cargo.toml" ]]; then
  echo "error: no encuentro el core en $CORE (pasa la ruta como argumento)" >&2
  exit 1
fi

echo "==> compilando qwallet-testnet para $TRIPLE"
cargo build --release --manifest-path "$CORE/Cargo.toml" --bin qwallet-testnet

BIN="$CORE/target/release/qwallet-testnet"
[[ "$TRIPLE" == *windows* ]] && BIN="$BIN.exe"
if [[ ! -f "$BIN" ]]; then
  echo "error: no existe $BIN" >&2
  exit 1
fi

mkdir -p src-tauri/binaries
DEST="src-tauri/binaries/qwallet-testnet-$TRIPLE"
[[ "$TRIPLE" == *windows* ]] && DEST="$DEST.exe"
cp "$BIN" "$DEST"
chmod +x "$DEST" 2>/dev/null || true
echo "==> sidecar: $DEST"
