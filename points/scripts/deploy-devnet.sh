#!/usr/bin/env bash
# Build SBF + deploy a devnet del programa de puntos.
#
# Requiere en PATH: anchor (0.31.x), solana (2.x) y cargo-build-sbf.
# No toca la cartera: solo compila `programs/quantum-points` y despliega.
set -euo pipefail

cd "$(dirname "$0")/.."
export PATH="${HOME}/.local/share/solana/install/active_release/bin:${HOME}/.local/bin:${PATH}"

command -v anchor >/dev/null || { echo "falta anchor en PATH"; exit 1; }
command -v cargo-build-sbf >/dev/null || { echo "falta cargo-build-sbf en PATH"; exit 1; }

CLUSTER="${CLUSTER:-devnet}"

echo "==> 1. build inicial (genera el keypair del programa)"
anchor build

echo "==> 2. anchor keys sync (fija declare_id! y Anchor.toml)"
anchor keys sync

echo "==> 3. rebuild con el id definitivo"
anchor build

echo "==> 4. saldo del wallet de deploy"
solana config set --url "$CLUSTER" >/dev/null
solana balance || solana airdrop 2 || true

echo "==> 5. deploy"
anchor deploy --provider.cluster "$CLUSTER"

PROGRAM_ID="$(anchor keys list | awk '/quantum_points/ {print $2}')"
echo
echo "Program id: ${PROGRAM_ID}"
cat <<EOF

Siguiente paso (admin, una vez por cluster):
  cd points
  cargo run -p multiplier-buyer -- init-config \\
    --keypair ~/.config/solana/id.json \\
    --program-id ${PROGRAM_ID} \\
    --usdc-mint <MINT_USDC> --treasury-ata <ATA_TESORERIA> \\
    --backend-signer-hex <PUBKEY_ED25519_DEL_BACKEND>

Y por cada wallet BTQ que use puntos:
  cargo run -p multiplier-buyer -- init-counter \\
    --btq-address tbtq1z... --keypair ~/.config/solana/id.json \\
    --program-id ${PROGRAM_ID}
EOF
