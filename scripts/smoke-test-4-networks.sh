#!/usr/bin/env bash
# scripts/smoke-test-4-networks.sh
# Versión que usa solo comandos existentes: receive + balance

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
CLI="$PROJECT_ROOT/target/release/qwallet-testnet"
WALLET="${1:?Uso: $0 <wallet_path>}"

if [[ "$WALLET" != /* ]]; then
    WALLET="$PROJECT_ROOT/${WALLET#./}"
fi

if [[ ! -f "$WALLET/pq_seed.hex" ]]; then
    echo "❌ Wallet inválida: $WALLET"
    exit 1
fi

REPORT="$PROJECT_ROOT/smoke-test-$(date +%Y%m%d-%H%M%S).log"
: > "$REPORT"

FAILS=0

check_network() {
    local network="$1"
    echo ""
    echo "════════════════════════════════════════════════════════════" | tee -a "$REPORT"
    echo "  $network" | tee -a "$REPORT"
    echo "════════════════════════════════════════════════════════════" | tee -a "$REPORT"

    if "$CLI" receive --network "$network" --wallet "$WALLET" 2>&1 | tee -a "$REPORT"; then
        echo "  ✅ receive OK" | tee -a "$REPORT"
    else
        echo "  ❌ receive FAIL" | tee -a "$REPORT"
        FAILS=$((FAILS+1))
        return
    fi

    if "$CLI" balance --network "$network" --wallet "$WALLET" 2>&1 | tee -a "$REPORT"; then
        echo "  ✅ balance OK" | tee -a "$REPORT"
    else
        echo "  ❌ balance FAIL" | tee -a "$REPORT"
        FAILS=$((FAILS+1))
    fi
}

echo "Wallet: $WALLET" | tee -a "$REPORT"
check_network bitcoin-quantum-testnet
check_network bitcoin-testnet4
check_network ethereum-sepolia
check_network solana-devnet

echo ""
if [[ $FAILS -eq 0 ]]; then
    echo "✅ All 4 networks OK" | tee -a "$REPORT"
else
    echo "❌ $FAILS failures" | tee -a "$REPORT"
fi
echo "📄 Report: $REPORT" | tee -a "$REPORT"
exit $FAILS
