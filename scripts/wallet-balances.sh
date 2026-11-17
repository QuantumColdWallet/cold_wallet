#!/usr/bin/env bash
# scripts/wallet-balances.sh
#
# Reporta los balances reales de una wallet en las 4 redes soportadas.
#
# Para BTQ distingue correctamente entre P2WPKH y P2MR (bug del script
# anterior, que mostraba el mismo balance para ambas por usar `head -1`).
#
# Uso:
#   ./scripts/wallet-balances.sh <wallet_path>
#   ./scripts/wallet-balances.sh --all
#   ./scripts/wallet-balances.sh --json <wallet_path>

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
CLI="$PROJECT_ROOT/target/release/qwallet-testnet"

if [ ! -x "$CLI" ]; then
    echo "❌ Binario no encontrado: $CLI" >&2
    echo "   Compílalo con: cd $PROJECT_ROOT && cargo build --release --bin qwallet-testnet" >&2
    exit 1
fi

resolve_wallet() {
    local w="$1"
    [[ "$w" != /* ]] && w="$PROJECT_ROOT/${w#./}"
    echo "$w"
}

# Extrae el balance de una red con una sola dirección (BTC, ETH, SOL).
# Devuelve "ERROR" si la query falló, "0" si no hay fondos, o el número.
single_balance() {
    local w="$1" net="$2"
    local out bal
    out=$("$CLI" balance --network "$net" --wallet "$w" 2>&1)
    bal=$(echo "$out" | awk '/Balance:/ { print $2; exit }')
    if [ -n "$bal" ]; then
        echo "$bal"
    elif echo "$out" | grep -q "⚠️"; then
        echo "ERROR"
    else
        echo "0"
    fi
}

# Balance de P2WPKH en BTQ. El bloque empieza en "P2WPKH" y termina en "P2MR".
btq_p2wpkh_balance() {
    local w="$1"
    local out bal
    out=$("$CLI" balance --network bitcoin-quantum-testnet --wallet "$w" 2>&1)
    bal=$(echo "$out" | awk '
        /P2WPKH/ { f = 1; next }
        /P2MR/   { f = 0 }
        f && /Balance:/ { print $2; exit }
    ')
    if [ -n "$bal" ]; then
        echo "$bal"
    elif echo "$out" | grep -q "⚠️"; then
        echo "ERROR"
    else
        echo "0"
    fi
}

# Balance de P2MR en BTQ. El bloque empieza en "P2MR" y va hasta EOF.
btq_p2mr_balance() {
    local w="$1"
    local out bal
    out=$("$CLI" balance --network bitcoin-quantum-testnet --wallet "$w" 2>&1)
    bal=$(echo "$out" | awk '
        /P2MR/ { f = 1; next }
        f && /Balance:/ { print $2; exit }
    ')
    if [ -n "$bal" ]; then
        echo "$bal"
    elif echo "$out" | grep -q "⚠️"; then
        echo "ERROR"
    else
        echo "0"
    fi
}

# Direcciones
btq_p2wpkh_addr() {
    "$CLI" receive --network bitcoin-quantum-testnet --wallet "$1" 2>/dev/null \
        | grep "P2WPKH" | awk -F': ' '{print $2}' | tr -d '[:space:]' | head -1
}
btq_p2mr_addr() {
    "$CLI" receive --network bitcoin-quantum-testnet --wallet "$1" 2>/dev/null \
        | grep "P2MR" | awk -F': ' '{print $2}' | tr -d '[:space:]' | head -1
}
btc_addr() {
    "$CLI" receive --network bitcoin-testnet4 --wallet "$1" 2>/dev/null \
        | grep -oE 'tb1q[a-z0-9]+' | head -1
}
eth_addr() {
    "$CLI" receive --network ethereum-sepolia --wallet "$1" 2>/dev/null \
        | grep -oE '0x[a-fA-F0-9]{40}' | head -1
}
sol_addr() {
    "$CLI" receive --network solana-devnet --wallet "$1" 2>/dev/null \
        | grep -oE '[1-9A-HJ-NP-Za-km-z]{32,44}' | grep -v http | head -1
}

# Reporte legible
report_wallet() {
    local w="$1"
    local name
    name="$(basename "$w")"

    if [ ! -f "$w/pq_seed.hex" ]; then
        echo "❌ $name: sin pq_seed.hex" >&2
        return 1
    fi

    local wp_addr mr_addr wp_bal mr_bal
    wp_addr=$(btq_p2wpkh_addr "$w")
    mr_addr=$(btq_p2mr_addr "$w")
    wp_bal=$(btq_p2wpkh_balance "$w")
    mr_bal=$(btq_p2mr_balance "$w")

    echo ""
    echo "════════════════════════════════════════════════════════════"
    echo "  Wallet: $name"
    echo "  Path:   $w"
    echo "════════════════════════════════════════════════════════════"

    echo ""
    echo "  BTQ testnet"
    echo "  ────────────────────────────────────────────────────────"
    echo "  P2WPKH (ECDSA):       $wp_addr"
    if [ "$wp_bal" = "ERROR" ]; then
        echo "    Balance:            ERROR (query failed)"
    else
        echo "    Balance:            $wp_bal sat"
    fi
    echo ""
    echo "  P2MR (Dilithium):     $mr_addr"
    if [ "$mr_bal" = "ERROR" ]; then
        echo "    Balance:            ERROR (query failed)"
    else
        echo "    Balance:            $mr_bal sat"
    fi

    if [ "$wp_bal" != "ERROR" ] && [ "$mr_bal" != "ERROR" ]; then
        local btq_total=$(( wp_bal + mr_bal ))
        local btq_btq
        btq_btq=$(awk -v n="$btq_total" 'BEGIN { printf "%.8f", n / 100000000 }')
        echo ""
        echo "  TOTAL BTQ:            $btq_total sat  ($btq_btq BTQ)"
    fi

    echo ""
    echo "  Bitcoin testnet4"
    echo "  ────────────────────────────────────────────────────────"
    echo "  P2WPKH:               $(btc_addr "$w")"
    echo "  Balance:              $(single_balance "$w" bitcoin-testnet4) sat"

    echo ""
    echo "  Ethereum Sepolia"
    echo "  ────────────────────────────────────────────────────────"
    echo "  EOA:                  $(eth_addr "$w")"
    local eth_bal
    eth_bal=$(single_balance "$w" ethereum-sepolia)
    if [ "$eth_bal" = "ERROR" ]; then
        echo "  Balance:              ERROR (query failed)"
    else
        local eth_eth
        eth_eth=$(awk -v n="$eth_bal" 'BEGIN { printf "%.18f", n / 1000000000000000000 }')
        echo "  Balance:              $eth_bal wei  ($eth_eth ETH)"
    fi

    echo ""
    echo "  Solana Devnet"
    echo "  ────────────────────────────────────────────────────────"
    echo "  ed25519:              $(sol_addr "$w")"
    local sol_bal
    sol_bal=$(single_balance "$w" solana-devnet)
    if [ "$sol_bal" = "ERROR" ]; then
        echo "  Balance:              ERROR (query failed)"
    else
        local sol_sol
        sol_sol=$(awk -v n="$sol_bal" 'BEGIN { printf "%.9f", n / 1000000000 }')
        echo "  Balance:              $sol_bal lamports  ($sol_sol SOL)"
    fi

    echo ""
}

# Reporte JSON
report_wallet_json() {
    local w="$1"
    local name
    name="$(basename "$w")"

    local wp_bal mr_bal btc_bal eth_bal sol_bal
    wp_bal=$(btq_p2wpkh_balance "$w")
    mr_bal=$(btq_p2mr_balance "$w")
    btc_bal=$(single_balance "$w" bitcoin-testnet4)
    eth_bal=$(single_balance "$w" ethereum-sepolia)
    sol_bal=$(single_balance "$w" solana-devnet)

    [ "$wp_bal" = "ERROR" ] && wp_bal="null"
    [ "$mr_bal" = "ERROR" ] && mr_bal="null"
    [ "$btc_bal" = "ERROR" ] && btc_bal="null"
    [ "$eth_bal" = "ERROR" ] && eth_bal="null"
    [ "$sol_bal" = "ERROR" ] && sol_bal="null"

    cat <<EOF
{
  "wallet": "$name",
  "path": "$w",
  "addresses": {
    "btq_p2wpkh": "$(btq_p2wpkh_addr "$w")",
    "btq_p2mr":   "$(btq_p2mr_addr "$w")",
    "btc":        "$(btc_addr "$w")",
    "eth":        "$(eth_addr "$w")",
    "sol":        "$(sol_addr "$w")"
  },
  "balances": {
    "btq_p2wpkh_sat": $wp_bal,
    "btq_p2mr_sat":   $mr_bal,
    "btc_sat":        $btc_bal,
    "eth_wei":        $eth_bal,
    "sol_lamports":   $sol_bal
  }
}
EOF
}

# Main
case "${1:-}" in
    --all)
        for w in "$PROJECT_ROOT"/wallets/*/; do
            w="${w%/}"
            [ -f "$w/pq_seed.hex" ] && report_wallet "$w" || true
        done
        ;;
    --json)
        [ -z "${2:-}" ] && { echo "Uso: $0 --json <wallet_path>" >&2; exit 1; }
        report_wallet_json "$(resolve_wallet "$2")"
        ;;
    "")
        echo "Uso: $0 <wallet_path>" >&2
        echo "     $0 --all" >&2
        echo "     $0 --json <wallet_path>" >&2
        exit 1
        ;;
    *)
        report_wallet "$(resolve_wallet "$1")"
        ;;
esac
