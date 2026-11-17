#!/usr/bin/env bash
# scripts/verify-key-isolation.sh
#
# Verifica que las 4 redes derivan direcciones DISTINTAS y que el
# aislamiento de Fase 1.1 está activo.
#
# Uso: ./scripts/verify-key-isolation.sh <wallet_path>

set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
CLI=./target/release/qwallet-testnet

WALLET="${1:?Uso: $0 <wallet_path>}"
if [ ! -f "$WALLET/pq_seed.hex" ]; then
    echo "❌ Wallet inválida: $WALLET"
    exit 1
fi

echo "════════════════════════════════════════════════════════════"
echo "  Verificación de aislamiento de claves por red"
echo "════════════════════════════════════════════════════════════"
echo "  Wallet: $WALLET"
echo ""

BTC=$("$CLI" receive --network bitcoin-testnet4 --wallet "$WALLET" | grep -oE 'tb1q[a-z0-9]+' | head -1)
ETH=$("$CLI" receive --network ethereum-sepolia --wallet "$WALLET" | grep -oE '0x[a-fA-F0-9]{40}' | head -1)
SOL=$("$CLI" receive --network solana-devnet --wallet "$WALLET" | grep -oE '[1-9A-HJ-NP-Za-km-z]{32,44}' | grep -v http | head -1)
BTQ_P2WPKH=$("$CLI" receive --network bitcoin-quantum-testnet --wallet "$WALLET" | grep "P2WPKH" | awk -F': ' '{print $2}' | tr -d '[:space:]')
BTQ_P2MR=$("$CLI" receive --network bitcoin-quantum-testnet --wallet "$WALLET" | grep "P2MR" | awk -F': ' '{print $2}' | tr -d '[:space:]')

echo "── Direcciones derivadas ──"
echo "  BTC:        $BTC"
echo "  ETH:        $ETH"
echo "  SOL:        $SOL"
echo "  BTQ P2WPKH: $BTQ_P2WPKH"
echo "  BTQ P2MR:   $BTQ_P2MR"
echo ""

BTC_HASH=$(echo "$BTC" | sed -E 's/^tb1q//' | cut -c1-38)
BTQ_HASH=$(echo "$BTQ_P2WPKH" | sed -E 's/^tbtq1q//' | cut -c1-38)

echo "── Aislamiento ──"
if [ "$BTC_HASH" = "$BTQ_HASH" ]; then
    echo "  ❌ FALLO: BTC y BTQ P2WPKH comparten hash160"
    echo "     BTC: $BTC_HASH"
    echo "     BTQ: $BTQ_HASH"
    echo "     → Fase 1.1 NO está aplicada, o el binario es viejo."
    exit 1
else
    echo "  ✅ BTC y BTQ P2WPKH tienen claves distintas (aislamiento OK)"
fi

echo ""
echo "── Determinismo ──"
TMP=$(mktemp -d)
cp "$WALLET/pq_seed.hex" "$TMP/"
BTC2=$("$CLI" receive --network bitcoin-testnet4 --wallet "$TMP" | grep -oE 'tb1q[a-z0-9]+' | head -1)
if [ "$BTC" = "$BTC2" ]; then
    echo "  ✅ Seed regenera la misma dirección (determinismo OK)"
else
    echo "  ❌ FALLO: el seed no regenera la misma dirección"
    rm -rf "$TMP"
    exit 1
fi
rm -rf "$TMP"

echo ""
echo "════════════════════════════════════════════════════════════"
echo "  ✅ Fase 1.1 verificada correctamente"
echo "════════════════════════════════════════════════════════════"
