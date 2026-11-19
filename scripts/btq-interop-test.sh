#!/usr/bin/env bash
# scripts/btq-interop-test.sh
#
# Test de interoperabilidad contra un nodo btq-core testnet en vivo.
# Valida que las construcciones locales de la Fase 2 (P2MR, multisig
# acumulador, pubkeys) son byte-compatibles con el nodo de referencia.
#
# Uso:
#   BTQ_RPC_URL=http://127.0.0.1:18332 \
#   BTQ_RPC_USER=rpcuser BTQ_RPC_PASSWORD=rpcpassword \
#   BTQ_RPC_WALLET=interop_funder \
#   ./scripts/btq-interop-test.sh
#
# Sin BTQ_RPC_URL configurado, el script se omite (exit 0) para no romper CI.
#
# Requisitos del nodo:
#   - btqd sincronizado con la testnet de Bitcoin Quantum (btq-ag/btq-core).
#   - RPC habilitado (rpcuser/rpcpassword, rpcallowip, server=1).
#   - Para los checks de wallet: un wallet cargado (BTQ_RPC_WALLET).
#   - Para el workflow PSBT financiado: coins maduros en ese wallet.

set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

if [ -z "${BTQ_RPC_URL:-}" ]; then
    echo "════════════════════════════════════════════════════════════"
    echo "  SKIP: btq-core interop (BTQ_RPC_URL no configurado)"
    echo "════════════════════════════════════════════════════════════"
    echo "  Para ejecutar contra un nodo btq-core testnet:"
    echo ""
    echo "    BTQ_RPC_URL=http://127.0.0.1:18332 \\"
    echo "    BTQ_RPC_USER=rpcuser BTQ_RPC_PASSWORD=rpcpassword \\"
    echo "    BTQ_RPC_WALLET=interop_funder \\"
    echo "    ./scripts/btq-interop-test.sh"
    echo ""
    echo "  Checks sin fondos: address P2MR, hoja multisig (byte-match),"
    echo "  conectividad. Checks con wallet: export de pubkey."
    exit 0
fi

echo "════════════════════════════════════════════════════════════"
echo "  btq-core interop test"
echo "════════════════════════════════════════════════════════════"
echo "  Nodo:   $BTQ_RPC_URL"
echo "  Wallet: ${BTQ_RPC_WALLET:-(ninguno)}"
echo ""

# --- Checks Rust (env-gated; corren porque BTQ_RPC_URL está definido) ---
echo "── Ejecutando tests de interop Rust ──"
cargo test --test btq_interop_tests --all-features -- --nocapture

echo ""
echo "════════════════════════════════════════════════════════════"
echo "  ✅ Interop básico completado"
echo "════════════════════════════════════════════════════════════"

# --- Workflow PSBT financiado (opcional, requiere fondos + confirmación) ---
if [ "${BTQ_INTEROP_FUNDED:-0}" = "1" ]; then
    echo ""
    echo "── Workflow Dilithium PSBT financiado (BTQ_INTEROP_FUNDED=1) ──"
    if [ -z "${BTQ_RPC_WALLET:-}" ]; then
        echo "❌ BTQ_INTEROP_FUNDED=1 requiere BTQ_RPC_WALLET con coins maduros."
        exit 1
    fi
    if [ -z "${BTQ_CLI:-}" ]; then
        echo "❌ BTQ_INTEROP_FUNDED=1 requiere BTQ_CLI (p.ej. 'btq-cli -testnet')."
        echo "   El workflow financiado usa los RPCs de wallet de btq-core:"
        echo "     getnewdilithiumaddress / getdilithiumpubkey"
        echo "     createdilithiummultisig"
        echo "     walletcreatefundedpsbt -> walletprocesspsbt (xN firmantes)"
        echo "     combinepsbt -> finalizepsbt -> sendrawtransaction"
        echo "   Referencia: btq-core contrib/btq/dilithium-psbt.sh"
        exit 1
    fi
    echo "⚠️  Este workflow GASTA fondos reales de testnet del wallet '$BTQ_RPC_WALLET'."
    read -r -p "¿Continuar? (escribir 'SEND' para confirmar): " CONFIRM
    if [ "$CONFIRM" != "SEND" ]; then
        echo "Abortado por el usuario."
        exit 0
    fi
    # 2-of-3: exportar pubkeys de 3 wallets firmantes (A/B/C) y registrar.
    # Aquí se asume que BTQ_CLI apunta a un nodo con los wallets cargados.
    echo "Creando address P2MR de destino..."
    DEST=$($BTQ_CLI -rpcwallet="$BTQ_RPC_WALLET" getnewdilithiumaddress "" p2mr)
    echo "  destino: $DEST"
    echo "Para el 2-of-3 completo, usar contrib/btq/dilithium-psbt.sh de btq-core"
    echo "con los wallets firmantes y el outpoint a gastar. Ver doc/psbt.md."
fi
