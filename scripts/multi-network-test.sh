#!/usr/bin/env bash
# Phase 5 — Multi-network Verification Test Suite
#
# Uso:
#   ./multi-network-test.sh            # Offline (~3s)
#   ./multi-network-test.sh --live     # Offline + verificación de URLs (~10-30s)

set -uo pipefail

BIN="${BIN:-$HOME/cold_wallet/target/release/qwallet-testnet}"
LIVE=0
for arg in "$@"; do
    case "$arg" in
        --live) LIVE=1 ;;
        -h|--help)
            echo "Usage: $0 [--live]"
            exit 0 ;;
        *) echo "Argumento desconocido: $arg"; exit 1 ;;
    esac
done

TMP=$(mktemp -d)
PASS=0
FAIL=0
WARN=0
FAILED_TESTS=()

cd "$TMP" || { echo "❌ No puedo entrar a $TMP"; exit 1; }

cleanup() {
    cd / 2>/dev/null || true
    rm -rf "$TMP" 2>/dev/null || true
}
trap cleanup EXIT INT TERM

echo -n "Preparando wallet de prueba... "
"$BIN" init --out-dir ./w > /dev/null 2>&1 || { echo "FAIL"; exit 1; }
echo "OK"
echo ""

# ===========================================================================
# Helper: verifica una red completa
# ===========================================================================
test_network() {
    local network="$1" exp_kind="$2" exp_chain="$3" exp_faucet="$4" exp_explorer="$5"

    local output exit_code
    output=$("$BIN" address --network "$network" --wallet ./w 2>&1)
    exit_code=$?

    if [ "$exit_code" -ne 0 ]; then
        echo "  ❌ $network: CLI rechazó el nombre"
        FAIL=$((FAIL + 1))
        FAILED_TESTS+=("$network (rejected)")
        return
    fi

    local actual_kind actual_chain actual_faucet actual_explorer
    actual_kind=$(echo "$output" | head -1 | grep -oP '\((testnet|mainnet)\)' | tr -d '()')
    actual_chain=$(echo "$output" | grep -oP '^   Chain: \K.*$' | tr -d '\r')
    actual_explorer=$(echo "$output" | grep -oP '^   Explorer: \K.*$' | tr -d '\r')
    actual_faucet=$(echo "$output" | grep -oP '^   Faucet: Some\("\K[^"]+' || true)

    local errors=""
    [ "$actual_kind" = "$exp_kind" ]         || errors+="kind=$actual_kind≠$exp_kind; "
    [ "$actual_chain" = "$exp_chain" ]       || errors+="chain=$actual_chain≠$exp_chain; "
    [ "$actual_faucet" = "$exp_faucet" ]     || errors+="faucet=${actual_faucet:-None}≠${exp_faucet:-None}; "
    [ "$actual_explorer" = "$exp_explorer" ] || errors+="explorer=$actual_explorer≠$exp_explorer; "

    if [ -z "$errors" ]; then
        echo "  ✅ $network"
        PASS=$((PASS + 1))
    else
        echo "  ❌ $network: $errors"
        FAIL=$((FAIL + 1))
        FAILED_TESTS+=("$network")
    fi
}

# ===========================================================================
# Helper: check de URL con curl (best-effort)
# ===========================================================================
curl_check() {
    local name="$1" url="$2"
    local http_code

    # Capturamos la salida de curl. Si curl falla, su -w escribe "000".
    # Aseguramos que nunca quede vacío ni duplicado.
    http_code=$(curl -sI -o /dev/null -w "%{http_code}" \
        --max-time 8 --location "$url" 2>/dev/null) || true
    [ -z "$http_code" ] && http_code="000"
    # Si por alguna razón curl devuelve "000000", lo normalizamos
    [ "$http_code" = "000000" ] && http_code="000"

    if [[ "$http_code" =~ ^[23] ]]; then
        echo "  ✅ $name ($http_code)"
        PASS=$((PASS + 1))
    elif [ "$http_code" = "403" ]; then
        echo "  ⚠️  $name (403) — accesible pero restringido (Cloudflare)"
        WARN=$((WARN + 1))
    elif [ "$http_code" = "429" ]; then
        echo "  ⚠️  $name (429) — rate limited (tercero, esperado en endpoint público)"
        WARN=$((WARN + 1))
    elif [ "$http_code" = "000" ]; then
        echo "  ⚠️  $name (timeout/error) — $url (tercero, no bloqueante)"
        WARN=$((WARN + 1))
    else
        echo "  ⚠️  $name ($http_code) — no 2xx/3xx (best-effort)"
        WARN=$((WARN + 1))
    fi
}

# ===========================================================================
# Banner
# ===========================================================================
echo "═══════════════════════════════════════════════════════════════"
echo "  FASE 5 — Multi-network Verification"
echo "  Binario: $BIN"
echo "  Modo:    $([ "$LIVE" -eq 1 ] && echo 'offline + live' || echo 'offline')"
echo "═══════════════════════════════════════════════════════════════"

# ===========================================================================
# 1. Configuración por red
# ===========================================================================
echo ""
echo "── 1. Configuración por red (8 redes) ─────────────────────"

test_network "bitcoin-mainnet"         "mainnet" "Bitcoin"  ""                                          "https://mempool.space"
test_network "bitcoin-testnet4"        "testnet" "Bitcoin"  "https://mempool.space/testnet4/faucet"     "https://mempool.space/testnet4"

test_network "bitcoin-quantum-mainnet" "mainnet" "Bitcoin"  ""                                          "https://explorer.bitcoinquantum.com"
test_network "bitcoin-quantum-testnet" "testnet" "Bitcoin"  "https://faucet.testnet.bitcoinquantum.com" "https://explorer.testnet.bitcoinquantum.com"

test_network "ethereum-mainnet"        "mainnet" "Ethereum" ""                                          "https://etherscan.io"
test_network "ethereum-sepolia"        "testnet" "Ethereum" "https://sepoliafaucet.com"                 "https://sepolia.etherscan.io"

test_network "solana-mainnet"          "mainnet" "Solana"   ""                                          "https://explorer.solana.com"
test_network "solana-devnet"           "testnet" "Solana"   "https://faucet.solana.com"                 "https://explorer.solana.com/?cluster=devnet"

# ===========================================================================
# 2. Checks agregados
# ===========================================================================
echo ""
echo "── 2. Checks agregados ─────────────────────────────────────"

# 2a. Faucets únicos
FAUCETS=$(
    "$BIN" address --network bitcoin-testnet4        --wallet ./w 2>&1 | grep -oP 'Some\("\K[^"]+' || true
    echo
    "$BIN" address --network ethereum-sepolia        --wallet ./w 2>&1 | grep -oP 'Some\("\K[^"]+' || true
    echo
    "$BIN" address --network solana-devnet           --wallet ./w 2>&1 | grep -oP 'Some\("\K[^"]+' || true
    echo
    "$BIN" address --network bitcoin-quantum-testnet --wallet ./w 2>&1 | grep -oP 'Some\("\K[^"]+' || true
)
UNIQUE_FAUCETS=$(echo "$FAUCETS" | grep -v '^$' | sort -u | wc -l | tr -d ' ')
if [ "$UNIQUE_FAUCETS" -eq 4 ]; then
    echo "  ✅ 4 faucets únicos (sin duplicados)"
    PASS=$((PASS + 1))
else
    echo "  ❌ Faucets duplicados: $UNIQUE_FAUCETS únicos de 4"
    FAIL=$((FAIL + 1))
    FAILED_TESTS+=("Faucet duplicates")
fi

# 2b. Explorers únicos
EXPLORERS=$(
    for net in bitcoin-mainnet bitcoin-testnet4 bitcoin-quantum-mainnet bitcoin-quantum-testnet \
               ethereum-mainnet ethereum-sepolia solana-mainnet solana-devnet; do
        "$BIN" address --network "$net" --wallet ./w 2>&1 | grep -oP '^   Explorer: \K.*$' | tr -d '\r' || true
        echo
    done
)
UNIQUE_EXPLORERS=$(echo "$EXPLORERS" | grep -v '^$' | sort -u | wc -l | tr -d ' ')
if [ "$UNIQUE_EXPLORERS" -eq 8 ]; then
    echo "  ✅ 8 explorers únicos (sin duplicados)"
    PASS=$((PASS + 1))
else
    echo "  ❌ Explorers duplicados: $UNIQUE_EXPLORERS únicos de 8"
    FAIL=$((FAIL + 1))
    FAILED_TESTS+=("Explorer duplicates")
fi

# 2c. Todas las URLs usan HTTPS
ALL_URLS=$(
    for net in bitcoin-mainnet bitcoin-testnet4 bitcoin-quantum-mainnet bitcoin-quantum-testnet \
               ethereum-mainnet ethereum-sepolia solana-mainnet solana-devnet; do
        "$BIN" address --network "$net" --wallet ./w 2>&1 | grep -oP 'https?://[^")]+' || true
    done
)
NON_HTTPS=$(echo "$ALL_URLS" | grep -vE '^https://' | grep -v '^$' | wc -l | tr -d ' ')
if [ "$NON_HTTPS" -eq 0 ]; then
    echo "  ✅ Todas las URLs usan HTTPS"
    PASS=$((PASS + 1))
else
    echo "  ❌ $NON_HTTPS URLs no usan HTTPS"
    FAIL=$((FAIL + 1))
    FAILED_TESTS+=("Non-HTTPS URLs")
fi

# 2d. Red desconocida se rechaza (con pipefail desactivado localmente)
UNKNOWN_OUTPUT=$("$BIN" address --network red-inexistente --wallet ./w 2>&1)
UNKNOWN_EXIT=$?
if [ "$UNKNOWN_EXIT" -ne 0 ] && echo "$UNKNOWN_OUTPUT" | grep -q "Unknown network"; then
    echo "  ✅ Red desconocida rechazada con error claro"
    PASS=$((PASS + 1))
else
    echo "  ❌ Red desconocida NO rechazada (exit=$UNKNOWN_EXIT)"
    FAIL=$((FAIL + 1))
    FAILED_TESTS+=("Unknown network rejection")
fi

# ===========================================================================
# 3. LIVE (opcional, best-effort)
# ===========================================================================
if [ "$LIVE" -eq 1 ]; then
    echo ""
    echo "── 3. LIVE — Verificación de URLs (--live) ────────────────"
    echo "  ℹ️  Servicios de terceros. Los fallos son warnings, no fail."
    echo "  ℹ️  BTQ: dependen de BTQ AG. Solana: rate limit de Cloudflare."

    curl_check "bitcoin-testnet4 faucet"        "https://mempool.space/testnet4/faucet"
    curl_check "ethereum-sepolia faucet"        "https://sepoliafaucet.com"
    curl_check "solana-devnet faucet"           "https://faucet.solana.com"
    curl_check "bitcoin-quantum-testnet faucet" "https://faucet.testnet.bitcoinquantum.com"

    curl_check "bitcoin-mainnet explorer"         "https://mempool.space"
    curl_check "bitcoin-testnet4 explorer"        "https://mempool.space/testnet4"
    curl_check "bitcoin-quantum-mainnet explorer" "https://explorer.bitcoinquantum.com"
    curl_check "bitcoin-quantum-testnet explorer" "https://explorer.testnet.bitcoinquantum.com"
    curl_check "ethereum-mainnet explorer"        "https://etherscan.io"
    curl_check "ethereum-sepolia explorer"        "https://sepolia.etherscan.io"
    curl_check "solana-mainnet explorer"          "https://explorer.solana.com"
    curl_check "solana-devnet explorer"           "https://explorer.solana.com/?cluster=devnet"
fi

# ===========================================================================
# 4. Cross-reference
# ===========================================================================
echo ""
echo "── 4. Cross-reference a unit tests ───────────────────────"
echo "  ℹ️  BIP44 coin types y EVM chain IDs:"
echo "     cd ~/cold_wallet && cargo test network::tests"

# ===========================================================================
# Reporte final
# ===========================================================================
echo ""
echo "═══════════════════════════════════════════════════════════════"
echo "  RESULTADOS"
echo "═══════════════════════════════════════════════════════════════"
echo "  ✅ Passed:   $PASS"
echo "  ⚠️  Warnings: $WARN"
echo "  ❌ Failed:   $FAIL"
echo ""

if [ "$FAIL" -gt 0 ]; then
    echo "  Tests fallidos:"
    for t in "${FAILED_TESTS[@]}"; do echo "    - $t"; done
    echo ""
    echo "  ❌ FASE 5 NO PASADA"
    exit 1
else
    if [ "$WARN" -gt 0 ]; then
        echo "  ✅ FASE 5 COMPLETADA (con $WARN warnings de terceros, no bloqueantes)"
    else
        echo "  ✅ FASE 5 COMPLETADA — 8 redes verificadas"
    fi
fi
