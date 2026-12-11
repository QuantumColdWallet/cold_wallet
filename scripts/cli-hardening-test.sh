#!/usr/bin/env bash
# Phase 3 — CLI Hardening Test Suite
# Verifica que el CLI maneja todos los edge cases con errores claros, sin panics.

set -uo pipefail

BIN="${BIN:-$HOME/cold_wallet/target/release/qwallet-testnet}"
TMP=$(mktemp -d)
PASS=0
FAIL=0
FAILED_TESTS=()

cd "$TMP"

# ============================================================================
# Helpers
# ============================================================================

assert_error() {
    local name="$1"
    local expect="$2"
    shift 2
    local output
    output=$("$@" 2>&1)
    local exit_code=$?

    if [ "$exit_code" -ne 0 ] && echo "$output" | grep -q "$expect"; then
        echo "  ✅ $name"
        PASS=$((PASS + 1))
    else
        echo "  ❌ $name"
        echo "     Expected: exit≠0 and output contains '$expect'"
        echo "     Got exit=$exit_code, output: $output"
        FAIL=$((FAIL + 1))
        FAILED_TESTS+=("$name")
    fi
}

assert_success() {
    local name="$1"
    local expect="$2"
    shift 2
    local output
    output=$("$@" 2>&1)
    local exit_code=$?

    if [ "$exit_code" -eq 0 ] && echo "$output" | grep -q "$expect"; then
        echo "  ✅ $name"
        PASS=$((PASS + 1))
    else
        echo "  ❌ $name"
        echo "     Expected: exit=0 and output contains '$expect'"
        echo "     Got exit=$exit_code, output: $output"
        FAIL=$((FAIL + 1))
        FAILED_TESTS+=("$name")
    fi
}

# ============================================================================
# Setup: crear wallets de prueba
# ============================================================================

echo "🔧 Setting up test fixtures..."
"$BIN" init --out-dir ./w-ok > /dev/null 2>&1 || { echo "❌ Cannot init wallet"; exit 1; }

# Seed vacía
mkdir -p w-empty && touch w-empty/pq_seed.hex

# Seed con hex inválido
mkdir -p w-badhex && echo "no-es-hex" > w-badhex/pq_seed.hex

# Seed demasiado corta (4 bytes)
mkdir -p w-short && echo "deadbeef" > w-short/pq_seed.hex

# Seed demasiado larga (100 bytes)
mkdir -p w-long && head -c 100 /dev/urandom | xxd -p | tr -d '\n' > w-long/pq_seed.hex

# Seed con espacios/saltos de línea (debe funcionar por el trim)
mkdir -p w-padded
echo "" > w-padded/pq_seed.hex
cat w-ok/pq_seed.hex >> w-padded/pq_seed.hex
echo "" >> w-padded/pq_seed.hex

# ============================================================================
# FASE 3 — Edge cases
# ============================================================================

echo ""
echo "═══════════════════════════════════════════════════════════════"
echo "  FASE 3 — CLI Hardening Test Suite"
echo "═══════════════════════════════════════════════════════════════"

# 1. Wallet inexistente
assert_error \
    "1. Wallet inexistente → error claro" \
    "Seed file not found" \
    "$BIN" sign --message "test" --wallet ./no-existe

# 2. Seed vacía
assert_error \
    "2. Seed vacía → error claro" \
    "is empty" \
    "$BIN" sign --message "test" --wallet ./w-empty

# 3. Hex inválido
assert_error \
    "3. Hex inválido → error claro" \
    "Invalid hex" \
    "$BIN" sign --message "test" --wallet ./w-badhex

# 4. Seed demasiado corta (bug original)
assert_error \
    "4. Seed corta (4 bytes) → error claro, sin panic" \
    "Invalid seed length" \
    "$BIN" sign --message "test" --wallet ./w-short

# 5. Seed demasiado larga
assert_error \
    "5. Seed larga (100 bytes) → error claro" \
    "Invalid seed length" \
    "$BIN" sign --message "test" --wallet ./w-long

# 6. Red inválida
assert_error \
    "6. Red inválida → error claro" \
    "Unknown network" \
    "$BIN" address --network red-inexistente --wallet ./w-ok

# 7. Severidad inválida
assert_error \
    "7. Severidad inválida → error claro" \
    "Unknown severity" \
    "$BIN" report --severity ultra --category qr --title "t" --description "d"

# 8. Acción de telemetría inválida
assert_error \
    "8. Acción de telemetría inválida → error claro" \
    "Unknown action" \
    "$BIN" telemetry --action foo

# 9. Argumentos faltantes (clap lo maneja, exit 2)
output=$("$BIN" sign 2>&1) || true
if echo "$output" | grep -q "required arguments"; then
    echo "  ✅ 9. Argumentos faltantes → clap muestra help"
    PASS=$((PASS + 1))
else
    echo "  ❌ 9. Argumentos faltantes → no muestra help claro"
    FAIL=$((FAIL + 1))
    FAILED_TESTS+=("9. Argumentos faltantes")
fi

# 10. Sin subcomando (clap lo maneja)
output=$("$BIN" 2>&1) || true
if echo "$output" | grep -q "Usage:"; then
    echo "  ✅ 10. Sin subcomando → muestra Usage"
    PASS=$((PASS + 1))
else
    echo "  ❌ 10. Sin subcomando → no muestra Usage"
    FAIL=$((FAIL + 1))
    FAILED_TESTS+=("10. Sin subcomando")
fi

# ============================================================================
# Controles positivos — estos DEBEN funcionar
# ============================================================================

echo ""
echo "── Controles positivos ─────────────────────────────────────"

# 11. Sign con wallet válido
assert_success \
    "11. Sign con wallet válido → firma válida" \
    "Valid: true" \
    "$BIN" sign --message "test control" --wallet ./w-ok

# 12. Sign con mensaje vacío
assert_success \
    "12. Sign con mensaje vacío → firma válida" \
    "Valid: true" \
    "$BIN" sign --message "" --wallet ./w-ok

# 13. Sign con Unicode
assert_success \
    "13. Sign con Unicode → firma válida" \
    "Valid: true" \
    "$BIN" sign --message "🔐 你好 مرحبا мир ñoño" --wallet ./w-ok

# 14. Sign con seed que tiene espacios/saltos extra
assert_success \
    "14. Seed con padding → trim funciona" \
    "Valid: true" \
    "$BIN" sign --message "test padded" --wallet ./w-padded

# 15. Address en las 4 redes
echo "  Testing address en 4 redes..."
for net in bitcoin-testnet4 ethereum-sepolia solana-devnet bitcoin-quantum-testnet; do
    if "$BIN" address --network "$net" --wallet ./w-ok > /dev/null 2>&1; then
        echo "  ✅ 15.$net → address OK"
        PASS=$((PASS + 1))
    else
        echo "  ❌ 15.$net → address falló"
        FAIL=$((FAIL + 1))
        FAILED_TESTS+=("15.$net")
    fi
done

# ============================================================================
# Reporte final
# ============================================================================

echo ""
echo "═══════════════════════════════════════════════════════════════"
echo "  RESULTADOS"
echo "═══════════════════════════════════════════════════════════════"
echo "  ✅ Passed: $PASS"
echo "  ❌ Failed: $FAIL"
echo ""

if [ "$FAIL" -gt 0 ]; then
    echo "  Tests fallidos:"
    for t in "${FAILED_TESTS[@]}"; do
        echo "    - $t"
    done
    echo ""
    echo "  ❌ FASE 3 NO PASADA"
    cd /
    rm -rf "$TMP"
    exit 1
else
    echo "  ✅ FASE 3 COMPLETADA — CLI listo para Fase 4"
fi

cd /
rm -rf "$TMP"
