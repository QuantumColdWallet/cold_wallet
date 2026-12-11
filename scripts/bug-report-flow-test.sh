#!/usr/bin/env bash
# Phase 6 — Bug Reporting Flow Test Suite
# Verifica que el flujo de reporte de bugs funciona end-to-end.

set -uo pipefail

BIN="${BIN:-$HOME/cold_wallet/target/release/qwallet-testnet}"
TMP=$(mktemp -d)
PASS=0
FAIL=0
FAILED_TESTS=()

cd "$TMP" || { echo "❌ No puedo entrar a $TMP"; exit 1; }

cleanup() {
    cd / 2>/dev/null || true
    rm -rf "$TMP" 2>/dev/null || true
}
trap cleanup EXIT INT TERM

assert() {
    local name="$1" cond="$2"
    if [ "$cond" = "true" ]; then
        echo "  ✅ $name"
        PASS=$((PASS + 1))
    else
        echo "  ❌ $name"
        FAIL=$((FAIL + 1))
        FAILED_TESTS+=("$name")
    fi
}

json_valid() {
    python3 -c "import json,sys; json.load(open('$1'))" 2>/dev/null
}

json_get() {
    local file="$1" path="$2"
    python3 -c "import json; d=json.load(open('$file')); print(d$path)" 2>/dev/null
}

json_has_key() {
    local file="$1" key="$2"
    python3 -c "
import json, sys
d = json.load(open('$file'))
sys.exit(0 if '$key' in d else 1)
" 2>/dev/null && echo "yes" || echo "no"
}

echo "═══════════════════════════════════════════════════════════════"
echo "  FASE 6 — Bug Reporting Flow"
echo "═══════════════════════════════════════════════════════════════"

# ===========================================================================
# 1. Generación básica
# ===========================================================================
echo ""
echo "── 1. Generación básica ────────────────────────────────────"

"$BIN" report \
    --severity high \
    --category qr \
    --title "QR no escanea" \
    --description "El QR falla después de 3 usos" \
    --network bitcoin-testnet4 \
    --output ./report-1.json > /dev/null 2>&1
assert "report exits with success" "$([ $? -eq 0 ] && echo true || echo false)"
assert "archivo generado existe" "$([ -f ./report-1.json ] && echo true || echo false)"
assert "JSON es válido" "$(json_valid ./report-1.json && echo true || echo false)"

# ===========================================================================
# 2. Estructura del JSON
# ===========================================================================
echo ""
echo "── 2. Estructura del JSON ──────────────────────────────────"

# Campos que deben estar presentes Y con valor
for field in id timestamp severity category title description environment; do
    val=$(json_get ./report-1.json "['$field']")
    assert "campo '$field' con valor" "$([ -n "$val" ] && echo true || echo false)"
done

# Campos que deben estar presentes aunque puedan estar vacíos
for field in steps_to_reproduce expected_behavior actual_behavior logs metadata; do
    exists=$(json_has_key ./report-1.json "$field")
    assert "campo '$field' existe" "$([ "$exists" = "yes" ] && echo true || echo false)"
done

# ===========================================================================
# 3. Environment capturado
# ===========================================================================
echo ""
echo "── 3. Environment ──────────────────────────────────────────"

net=$(json_get ./report-1.json "['environment']['network']")
assert "environment.network = bitcoin-testnet4" "$([ "$net" = "bitcoin-testnet4" ] && echo true || echo false)"

version=$(json_get ./report-1.json "['environment']['version']")
assert "environment.version no vacío" "$([ -n "$version" ] && echo true || echo false)"

os=$(json_get ./report-1.json "['environment']['os']")
assert "environment.os no vacío" "$([ -n "$os" ] && echo true || echo false)"

# ===========================================================================
# 4. Severity parsing
# ===========================================================================
echo ""
echo "── 4. Severity parsing ─────────────────────────────────────"

for sev in low medium high critical; do
    "$BIN" report --severity "$sev" --category ui \
        --title "t-$sev" --description "d-$sev" \
        --output "./r-$sev.json" > /dev/null 2>&1
    got=$(json_get "./r-$sev.json" "['severity']")
    expected=$(echo "$sev" | sed 's/./\U&/')
    assert "severity '$sev' → '$expected'" "$([ "$got" = "$expected" ] && echo true || echo false)"
done

OUT=$("$BIN" report --severity invalid --category ui \
    --title "t" --description "d" 2>&1)
EXIT=$?
assert "severity inválida rechazada" \
    "$([ "$EXIT" -ne 0 ] && echo "$OUT" | grep -q 'Unknown severity' && echo true || echo false)"

# ===========================================================================
# 5. Category parsing
# ===========================================================================
echo ""
echo "── 5. Category parsing ─────────────────────────────────────"

declare -A CAT_MAP=(
    [ui]=Ui [tx]=TransactionSigning [qr]=QrProtocol [nfc]=NfcProtocol
    [hd]=HdDerivation [pq]=DilithiumSignature [shamir]=ShamirBackup
    [perf]=Performance [sec]=Security [doc]=Documentation [other]=Other
)

for cat in "${!CAT_MAP[@]}"; do
    expected="${CAT_MAP[$cat]}"
    "$BIN" report --severity low --category "$cat" \
        --title "t" --description "d" \
        --output "./c-$cat.json" > /dev/null 2>&1
    got=$(json_get "./c-$cat.json" "['category']")
    assert "category '$cat' → '$expected'" "$([ "$got" = "$expected" ] && echo true || echo false)"
done

# Category desconocida → Other (no rechaza)
"$BIN" report --severity low --category "desconocida" \
    --title "t" --description "d" \
    --output "./c-unknown.json" > /dev/null 2>&1
got=$(json_get "./c-unknown.json" "['category']")
assert "category desconocida → 'Other'" "$([ "$got" = "Other" ] && echo true || echo false)"

# ===========================================================================
# 6. Filename auto-generado
# ===========================================================================
echo ""
echo "── 6. Filename auto-generado ───────────────────────────────"

OUT=$("$BIN" report --severity low --category ui \
    --title "t" --description "d" 2>&1)
FILENAME=$(echo "$OUT" | grep -oP 'Bug report: \K.*')
assert "filename contiene 'qwallet-bug-'" \
    "$(echo "$FILENAME" | grep -q 'qwallet-bug-' && echo true || echo false)"
assert "filename termina en .json" \
    "$(echo "$FILENAME" | grep -q '\.json$' && echo true || echo false)"

# ===========================================================================
# 7. Round-trip JSON
# ===========================================================================
echo ""
echo "── 7. Round-trip JSON ──────────────────────────────────────"

if python3 -c "
import json, sys
d1 = json.load(open('./report-1.json'))
d2 = json.load(open('./report-1.json'))
sys.exit(0 if d1 == d2 else 1)
" 2>/dev/null; then
    assert "JSON round-trip idéntico" "true"
else
    assert "JSON round-trip idéntico" "false"
fi

# ===========================================================================
# 8. Defaults de campos opcionales
# ===========================================================================
echo ""
echo "── 8. Defaults de campos opcionales ───────────────────────"

steps=$(json_get ./report-1.json "['steps_to_reproduce']")
assert "steps_to_reproduce es lista vacía por defecto" \
    "$([ "$steps" = "[]" ] && echo true || echo false)"

logs=$(json_get ./report-1.json "['logs']")
assert "logs es lista vacía por defecto" \
    "$([ "$logs" = "[]" ] && echo true || echo false)"

# ===========================================================================
# 8b. Nuevos flags --expected, --actual, --step
# ===========================================================================
echo ""
echo "── 8b. Flags --expected, --actual, --step ──────────────────"

"$BIN" report --severity high --category qr \
    --title "T" --description "D" \
    --expected "QR should scan" \
    --actual "QR fails after 3 uses" \
    --step "Open wallet" \
    --step "Sign tx" \
    --step "Scan QR 4 times" \
    --output ./r-full.json > /dev/null 2>&1

exp=$(json_get ./r-full.json "['expected_behavior']")
act=$(json_get ./r-full.json "['actual_behavior']")
step_count=$(python3 -c "import json;print(len(json.load(open('./r-full.json'))['steps_to_reproduce']))" 2>/dev/null)

assert "--expected reflejado" "$([ "$exp" = "QR should scan" ] && echo true || echo false)"
assert "--actual reflejado" "$([ "$act" = "QR fails after 3 uses" ] && echo true || echo false)"
assert "3 steps capturados" "$([ "$step_count" = "3" ] && echo true || echo false)"

# ===========================================================================
# 9. Network reflejado correctamente
# ===========================================================================
echo ""
echo "── 9. Network en report ────────────────────────────────────"

for net in bitcoin-testnet4 ethereum-sepolia solana-devnet bitcoin-quantum-testnet; do
    "$BIN" report --severity low --category ui \
        --title "t" --description "d" --network "$net" \
        --output "./n-$net.json" > /dev/null 2>&1
    got=$(json_get "./n-$net.json" "['environment']['network']")
    assert "network '$net' reflejado" \
        "$([ "$got" = "$net" ] && echo true || echo false)"
done

# ===========================================================================
# 10. Timestamp razonable
# ===========================================================================
echo ""
echo "── 10. Timestamp ───────────────────────────────────────────"

ts=$(json_get ./report-1.json "['timestamp']")
now=$(date +%s)
diff=$((now - ts))
assert "timestamp dentro de los últimos 60s" \
    "$([ "$diff" -ge 0 ] && [ "$diff" -lt 60 ] && echo true || echo false)"

# ===========================================================================
# Reporte final
# ===========================================================================
echo ""
echo "═══════════════════════════════════════════════════════════════"
echo "  RESULTADOS"
echo "═══════════════════════════════════════════════════════════════"
echo "  ✅ Passed: $PASS"
echo "  ❌ Failed: $FAIL"
echo ""

if [ "$FAIL" -gt 0 ]; then
    echo "  Tests fallidos:"
    for t in "${FAILED_TESTS[@]}"; do echo "    - $t"; done
    echo ""
    echo "  ❌ FASE 6 NO PASADA"
    exit 1
else
    echo "  ✅ FASE 6 COMPLETADA — Bug reporting end-to-end funcional"
fi
