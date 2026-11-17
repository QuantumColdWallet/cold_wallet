#!/usr/bin/env bash
# Phase 8 — Clean Environment (Docker) Test Suite

set -uo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN_HOST="${BIN_HOST:-$PROJECT_DIR/target/release/qwallet-testnet}"
TARBALL="${TARBALL:-$PROJECT_DIR/dist/quantum-wallet-testnet-0.4.0-linux-x86_64.tar.gz}"
SKIP_ALPINE=0
TARBALL_ONLY=0

for arg in "$@"; do
    case "$arg" in
        --skip-alpine)  SKIP_ALPINE=1 ;;
        --tarball-only) TARBALL_ONLY=1 ;;
        -h|--help) echo "Usage: $0 [--skip-alpine] [--tarball-only]"; exit 0 ;;
        *) echo "Argumento desconocido: $arg"; exit 1 ;;
    esac
done

PASS=0
FAIL=0
WARN=0
FAILED_TESTS=()

TMP=$(mktemp -d)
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

echo "═══════════════════════════════════════════════════════════════"
echo "  FASE 8 — Clean Environment (Docker) Test"
echo "═══════════════════════════════════════════════════════════════"
echo ""

# ---------------------------------------------------------------------------
# 0. Pre-flight
# ---------------------------------------------------------------------------
echo "── 0. Pre-flight ──────────────────────────────────────────"

if command -v docker >/dev/null 2>&1; then
    echo "  ✅ Docker instalado ($(docker --version | awk '{print $3}' | tr -d ','))"
    PASS=$((PASS + 1))
else
    echo "  ❌ Docker no instalado"
    exit 1
fi

if docker info >/dev/null 2>&1; then
    echo "  ✅ Docker daemon corriendo"
    PASS=$((PASS + 1))
else
    echo "  ❌ Docker daemon no responde"
    exit 1
fi

if [ "$TARBALL_ONLY" -eq 0 ]; then
    if [ -x "$BIN_HOST" ]; then
        echo "  ✅ Binario presente: $BIN_HOST"
        PASS=$((PASS + 1))
    else
        echo "  ❌ Binario no encontrado: $BIN_HOST"
        exit 1
    fi
fi

if [ -f "$TARBALL" ]; then
    echo "  ✅ Tarball presente: $TARBALL"
    PASS=$((PASS + 1))
else
    echo "  ⚠️  Tarball no encontrado: $TARBALL"
    WARN=$((WARN + 1))
fi

echo ""

# ---------------------------------------------------------------------------
# 1. Verificación estática del binario
# ---------------------------------------------------------------------------
if [ "$TARBALL_ONLY" -eq 0 ]; then
    echo "── 1. Verificación estática del binario ───────────────────"

    file_info=$(file "$BIN_HOST")
    if echo "$file_info" | grep -q "ELF 64-bit"; then
        echo "  ✅ Binario ELF 64-bit válido"
        PASS=$((PASS + 1))
    else
        echo "  ❌ Binario no es ELF válido"
        FAIL=$((FAIL + 1))
        FAILED_TESTS+=("binary ELF")
    fi

    if echo "$file_info" | grep -q "x86-64\|aarch64"; then
        echo "  ✅ Arquitectura detectada correctamente"
        PASS=$((PASS + 1))
    else
        echo "  ⚠️  Arquitectura desconocida"
        WARN=$((WARN + 1))
    fi

    echo ""
    echo "  Dependencias dinámicas (ldd):"
    LDD_OUT=$(ldd "$BIN_HOST" 2>&1 || true)
    echo "$LDD_OUT" | sed 's/^/    /'

    if echo "$LDD_OUT" | grep -q "not a dynamic executable\|statically linked"; then
        echo "  ✅ Binario estático"
        PASS=$((PASS + 1))
    elif echo "$LDD_OUT" | grep -q "not found"; then
        echo "  ❌ Dependencias faltantes"
        FAIL=$((FAIL + 1))
        FAILED_TESTS+=("ldd not found")
    else
        echo "  ℹ️  Binario dinámico (requiere glibc)"
        PASS=$((PASS + 1))
    fi
    echo ""
fi

# ---------------------------------------------------------------------------
# Helper: ejecutar tests dentro de un contenedor
# ---------------------------------------------------------------------------
run_in_distro() {
    local distro_name="$1" image="$2" use_tarball="${3:-0}"

    echo ""
    echo "── $distro_name ────────────────────────────────────────"

    local script
    if [ "$use_tarball" -eq 1 ]; then
        script='
set -e
cd /work
tar -xzf "$TARBALL_NAME"
cd quantum-wallet-testnet-0.4.0
echo "[version]"
./qwallet-testnet --version
echo "[init]"
./qwallet-testnet init --out-dir ./wallet > /dev/null
echo "[sign]"
./qwallet-testnet sign --message "docker-test" --wallet ./wallet | grep -q "Valid: true" && echo "sign-ok" || echo "sign-fail"
echo "[address]"
./qwallet-testnet address --network bitcoin-testnet4 --wallet ./wallet | grep -q "bitcoin-testnet4" && echo "address-ok" || echo "address-fail"
'
    else
        script='
set -e
echo "[version]"
/work/qwallet-testnet --version
echo "[init]"
/work/qwallet-testnet init --out-dir /tmp/wallet > /dev/null
echo "[sign]"
/work/qwallet-testnet sign --message "docker-test" --wallet /tmp/wallet | grep -q "Valid: true" && echo "sign-ok" || echo "sign-fail"
echo "[address]"
/work/qwallet-testnet address --network bitcoin-testnet4 --wallet /tmp/wallet | grep -q "bitcoin-testnet4" && echo "address-ok" || echo "address-fail"
'
    fi

    local output exit_code
    if [ "$use_tarball" -eq 1 ]; then
        output=$(docker run --rm \
            -v "$TARBALL:/work/$(basename "$TARBALL"):ro" \
            -e "TARBALL_NAME=$(basename "$TARBALL")" \
            "$image" sh -c "$script" 2>&1)
        exit_code=$?
    else
        output=$(docker run --rm \
            -v "$BIN_HOST:/work/qwallet-testnet:ro" \
            "$image" sh -c "$script" 2>&1)
        exit_code=$?
    fi

    if [ "$exit_code" -ne 0 ]; then
        echo "  ❌ Contenedor falló (exit=$exit_code)"
        echo "$output" | sed 's/^/    /'
        FAIL=$((FAIL + 1))
        FAILED_TESTS+=("$distro_name container failed")
        return
    fi

    for check in "version" "sign-ok" "address-ok"; do
        if echo "$output" | grep -q "$check"; then
            case "$check" in
                version)
                    ver_line=$(echo "$output" | grep -A1 "\[version\]" | tail -1)
                    echo "  ✅ version: $ver_line"
                    PASS=$((PASS + 1)) ;;
                sign-ok)
                    echo "  ✅ sign: Valid=true"
                    PASS=$((PASS + 1)) ;;
                address-ok)
                    echo "  ✅ address: bitcoin-testnet4"
                    PASS=$((PASS + 1)) ;;
            esac
        else
            echo "  ❌ Falló el paso: $check"
            FAIL=$((FAIL + 1))
            FAILED_TESTS+=("$distro_name / $check")
        fi
    done
}

# ---------------------------------------------------------------------------
# 2-4. Tests en distintas distros
# ---------------------------------------------------------------------------
if [ "$TARBALL_ONLY" -eq 1 ]; then
    if [ -f "$TARBALL" ]; then
        run_in_distro "Ubuntu 24.04 (tarball)" "ubuntu:24.04" 1
        run_in_distro "Ubuntu 22.04 (tarball)" "ubuntu:22.04" 1
        run_in_distro "Debian bookworm-slim (tarball)" "debian:bookworm-slim" 1
    fi
else
    run_in_distro "Ubuntu 24.04 (binario)" "ubuntu:24.04" 0
    run_in_distro "Ubuntu 22.04 (binario)" "ubuntu:22.04" 0
    run_in_distro "Debian bookworm-slim (binario)" "debian:bookworm-slim" 0

    if [ -f "$TARBALL" ]; then
        run_in_distro "Ubuntu 24.04 (tarball)" "ubuntu:24.04" 1
    fi
fi

# ---------------------------------------------------------------------------
# 5. Alpine (informativo)
# ---------------------------------------------------------------------------
if [ "$SKIP_ALPINE" -eq 0 ] && [ "$TARBALL_ONLY" -eq 0 ]; then
    echo ""
    echo "── Alpine 3.19 (informativo) ──────────────────────────"
    echo "  ℹ️  Alpine usa musl libc. Si el binario es glibc, fallará."

    output=$(docker run --rm \
        -v "$BIN_HOST:/work/qwallet-testnet:ro" \
        "alpine:3.19" sh -c '/work/qwallet-testnet --version' 2>&1 || true)

    if echo "$output" | grep -q "0.4.0"; then
        echo "  ✅ Alpine compatible (binario musl o estático)"
        PASS=$((PASS + 1))
    else
        echo "  ⚠️  Alpine no compatible (esperado con glibc)"
        echo "     Para soportar Alpine:"
        echo "     cargo build --release --target x86_64-unknown-linux-musl"
        WARN=$((WARN + 1))
    fi
fi

# ---------------------------------------------------------------------------
# 6. Verificación de integridad del tarball (ROBUSTA)
# ---------------------------------------------------------------------------
if [ -f "$PROJECT_DIR/dist/SHA256SUMS" ] && [ -f "$TARBALL" ]; then
    echo ""
    echo "── 6. Verificación de integridad del tarball ──────────────"

    # Parsear el hash del SHA256SUMS sin depender de la ruta
    EXPECTED_HASH=$(awk '{print $1}' "$PROJECT_DIR/dist/SHA256SUMS" | head -1)
    EXPECTED_FILE=$(awk '{print $2}' "$PROJECT_DIR/dist/SHA256SUMS" | head -1)

    # Calcular el hash del tarball real
    ACTUAL_HASH=$(sha256sum "$TARBALL" | awk '{print $1}')

    if [ "$EXPECTED_HASH" = "$ACTUAL_HASH" ]; then
        echo "  ✅ SHA256 coincide"
        echo "     Esperado: ${EXPECTED_HASH:0:16}..."
        echo "     Actual:   ${ACTUAL_HASH:0:16}..."
        echo "     Archivo:  $(basename "$TARBALL")"
        PASS=$((PASS + 1))
    else
        echo "  ❌ SHA256 NO coincide"
        echo "     Esperado: $EXPECTED_HASH"
        echo "     Actual:   $ACTUAL_HASH"
        echo "     Archivo en SHA256SUMS: $EXPECTED_FILE"
        echo "     Archivo verificado:    $(basename "$TARBALL")"
        echo ""
        echo "  💡 Para regenerar el SHA256SUMS tras cambiar el tarball:"
        echo "     cd \"$PROJECT_DIR/dist\""
        echo "     sha256sum \"$(basename "$TARBALL")\" > SHA256SUMS"
        FAIL=$((FAIL + 1))
        FAILED_TESTS+=("SHA256 mismatch")
    fi
fi

# ---------------------------------------------------------------------------
# 7. Reporte final
# ---------------------------------------------------------------------------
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
    echo "  ❌ FASE 8 NO PASADA"
    exit 1
else
    if [ "$WARN" -gt 0 ]; then
        echo "  ✅ FASE 8 COMPLETADA (con $WARN warnings informativos)"
    else
        echo "  ✅ FASE 8 COMPLETADA — Binario portable en entornos limpios"
    fi
fi
