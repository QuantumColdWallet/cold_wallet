#!/usr/bin/env bash
# Package the Quantum Wallet testnet CLI for distribution.
#
# - Compila el binario en release
# - Crea el paquete en dist/
# - Genera SHA256SUMS portable (basename, no rutas relativas)
# - Opcionalmente firma con GPG si hay clave configurada
#
# Uso:
#   ./package-testnet.sh              # Empaqueta sin firmar
#   ./package-testnet.sh --sign       # Empaqueta y firma con GPG
#   VERSION=0.5.0 ./package-testnet.sh

set -euo pipefail

# ---------------------------------------------------------------------------
# Configuración
# ---------------------------------------------------------------------------
VERSION="${VERSION:-0.4.0}"
PKG_NAME="quantum-wallet-testnet-${VERSION}"
PLATFORM="$(uname -s | tr '[:upper:]' '[:lower:]')-$(uname -m)"
OUT_DIR="dist"
BINARY="target/release/qwallet-testnet"
SIGN=0

for arg in "$@"; do
    case "$arg" in
        --sign) SIGN=1 ;;
        -h|--help)
            echo "Usage: $0 [--sign]"
            echo "  --sign   Firma el tarball con GPG (requiere clave configurada)"
            exit 0 ;;
        *) echo "Argumento desconocido: $arg"; exit 1 ;;
    esac
done

# ---------------------------------------------------------------------------
# 0. Pre-flight
# ---------------------------------------------------------------------------
echo "📦 Quantum Wallet Testnet Packager v${VERSION}"
echo "   Plataforma: ${PLATFORM}"
echo ""

# Estar en el root del proyecto
if [ ! -f "Cargo.toml" ]; then
    echo "❌ Error: Cargo.toml no encontrado."
    echo "   Ejecuta este script desde el root del proyecto."
    exit 1
fi

# Verificar que la versión de Cargo.toml coincide
CARGO_VERSION=$(grep -m1 '^version' Cargo.toml | grep -oP '"\K[^"]+')
if [ "$CARGO_VERSION" != "$VERSION" ]; then
    echo "⚠️  Warning: VERSION=$VERSION no coincide con Cargo.toml=$CARGO_VERSION"
    echo "   El paquete se llamará $PKG_NAME pero el binario reportará $CARGO_VERSION"
    echo ""
fi

# ---------------------------------------------------------------------------
# 1. Build
# ---------------------------------------------------------------------------
echo "🔨 Compilando binario en release..."
cargo build --release --bin qwallet-testnet

if [ ! -f "$BINARY" ]; then
    echo "❌ Error: binario no encontrado en $BINARY tras compilar."
    exit 1
fi

BINARY_SIZE=$(stat -c%s "$BINARY" 2>/dev/null || stat -f%z "$BINARY")
echo "   ✅ Binario: $BINARY ($(( BINARY_SIZE / 1024 )) KiB)"
echo ""

# ---------------------------------------------------------------------------
# 2. Preparar directorio del paquete
# ---------------------------------------------------------------------------
PKG_DIR="${OUT_DIR}/${PKG_NAME}"
echo "📁 Preparando ${PKG_DIR}/"
rm -rf "$PKG_DIR"
mkdir -p "$PKG_DIR"

# Copiar binario
cp "$BINARY" "$PKG_DIR/"
chmod +x "$PKG_DIR/qwallet-testnet"

# Copiar documentación (si existen)
[ -f "docs/TESTNET.md" ] && cp docs/TESTNET.md "$PKG_DIR/"
[ -f "README.md" ] && cp README.md "$PKG_DIR/"
[ -f "LICENSE" ] && cp LICENSE "$PKG_DIR/"
[ -f "LICENSE-APACHE" ] && cp LICENSE-APACHE "$PKG_DIR/"
[ -f "LICENSE-MIT" ] && cp LICENSE-MIT "$PKG_DIR/"

# Contenido del paquete
echo "   Archivos incluidos:"
ls -1 "$PKG_DIR" | sed 's/^/     /'
echo ""

# ---------------------------------------------------------------------------
# 3. Crear tarball
# ---------------------------------------------------------------------------
TARBALL_NAME="${PKG_NAME}-${PLATFORM}.tar.gz"
TARBALL="${OUT_DIR}/${TARBALL_NAME}"

echo "🗜️  Creando ${TARBALL_NAME}..."
cd "$OUT_DIR"
# Ownership normalised to 0/0 so the tarball is reproducible and does not
# carry the build user's uid/gid.
tar --owner=0 --group=0 --numeric-owner -czf "$TARBALL_NAME" "$PKG_NAME"
cd ..

TARBALL_SIZE=$(stat -c%s "$TARBALL" 2>/dev/null || stat -f%z "$TARBALL")
echo "   ✅ Tarball: $TARBALL ($(( TARBALL_SIZE / 1024 )) KiB)"
echo ""

# ---------------------------------------------------------------------------
# 4. Generar SHA256SUMS (portable — solo basename)
# ---------------------------------------------------------------------------
echo "🔐 Generando SHA256SUMS..."
cd "$OUT_DIR"
sha256sum "$TARBALL_NAME" > SHA256SUMS
cd ..

SHA_HASH=$(awk '{print $1}' "${OUT_DIR}/SHA256SUMS")
echo "   ✅ ${SHA_HASH:0:16}...  ${TARBALL_NAME}"
echo ""

# ---------------------------------------------------------------------------
# 5. Firma GPG (opcional)
# ---------------------------------------------------------------------------
if [ "$SIGN" -eq 1 ]; then
    echo "✍️  Firmando con GPG..."
    if ! command -v gpg >/dev/null 2>&1; then
        echo "   ❌ gpg no instalado. Instala gnupg o ejecuta sin --sign."
        exit 1
    fi

    if ! gpg --list-secret-keys 2>/dev/null | grep -q "sec"; then
        echo "   ❌ No hay clave secreta GPG configurada."
        echo "      Crea una con: gpg --full-generate-key"
        exit 1
    fi

    gpg --detach-sign --armor "$TARBALL"
    echo "   ✅ Firma: ${TARBALL}.asc"

    # Exportar clave pública si no existe
    if [ ! -f "${OUT_DIR}/quantum-wallet-release.asc" ]; then
        KEY_EMAIL=$(gpg --list-secret-keys --with-colons 2>/dev/null | awk -F: '/^uid/ {print $10; exit}')
        if [ -n "$KEY_EMAIL" ]; then
            gpg --armor --export "$KEY_EMAIL" > "${OUT_DIR}/quantum-wallet-release.asc"
            echo "   ✅ Clave pública exportada: ${OUT_DIR}/quantum-wallet-release.asc"
        fi
    fi
    echo ""
fi

# ---------------------------------------------------------------------------
# 6. Resumen final
# ---------------------------------------------------------------------------
echo "═══════════════════════════════════════════════════════════════"
echo "  ✅ PAQUETE LISTO"
echo "═══════════════════════════════════════════════════════════════"
echo ""
echo "  📦 Tarball:"
echo "     ${TARBALL}"
echo ""
echo "  🔐 SHA256:"
echo "     ${SHA_HASH}"
echo ""
if [ "$SIGN" -eq 1 ] && [ -f "${TARBALL}.asc" ]; then
    echo "  ✍️  Firma:"
    echo "     ${TARBALL}.asc"
    echo ""
fi
echo "  📋 Archivos generados en ${OUT_DIR}/:"
ls -1 "$OUT_DIR" | grep -E "quantum-wallet|SHA256" | sed 's/^/     /'
echo ""
echo "  🚀 Para publicar en GitHub:"
echo "     gh release create v${VERSION}-testnet \\"
echo "       ${TARBALL} \\"
if [ "$SIGN" -eq 1 ] && [ -f "${TARBALL}.asc" ]; then
    echo "       ${TARBALL}.asc \\"
    echo "       ${OUT_DIR}/quantum-wallet-release.asc \\"
fi
echo "       ${OUT_DIR}/SHA256SUMS \\"
echo "       --title \"Quantum Wallet Testnet v${VERSION}\" \\"
echo "       --notes-file docs/TESTNET.md"
echo ""
echo "  🧪 Para verificar localmente:"
echo "     cd ${OUT_DIR} && sha256sum -c SHA256SUMS"
echo ""
