#!/usr/bin/env bash
# scripts/wallet-full-backup.sh
#
# Backup completo de una wallet:
#   - Copia pq_seed.hex + pq_public_key.hex
#   - Genera inventario .md y .json con todas las direcciones
#   - Fingerprint SHA256 del seed (sin revelarlo)
#   - Balances REALES por red (P2WPKH y P2MR separados en BTQ)
#   - Checklist de backup
#   - Listo para cifrar con GPG y guardar offline
#
# Uso:
#   ./scripts/wallet-full-backup.sh <wallet_path> [<output_dir>]

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
CLI="$PROJECT_ROOT/target/release/qwallet-testnet"

WALLET="${1:?Uso: $0 <wallet_path> [<output_dir>]}"
if [[ "$WALLET" != /* ]]; then WALLET="$PROJECT_ROOT/${WALLET#./}"; fi

OUT_DIR="${2:-$PROJECT_ROOT/backups}"
TS=$(date +%Y%m%d-%H%M%S)
NAME="$(basename "$WALLET")"
BACKUP_DIR="$OUT_DIR/${NAME}-${TS}"
mkdir -p "$BACKUP_DIR"

if [[ ! -f "$WALLET/pq_seed.hex" ]]; then
    echo "❌ Seed no encontrado: $WALLET/pq_seed.hex"; exit 1
fi
if [[ ! -f "$WALLET/pq_public_key.hex" ]]; then
    echo "❌ Pubkey no encontrada: $WALLET/pq_public_key.hex"; exit 1
fi

# ── 1. Copiar archivos críticos ──
cp "$WALLET/pq_seed.hex"       "$BACKUP_DIR/pq_seed.hex"
cp "$WALLET/pq_public_key.hex" "$BACKUP_DIR/pq_public_key.hex"
chmod 600 "$BACKUP_DIR/pq_seed.hex"

# ── 2. Fingerprint del seed (sin revelarlo) ──
SEED_HEX=$(tr -d '[:space:]' < "$WALLET/pq_seed.hex")
SEED_LEN=$((${#SEED_HEX} / 2))
SEED_SHA=$(echo -n "$SEED_HEX" | sha256sum | cut -d' ' -f1)

# ── 3. Pubkey ML-DSA-87 ──
PUBKEY=$(tr -d '[:space:]' < "$WALLET/pq_public_key.hex")

# ── 4. Derivar direcciones por red ──
BTQ_P2WPKH=$("$CLI" receive --network bitcoin-quantum-testnet --wallet "$WALLET" 2>/dev/null | grep "P2WPKH" | awk -F': ' '{print $2}' | tr -d '[:space:]' | head -1)
BTQ_P2MR=$("$CLI" receive --network bitcoin-quantum-testnet --wallet "$WALLET" 2>/dev/null | grep "P2MR" | awk -F': ' '{print $2}' | tr -d '[:space:]' | head -1)
BTC_ADDR=$("$CLI" receive --network bitcoin-testnet4 --wallet "$WALLET" 2>/dev/null | grep -oE 'tb1q[a-z0-9]+' | head -1)
ETH_ADDR=$("$CLI" receive --network ethereum-sepolia --wallet "$WALLET" 2>/dev/null | grep -oE '0x[a-fA-F0-9]{40}' | head -1)
SOL_ADDR=$("$CLI" receive --network solana-devnet --wallet "$WALLET" 2>/dev/null | grep -oE '[1-9A-HJ-NP-Za-km-z]{32,44}' | grep -v http | head -1)

# ── 5. Balances reales por red ──
# El output de `balance` para BTQ es:
#   P2WPKH (ECDSA): tbtq1q...
#     Balance: 12285375 sat
#   P2MR (Dilithium ML-DSA-44): tbtq1z...
#     Balance: 12294375 sat
# Hay que capturar cada bloque por separado, no usar `head -1`.
# Si la query falla, el CLI imprime "⚠️" en lugar de "Balance:".
# En ese caso devolvemos "ERROR" para distinguirlo de "0".

# Balance de una red con una sola dirección (BTC, ETH, SOL).
single_balance() {
    local out bal
    out=$("$CLI" balance --network "$1" --wallet "$WALLET" 2>&1)
    bal=$(echo "$out" | awk '/Balance:/ { print $2; exit }')
    if [ -n "$bal" ]; then
        echo "$bal"
    elif echo "$out" | grep -q "⚠️"; then
        echo "ERROR"
    else
        echo "0"
    fi
}

# Balance de P2WPKH en BTQ: bloque entre "P2WPKH" y "P2MR".
btq_p2wpkh_balance() {
    local out bal
    out=$("$CLI" balance --network bitcoin-quantum-testnet --wallet "$WALLET" 2>&1)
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

# Balance de P2MR en BTQ: bloque desde "P2MR" hasta EOF.
btq_p2mr_balance() {
    local out bal
    out=$("$CLI" balance --network bitcoin-quantum-testnet --wallet "$WALLET" 2>&1)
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

BTQ_P2WPKH_BAL=$(btq_p2wpkh_balance)
BTQ_P2MR_BAL=$(btq_p2mr_balance)
BTC_BAL=$(single_balance bitcoin-testnet4)
ETH_BAL=$(single_balance ethereum-sepolia)
SOL_BAL=$(single_balance solana-devnet)

# Formatear totales con decimales (BTQ 8 decimales, ETH 18, SOL 9)
format_btq() { awk -v n="$1" 'BEGIN { printf "%.8f", n / 100000000 }'; }
format_eth() { awk -v n="$1" 'BEGIN { printf "%.18f", n / 1000000000000000000 }'; }
format_sol() { awk -v n="$1" 'BEGIN { printf "%.9f",  n / 1000000000 }'; }

if [ "$BTQ_P2WPKH_BAL" != "ERROR" ] && [ "$BTQ_P2MR_BAL" != "ERROR" ]; then
    BTQ_TOTAL_SAT=$(( BTQ_P2WPKH_BAL + BTQ_P2MR_BAL ))
    BTQ_TOTAL_BTQ=$(format_btq "$BTQ_TOTAL_SAT")
else
    BTQ_TOTAL_SAT="ERROR"
    BTQ_TOTAL_BTQ="ERROR"
fi

# ── 6. README del backup ──
cat > "$BACKUP_DIR/README.md" <<EOF
# Wallet Backup: $NAME

**Generado:** $(date -u +%Y-%m-%dT%H:%M:%SZ)
**Wallet original:** \`$WALLET\`
**Tipo:** backup completo (seed + pubkey + inventario)

---

## ⚠️ Contenido sensible

Este directorio contiene \`pq_seed.hex\`, que es la **clave maestra** de la wallet.
Quien tenga ese archivo puede regenerar TODAS las claves privadas (BTC, ETH, SOL, BTQ).
**No lo subas a git, ni a la nube sin cifrar, ni lo compartas.**

Antes de moverlo fuera de este equipo:

\`\`\`bash
# Cifrar con GPG (te pedirá passphrase)
gpg --symmetric --cipher-algo AES256 --output $NAME-${TS}.tar.gz.gpg $NAME-${TS}.tar.gz

# Copiar el .gpg a USB + nube
# Guardar la passphrase en un gestor de contraseñas SEPARADO del .gpg
\`\`\`

---

## Archivos en este backup

| Archivo | Contenido | Sensible |
|---|---|---|
| \`pq_seed.hex\` | Seed maestro 48 B (hex) | 🔴 SÍ |
| \`pq_public_key.hex\` | Pubkey ML-DSA-87 (2592 B hex) | 🟢 No |
| \`addresses.md\` | Direcciones + balances + fingerprint | 🟢 No |
| \`addresses.json\` | Igual, parseable | 🟢 No |

## Seed fingerprint

\`\`\`text
Seed length:  $SEED_LEN bytes
Seed SHA256:  $SEED_SHA
\`\`\`

Sirve para verificar que un backup futuro contiene el mismo seed, sin revelarlo.

## Checklist de backup

- [ ] \`pq_seed.hex\` anotado en papel (a mano)
- [ ] \`pq_seed.hex\` en gestor de contraseñas
- [ ] \`pq_seed.hex\` en USB cifrado (GPG/LUKS/VeraCrypt)
- [ ] Copia del \`.tar.gz.gpg\` en ubicación física distinta
- [ ] Verificado: \`receive\` regenera las mismas direcciones
EOF

# ── 7. addresses.md ──
cat > "$BACKUP_DIR/addresses.md" <<EOF
# Direcciones: $NAME

**Generado:** $(date -u +%Y-%m-%dT%H:%M:%SZ)

## BTQ testnet

\`\`\`text
P2WPKH (ECDSA):      $BTQ_P2WPKH
P2MR  (Dilithium):   $BTQ_P2MR
\`\`\`

## Bitcoin testnet4

\`\`\`text
P2WPKH:              $BTC_ADDR
\`\`\`

## Ethereum Sepolia

\`\`\`text
EOA (EIP-55):        $ETH_ADDR
\`\`\`

## Solana Devnet

\`\`\`text
ed25519:             $SOL_ADDR
\`\`\`

## Balances (snapshot real)

| Red | Dirección | Balance |
|---|---|---|
| BTQ P2WPKH | \`${BTQ_P2WPKH:0:16}...\` | ${BTQ_P2WPKH_BAL} sat |
| BTQ P2MR | \`${BTQ_P2MR:0:16}...\` | ${BTQ_P2MR_BAL} sat |
| **BTQ total** | — | **${BTQ_TOTAL_SAT} sat (${BTQ_TOTAL_BTQ} BTQ)** |
| BTC testnet4 | \`${BTC_ADDR:0:16}...\` | ${BTC_BAL} sat |
| ETH Sepolia | \`${ETH_ADDR:0:12}...\` | ${ETH_BAL} wei |
| SOL Devnet | \`${SOL_ADDR:0:12}...\` | ${SOL_BAL} lamports |

> Los balances son un snapshot en el momento del backup. Pueden cambiar
> si hay transacciones posteriores. Consulta \`qwallet-testnet balance\`
> para el valor actual.

## Pubkey ML-DSA-87 (hex)

\`\`\`text
$PUBKEY
\`\`\`
EOF

# ── 8. addresses.json ──
# Los valores de balance se emiten como número si son válidos, o null si ERROR.
json_bal() {
    if [ "$1" = "ERROR" ] || [ -z "$1" ]; then
        echo "null"
    else
        echo "$1"
    fi
}

cat > "$BACKUP_DIR/addresses.json" <<EOF
{
  "wallet": "$NAME",
  "generated_at": "$(date -u +%Y-%m-%dT%H:%M:%SZ)",
  "seed": { "length_bytes": $SEED_LEN, "sha256": "$SEED_SHA" },
  "pubkey_ml_dsa_87": "$PUBKEY",
  "addresses": {
    "btq_testnet":       { "p2wpkh": "$BTQ_P2WPKH", "p2mr": "$BTQ_P2MR" },
    "bitcoin_testnet4":  { "p2wpkh": "$BTC_ADDR" },
    "ethereum_sepolia":  { "eoa": "$ETH_ADDR" },
    "solana_devnet":     { "ed25519": "$SOL_ADDR" }
  },
  "balances": {
    "btq_p2wpkh_sat": $(json_bal "$BTQ_P2WPKH_BAL"),
    "btq_p2mr_sat":   $(json_bal "$BTQ_P2MR_BAL"),
    "btq_total_sat":  $(json_bal "$BTQ_TOTAL_SAT"),
    "btc_sat":        $(json_bal "$BTC_BAL"),
    "eth_wei":        $(json_bal "$ETH_BAL"),
    "sol_lamports":   $(json_bal "$SOL_BAL")
  }
}
EOF

# ── 9. Crear tarball (sin cifrar todavía; el usuario decide) ──
TARBALL="$OUT_DIR/${NAME}-${TS}.tar.gz"
tar -czf "$TARBALL" -C "$OUT_DIR" "${NAME}-${TS}"

echo ""
echo "✅ Backup generado:"
echo "   Directorio: $BACKUP_DIR"
echo "   Tarball:    $TARBALL"
echo ""
echo "📋 Contenido:"
ls -la "$BACKUP_DIR"
echo ""
echo "💰 Balances (snapshot real):"
echo "   BTQ P2WPKH:  $BTQ_P2WPKH_BAL sat"
echo "   BTQ P2MR:    $BTQ_P2MR_BAL sat"
echo "   BTQ total:   $BTQ_TOTAL_SAT sat ($BTQ_TOTAL_BTQ BTQ)"
echo "   BTC testnet4: $BTC_BAL sat"
echo "   ETH Sepolia:  $ETH_BAL wei"
echo "   SOL Devnet:   $SOL_BAL lamports"
echo ""
echo "⚠️  PRÓXIMO PASO OBLIGATORIO — cifrar el tarball:"
echo ""
echo "   gpg --symmetric --cipher-algo AES256 \\"
echo "     --output $TARBALL.gpg $TARBALL"
echo ""
echo "   rm $TARBALL    # borrar el sin cifrar"
echo ""
echo "   # Copiar el .gpg a USB y a nube cifrada"
echo "   # Guardar la passphrase en un gestor SEPARADO del archivo"
