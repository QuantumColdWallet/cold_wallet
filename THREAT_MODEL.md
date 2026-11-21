# Threat Model — Quantum Wallet v0.5.0

Documento de modelo de amenazas para la auditoría interna/externa. Complementa
`SECURITY.md` (divulgación) y `AUDIT_SCOPE.md` (alcance de auditoría).

## 1. Activos

| Activo | Descripción | Criticidad |
|--------|-------------|------------|
| Seed maestro (48 B) | Raíz de toda la derivación HD clásica y PQ | Máxima |
| Claves privadas ML-DSA-87/44 | Firma de transacciones PQ (BTQ P2MR) | Máxima |
| Claves privadas ECDSA/ed25519 | Firma clásica (BTC/ETH/SOL) | Alta |
| Shares Shamir (4-of-4) | Backup social del seed; 4 shares reconstruyen el seed | Máxima |
| Keystore cifrado | argon2id + AES-GCM; contiene material de clave | Alta |
| PSBTs firmados | Revelan intención de gasto; parciales no gastan | Media |
| Addresses públicas | Información pública por diseño | Baja |

## 2. Adversarios

- **A1 — Clásico remoto**: atacante con acceso a red/repositorios. Busca
  seeds en git, endpoints RPC maliciosos, MITM, supply chain de dependencias.
- **A2 — Clásico local**: malware con acceso al filesystem del usuario.
  Lee wallets/backups, keyloggers, clipboard hijack de addresses.
- **A3 — Cuántico futuro (Shor)**: capaz de resolver log discreto en
  secp256k1/ Curve25519. Rompe ECDSA/Schnorr/ed25519 **cuando la pubkey está
  expuesta** on-chain. No rompe ML-DSA (reticulado) ni hashes directamente.
- **A4 — Cuántico futuro (Grover)**: búsqueda cuadrática sobre hashes.
  Reduce seguridad efectiva de SHA-256/Keccak a ~128 bits; no revela
  pubkeys ocultas tras hash160/keccak de forma práctica.
- **A5 — Físico**: acceso al dispositivo. Extracción de claves de RAM/flash,
  evil-maid. Mitigación parcial: zeroize, keystore cifrado; StrongBox/SE
  reales aún no implementados (JNI actual es stub simulado).
- **A6 — Colaborador/insider**: co-firmante multisig malicioso o share
  Shamir comprometido. Umbral 2-of-3 (BTQ) y 4-of-4 (Shamir) definen la
  tolerancia.

## 3. Supuestos

1. Los primitivos ML-DSA (FIPS 204), SHA-2/SHA-3, AES-GCM, argon2 son
   seguros; la implementación Rust (RustCrypto) es correcta modulo bugs.
2. El nodo btq-core de referencia implementa consensus correctamente
   (validado por interop byte-match en testnet, no por auditoría formal).
3. El usuario genera seeds con entropía adecuada (OS CSPRNG) y nunca los
   publica. **Incidente 2026-11: este supuesto se violó con seeds de prueba
   en git; mitigado con rotación + purga + barrido (ver SECURITY.md).**
4. Los endpoints RPC públicos son solo lectura para monitoreo; para envío,
   el usuario puede usar nodo propio (recomendado).
5. Mainnet NO está soportado operativamente en v0.5.0 (el CLI rechaza
   mainnet); el riesgo de fondos reales en producción es nulo por diseño.

## 4. Superficie de ataque y mitigaciones

| Vector | Mitigación actual | Residual |
|--------|-------------------|----------|
| Seeds en git/historial | `.gitignore` wallets/backups; purga de historial ejecutada; rotación | Forks/cachés externos del repo previo |
| Shor sobre pubkey expuesta (BTC P2PK/P2TR, P2WPKH gastado; ETH nonce>0; SOL siempre) | P2MR Dilithium (ML-DSA-44) en BTQ; monitoring PQ con alertas (`monitoring::live`) | Cadenas clásicas siguen vulnerables hasta migrar |
| Grover sobre hashes | Hash160/Keccak ~128 bits efectivos; sin acción práctica | Direcciones reutilizadas |
| Bug consensus-critical BTQ (hoja acumuladora, sighash, control block, witness) | 13 tests multisig + 7 PSBT + interop byte-match contra nodo real + tx confirmada en testnet | **Auditoría externa pendiente** (consensus-critical) |
| Orden de pubkeys multisig | Orden dado (no sorted); todos los co-firmantes registran mismo m y orden | Coordinación humana requerida |
| PSBT malformado / campos faltantes | `witness_utxo` repoblado tras deserializar; typed fields 0x19/0x1A/0x1B | Auditoría pendiente |
| Keystore débil | argon2id + AES-GCM; zeroize en Drop | Parámetros argon2 sin revisar por auditor |
| Memoria con secretos | `zeroize`/`ZeroizeOnDrop` en claves y chain codes | Copias intermedias en stack/heap de deps |
| RPC malicioso / MITM | rustls (TLS) en reqwest; monitoreo solo lectura | Envío vía explorer público: verificar txid y destino manualmente |
| Supply chain (crates) | `cargo audit` en CI; lockfile commiteado | Sin SBOM firmado aún |
| Android StrongBox | **Stub simulado** (keypair en software) | No apto para producción Android |
| Backup Shamir | 4-of-4 sobre GF(256); shares independientes | Pérdida de 1 share = pérdida total (sin redundancia) |
| Derivación HD | BIP32 con vectores; aislamiento por red (Fase 1.1, account=1 BTQ) | BREAKING: addresses pre-1.1 distintas (fondos antiguos requieren binario legacy para barrer) |

## 5. Fuera de alcance (v0.5.0)

- Mainnet (bloqueado en CLI hasta v1.0 post-auditoría).
- iOS / Secure Enclave (no existe puente).
- GUI desktop (no existe).
- Hardware wallet externa (Ledger/Trezor).
- QKD físico (driver Clavis XG es simulación).
- Ataques side-channel avanzados (feature `sidechannel` experimental).

## 6. Riesgos aceptados explícitamente

1. v0.5.0 es "listo para auditoría", no "mainnet-ready".
2. Los fondos de prueba en testnet no tienen valor económico; el incidente
   de seeds se mitigó por completitud del proceso, no por valor en riesgo.
3. El monitoreo live depende de explorers públicos de terceros (solo
   lectura, sin claves involucradas).