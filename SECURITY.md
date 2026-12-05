# Security Policy — Quantum Wallet (cold_wallet)

## Estado del proyecto

`quantum-wallet` v0.6.0 es un wallet frío post-cuántico **validado en
testnet/regtest**. NO está auditado externamente y NO debe usarse en mainnet
con fondos reales hasta completar la auditoría de seguridad (ver
`AUDIT_SCOPE.md` y `docs/ROADMAP.md`).

## Reportar una vulnerabilidad

**No abras issues públicos para vulnerabilidades.** Usa el canal privado:

1. GitHub Security Advisories: en este repositorio, pestaña *Security* →
   *Report a vulnerability* (borrador privado visible solo para maintainers).
2. Si el canal privado no está disponible, contacta a los maintainers a
   través del perfil de GitHub de la organización `QuantumColdWallet` y
   solicita un canal cifrado antes de enviar detalles.

Incluye: versión/commit afectado, componente, pasos de reproducción, impacto
estimado y, si es posible, una prueba de concepto mínima. Nunca incluyas
seeds, claves privadas ni material de wallet real en el reporte.

**SLA objetivo:** acuse de recibo en 72 h; triage en 7 días; fix o plan de
mitigación publicado según severidad (crítica: lo antes posible, máximo 30
días). Coordinaremos la divulgación pública contigo tras el fix.

## Alcance

Prioridad máxima (consensus-critical / fondos):

- `src/btq_multisig.rs`, `src/btq_psbt.rs`, `src/btq.rs` — scripts P2MR,
  hoja acumuladora Dilithium, sighash BIP-342, control block, PSBT.
- `src/dilithium.rs`, `src/hd_dilithium.rs` — ML-DSA-87 (Dilithium5), derivación HD.
- `src/tx/` — construcción y firma de transacciones (BTC/BTQ/ETH/SOL).
- `src/shamir.rs`, `src/gf256.rs` — backup Shamir 4-of-4 sobre GF(256).
- `src/hd.rs`, `src/bip39_migration.rs` — BIP32, migración BIP39.
- Keystore: argon2 + AES-GCM, `zeroize` de material sensible.

Fuera de alcance: endpoints de terceros (explorers/RPCs públicos), ataques
físicos a hardware no fabricado por el proyecto, y redes mainnet (aún no
soportadas operativamente por el CLI).

## Incidente conocido: seeds expuestos (resuelto)

Hasta el 2026-11-19, archivos `pq_seed.hex` (seeds reales de 48 bytes) de
wallets de prueba estuvieron rastreados y publicados en el historial de
git. Acciones ejecutadas:

1. **Rotación** (2026-11-19): wallet nuevo `qw-rotated` con seed fresco;
   los seeds anteriores se consideran **comprometidos permanentemente**.
2. **Purga de historial** (2026-11-20): reescritura completa del historial
   (filter-branch); verificado que ningún commit contiene
   `pq_seed*`, `wallets/` ni `backups/`. `.gitignore` bloquea su re-commit.
3. **Barrido de fondos** (2026-11-20): todo saldo en addresses derivadas de
   los seeds comprometidos fue transferido al wallet rotado:
   - BTQ testnet (P2MR, 500 sats netos): tx
     `e6f516342f2ba47941c3ba52b722eff0bbddcce673c3ae895e68a220901603e9`
     (confirmada on-chain).
   - BTC testnet4 (163 188 sats netos): tx
     `dafc36d43dd289ab389bf7330d71feb39897519391634b66f7294ff07cc5177f`.
4. Los tarballs de backup sin cifrar que contenían seeds fueron retirados
   del repositorio y del historial.

Nota: la purga de historial no deshace la exposición previa (forks/cachés);
la mitigación real es la rotación + barrido. El repo previo fue eliminado
por el dueño de la cuenta (2026-11-20), lo que elimina también sus forks.
Cualquier fondo futuro debe generarse con seeds nuevos, nunca con material
publicado.

## Buenas prácticas para usuarios

- Genera wallets nuevos; no reutilices seeds que hayan tocado un repo git.
- Mantén `wallets/` y `backups/` fuera de cualquier control de versiones
   (el `.gitignore` del proyecto ya los bloquea).
- Cifra los backups (GPG/argon2+AES-GCM); los tarballs sin cifrar están
   prohibidos en este repo.
- Direcciones clásicas (P2WPKH/ECDSA) son vulnerables a Shor cuando la
   pubkey se expone: migra a P2MR (Dilithium) antes de gastar. El comando
   `qwallet-testnet monitor` genera reportes de exposición PQ.
