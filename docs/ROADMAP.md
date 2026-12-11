# Roadmap — post v0.5.0

Síntesis ejecutable de `docs/NEXT_PHASES.md` (análisis de siguiente paso tras
cerrar las fases 1.1/1.2/1.3/2/3 en testnet). Orden estricto por prioridad.

## Estado real (no percibido)

| Fase | Implementado | Pendiente |
|------|--------------|-----------|
| 1.3 CI | ✅ verde | — |
| 1.2 HD Dilithium | ✅ + vectores | — |
| 1.1 claves por red | ✅ (BREAKING addresses) | — |
| 2 BTQ multisig/PSBT | ✅ testnet end-to-end + interop byte-match + tx on-chain | ❌ mainnet (auditoría + nodo) |
| 3 monitoreo PQ | ✅ lógica + **live** (Esplora/ETH/SOL, Reporter, CLI `monitor`) | cron en producción + dashboard |
| Seguridad | ✅ purga + rotación + barrido ejecutados | force-push a origin; rotar credenciales de terceros |

"Implementado en testnet" ≠ "producción mainnet". Ahí vive el trabajo restante.

## Prioridad 0 — Seguridad (ejecutada 2026-11-20, cierre pendiente)

- [x] Purga de historial de seeds aplicada y verificada (cero rutas
      `pq_seed*`/`wallets/`/`backups/` en ningún commit).
- [x] Material de wallets archivado fuera del repo (permisos 700).
- [x] Wallet rotado `qw-rotated` preservado (gitignored).
- [x] Barrido de fondos comprometidos: BTQ testnet P2MR (500 sats, tx
      `e6f51634…` confirmada) y BTC testnet4 (163 188 sats, tx `dafc36d4…`).
- [x] **Force-push de la historia reescrita a origin** (ejecutado 2026-11-20
      con confirmación del usuario; main + tags publicados).
- [ ] Rotar credenciales de terceros que hayan tocado el repo (RPC
      passwords, API keys de explorers/Infura/Helius, etc.).
- [x] Repo previo eliminado por el dueño de la cuenta (2026-11-20): los
      forks de un repo público se eliminan con él; la historia reescrita
      ya reemplazó la expuesta en el repo actual. Contacto a GitHub Support
      solo si se detecta material expuesto residual en cachés externas.

## Prioridad 1 — Cierre formal v0.5.0 (esta semana)

- [x] `SECURITY.md`, `THREAT_MODEL.md`, `AUDIT_SCOPE.md`, `CHANGELOG.md`,
      `RELEASE_NOTES.md`.
- [ ] Freeze de features: solo fixes/docs/tests hasta el tag.
- [x] Tag `v0.5.0` firmado + artefactos `dist/` regenerados desde el código
      actual + `SHA256SUMS` firmado (2026-11-20).
- [ ] Re-ejecutar CI tras el force-push (hashes reescritos).
- [x] Redactar `doc-btq/DILITHIUM_PSBT_DESIGN.md` (normativo v1, 2026-11-20).

v0.5.0 = "testnet+regtest, listo para auditoría". NO mainnet.

## Prioridad 2 — Preparación mainnet (mes)

1. **Auditoría externa** (crítico: hoja acumuladora, sighash BIP-342 epoch
   0x00, control block 0xc1, witness reverso son consensus-critical; un bug
   = fondos irrecuperables). Entregar `AUDIT_SCOPE.md` + vectores + evidencia
   testnet. Presupuesto típico $15k–$40k, 3–6 semanas.
2. **Nodo mainnet**: `btqd -mainnet` sync completo (blocks==headers),
   `txindex=1`, `fallbackfee`, wallet descriptor (legacy falla con Dilithium).
3. **Límites operativos duros**: máx 0.001 BTQ/tx las primeras 20 txs;
   máx 0.01 BTQ/día la primera semana; verificación manual de address por
   3 vías (bech32 decode + explorer + `validateaddress`); rate limit +
   circuit breaker en el cliente RPC; logs sin secretos.
4. **Bug bounty** antes de anunciar mainnet (Immunefi o self-hosted;
   scope: scriptPubKey, sighash, PSBT, witness, control block).

## Prioridad 3 — Fase 3 en vivo (paralelo, sin bloqueos)

- [x] `monitoring::live`: Esplora BTC, JSON-RPC ETH/SOL, UTXOs BTQ;
      `Reporter` con reportes `~/.qwallet/reports/YYYY-MM-DD.{json,txt}`
      y alerta de fondos en dirección PQ-vulnerable. Solo lectura.
- [x] CLI `qwallet-testnet monitor --wallet <dir> --networks <lista>`.
- [ ] Cron cada 6 h, p. ej.:
      `0 */6 * * * /ruta/qwallet-testnet monitor --wallet /ruta/wallets/qw-rotated >> ~/.qwallet/reports/cron.log 2>&1`
- [ ] Dashboard/alertas externas (email/ntfy) sobre el JSON del reporte.

## Prioridad 4 — Producto / UX (Q1 2027)

| Componente | Estado | Falta |
|------------|--------|-------|
| Core Rust | ✅ | — |
| CLI qwallet-testnet | ✅ | — |
| Android (android.rs) | 🟡 StrongBox SIMULADO | App real, AndroidKeyStore/KeyMint, verificar ML-DSA-44 en Android 14+ |
| iOS | ❌ | Puente Swift + Secure Enclave (soporte ML-DSA por verificar) |
| Desktop GUI | ❌ | Tauri / egui / Qt |
| Recovery flow | ❌ | Documentar backup; SLIP-39 opcional |
| Paper backup | ❌ | Plantilla imprimible |
| Onboarding | ❌ | — |

## Prioridad 5 — Extensiones (post-mainnet)

- PSBT con annex (0x50 BIP341).
- Múltiples hojas TapTree (hoy solo 1).
- Multi-account (hoy account=0 en la mayoría de paths).
- Hardware wallet (Ledger/Trezor; requiere firmware).
- QKD driver real (Clavis XG físico).
- SLIP-39 / SSS para backup social.