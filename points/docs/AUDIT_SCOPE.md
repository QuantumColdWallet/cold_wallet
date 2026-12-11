# AUDIT SCOPE — programa de puntos (sidecar)

Versión: programa de puntos 0.4.0 (2026-12-09).
Alcance: `points/` (workspace propio dentro de `quantum-wallet`). La cartera
(`src/`) queda **fuera** salvo la comprobación de que su derivación P2MR no
cambia.

## 1. Artefactos en alcance

```
points/core/                    reglas no_std (se enlazan on-chain)
points/backend/                 CLI/daemon off-chain (store, anti-sybil, firma)
points/client/                  multiplier-buyer (construcción de tx)
points/programs/quantum-points/ programa Anchor
points/tests + tests/           89 tests (host + ProgramTest con entry real)
points/docs/MULTIPLIER.md       especificación normativa
```

Despliegue devnet: `GqoG6pzkAPqDejVP6q3iH9xpVNrd1Mut4YrmKaX8rARb`
(slot 531 336 664, SBPF v3, 358 096 B). Config, contador y ATA de tesorería
inicializados con el mint USDC de devnet `4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU`.

## 2. Frontera de confianza (TCB)

El backend es la TCB: es el único que firma la autorización Ed25519 que el
programa acepta. La firma se emite **solo** después de, en este orden:

1. consumir un challenge single-use de 32 B ligado a la dirección BTQ (10 min);
2. verificar la firma ML-DSA-87 de la cold wallet sobre
   `purchase:{btq}:{mult}:{challenge}:{nonce}` (4627 B);
3. verificar que el pubkey firmante deriva exactamente la dirección P2MR
   reclamada;
4. aplicar las reglas anti-sybil: 1 wallet por IP (ventana de lookback),
   ≥10 transacciones on-chain, atestación de dispositivo, IP no
   VPN/datacenter. El `tx_count` se consulta al indexador BTQ (no lo aporta el
   usuario) y la IP sale del socket del request HTTP (no de un flag).

Un fallo en 2–4 no emite autorización y el challenge queda quemado
(fail-closed). El programa on-chain no verifica ML-DSA-87: comprueba por
introspección que la instrucción anterior es el precompilado Ed25519, que el
firmante es `Config.backend_signer` y que el mensaje es exactamente el esperado.

## 3. Invariantes

| Invariante | Dónde se prueba |
|---|---|
| La dirección P2MR de una cartera existente no cambia | `backend/tests/wallet_compat.rs` (ambas implementaciones, pubkey real) |
| Ningún fichero de la cartera se modifica | `git`/diff + `exclude = ["points/**"]` en el crate raíz |
| Challenge single-use y ligado a dirección y propósito | `store.rs` + tests de `authorize` |
| No se puede degradar un multiplicador vigente | `core::purchase` + `multiplier_ttl.rs` |
| El TTL se extiende desde `expires_at`, no desde `now` | `multiplier_ttl.rs` |
| Replay del challenge se rechaza on-chain | `last_challenge_hex` + tests |
| Máximo 10 acreditaciones por día UTC, con borde exacto | `daily_limit.rs` (11º rechazado, 23:59:59 → 00:00:01) |
| Solo la tesorería PDA puede mover USDC de la tesorería | `withdraw_treasury` + seeds |
| Un intent inválido no escribe estado anti-sybil | `authorize_sybil.rs` |
| `tx_count` sale de la cadena, no del llamante | `verifier.rs` + `authorize_sybil.rs` (`verified_source_uses_the_chain_count`, `indexer_down_rejects_fail_closed`) |
| La IP del anti-sybil sale del request | `server.rs` (tests de `client_ip`) |
| El store sobrevive a un reinicio | `store_sqlite.rs` |
| Rotar `backend_signer` invalida la clave vieja | `key_rotation.rs` |
| La autorización Ed25519 pasa la misma validación que on-chain | `purchase_flow.rs` + `authorize_sybil.rs` |

## 4. Layouts on-chain

| Cuenta | Bytes (sin discriminador) | Notas |
|---|---|---|
| `Config` | 193 | admin, backend_signer, mint, treasury ATA, 4 precios, 4 TTL, bump |
| `PointCounter` | 158 | dirección BTQ (máx. 64), puntos, tx_count, día UTC, contador diario, último IP commitment |
| `MultiplierRecord` | 126 | dirección, multiplicador, purchased_at, expires_at, amount_paid, last_challenge_hex, bump |

Los tres llevan 8 B de discriminador Anchor delante. `state.rs` tiene
`const _: () = assert!(...)` para que un cambio de layout rompa la compilación.

## 5. Modelo de amenaza

1. **Backend comprometido**: puede firmar compras sin prueba ML-DSA-87 ni
   anti-sybil. Mitigación: KMS/HSM + rotación con `update_backend_signer`
   (invalida autorizaciones pendientes) + auditoría de logs. Es el riesgo
   residual principal del diseño.
2. **Sybil farming**: wallets ilimitadas. Mitigación: 1 wallet/IP con lookback,
   ≥10 tx on-chain, atestación y lista de CIDRs de datacenter/VPN. Limitación:
   la lista es estática y la IP la aporta el llamante.
3. **IP spoofing**: el backend confía en la IP recibida. Mitigación parcial:
   hash con salt del servidor; en producción la IP debe venir del proxy/red,
   nunca del cliente.
4. **Replay**: challenge single-use en el store + `last_challenge_hex`
   on-chain + nonce dentro del mensaje firmado.
5. **Downgrade / TTL abusivo**: reglas en `points-core`, mismas en host y
   on-chain; tests de borde.
6. **Tesorería**: ATA con authority = PDA `["treasury_authority"]`; solo
   `withdraw_treasury` (admin) puede sacar fondos.
7. **Reloj**: el programa usa `Clock::get()`; un validador malicioso puede
   desplazar la ventana diaria. Aceptado en Solana; el límite es por día UTC,
   no por timestamp exacto del usuario.
8. **Upgrade authority**: el programa es upgradeable por la wallet de deploy.
   Antes de mainnet: multisig/DAO o inmutabilidad.

## 6. Evidencia

- 107/107 tests: 34 core + 49 backend + 4 cliente + 20 `ProgramTest`
  (`bash scripts/verify.sh` → `OK`).
- Indexador: `GET /api/v1/address/<addr>/txs` → `total`; la dirección de prueba
  (0 tx) es rechazada con el indexador real (`InsufficientTxCount`), y un
  indexador caído rechaza con `TxCountUnavailable`.
- IP: con `--trust-proxy`, `X-Forwarded-For: 3.5.0.1` → `VpnDetected`; sin
  `--trust-proxy` el header se ignora y se usa la IP del socket.
- SQLite: challenges y registros sobreviven al reinicio; single-use se mantiene.
- Rotación: la clave vieja falla con `UnauthorizedSigner` (6005); solo el admin
  rota (`Unauthorized`, 6007).
- E2E local (validator 4.5, CLI real): x10, 10 USDC, TTL 30 días, tesorería +10,
  `last_challenge_hex` guardado. Rechazos verificados: `tx_count=5` →
  `InsufficientTxCount`; IP AWS → `VpnDetected`; misma IP con segunda wallet →
  `IpAlreadyUsed`.
- Deploy devnet: `solana program show` → slot 531 336 664, 358 096 B, authority
  `2n6a2sv67QWaCteydvsAfQEHfPriYQepTCTg9XcdH9Tq`.
- Compra en devnet con USDC real: tx `27YrfyR7…` (slot 531 350 868), x10,
  10 USDC, 30 días. Replay → `ChallengeAlreadyUsed` (0x177e); downgrade
  x10→x3 → `CannotDowngradeMultiplier` (0x1779).

## 7. Limitaciones conocidas (para el auditor)

1. `tx_count` se consulta a un indexador público
   (`explorer.bitcoinquantum.com`), que es una dependencia externa de confianza:
   si miente o cae, el backend rechaza (caído) o aplica el dato del indexador
   (miente). Producción: indexador propio o réplica verificada.
2. `server_salt` y la seed Ed25519 están en disco (`~/.config/quantum-points/`);
   producción exige KMS/HSM.
3. El mint USDC se fija en `init-config`; cambiarlo requiere una instrucción
   nueva (no existe `update_mint`).
4. El store SQLite es local de un solo host; no hay consenso distribuido entre
   backends (varias instancias necesitan un Postgres o similar).
5. La lista VPN/datacenter es estática (CIDRs en `sybil.rs`).
6. El programa confía en `Clock::get()` para el límite diario.
7. No hay prueba ZK de la firma ML-DSA-87 on-chain; la confianza está en el
   backend (Opción B).
8. `points/` se excluye del crate publicado (`exclude`), pero sigue viviendo en
   el mismo árbol de trabajo.
