> ⚠️ **Historical document.** This file records what was implemented in each
> phase at the time of writing. Phase 2 was implemented with **ML-DSA-44
> (Dilithium2)**. It was migrated to **ML-DSA-87 (Dilithium5)** on 2026-12-02
> to match BTQ Core v0.6.0-testnet. The sizes and parameters below reflect the
> original ML-DSA-44 implementation. See
> `docs/evidence/btq-dilithium5-p2mr-validated.md` for current ML-DSA-87
> evidence.

# Quantum Cold Wallet — Fases implementadas y procedimientos

**Proyecto:** `quantum-wallet` (cold_wallet) · **Fecha:** 2026-11-19
**Nodo de referencia:** `btq-ag/btq-core` **v0.5.0** (instalado en `/usr/local/bin/btqd`, `btq-cli`)
**Estado:** Fases 1.3, 1.2, 2 y 3 implementadas y verificadas. Interop validado en vivo contra testnet real.

Este documento recoge **todo lo implementado, los procedimientos paso a paso y la evidencia de verificación** de las fases que faltaban, más la preparación de seguridad (purga de seeds + rotación).

---

## 0. Resumen de estado

| Fase | Descripción | Estado | Evidencia |
|------|-------------|--------|-----------|
| 1.3 | Cerrar CI verde (fix tock/comms/rustdoc) | ✅ Cerrada | clippy/doc/build/test en 0 |
| 1.2 | HD Dilithium (SHAKE-256 KDF) | ✅ Implementada | 16 tests + vectores hex |
| 2 | BTQ mainnet: multisig + PSBT + node RPC + P2MR-only | ✅ Implementada | 25 tests + interop en vivo |
| 3 | Monitoreo de exposición PQ (BTC/ETH/SOL) | ✅ Implementada | 12 tests |
| Interop | Validación contra nodo btq-core real | ✅ Regtest + Testnet | byte-match multisig |
| PSBT financiado | Gasto multisig 2-of-3 en testnet | ✅ Confirmado on-chain | txid `82946c62…` |
| Seguridad | Purga de seeds del historial + rotación | 🟡 Preparada (lista para ejecutar) | clon limpio + script |

**Suite completa:** `256 passed, 0 failed, 2 ignored`.
**Gates CI:** `fmt --check`, `clippy -D warnings`, `build --bin qwallet-testnet`, `test --all-features`, `doc -D warnings`, `verify-key-isolation.sh` — todos en 0.

---

## 1. Fase 1.3 — Cerrar CI verde

Correcciones para eliminar errores/warnings que rompían el CI:

- **`src/tock.rs`**: eliminado el import circular `use crate::tock::syscalls` y la dependencia inválida `tock`. Convertido en stub gateado por feature `#[cfg(feature = "tock")]`, con `impl Default` y `#[cfg(test)]` correcto.
- **`Cargo.toml`**: eliminada la dependencia `tock = "1.0.1"` (crate sin lib target); movida a feature `tock = []`. Restauradas todas las features (`se050`, `noise`, `qkd`, `pbit`, `sidechannel`, `android`, `hardware`).
- **`src/lib.rs`**: `#[cfg(target_os = "tock")]` → `#[cfg(feature = "tock")]` (elimina `unexpected_cfgs`).
- **`src/comms.rs`**: loop con counter manual → `.enumerate()` (elimina `clippy::explicit_counter_loop`).
- **`src/rpc/btq.rs`**: bare URLs de rustdoc envueltas en `<>` (elimina `rustdoc::bare_urls`).

**Verificación:** `cargo clippy --all-targets --all-features -- -D warnings`, `cargo doc --no-deps --all-features`, `cargo build --release`, `cargo test --all-features` → todos exit 0.

---

## 2. Fase 1.2 — HD Dilithium

**Módulo:** `src/hd_dilithium.rs` · **Feature:** `hd-dilithium = ["dep:hex"]`

Derivación determinista post-cuántica estilo BIP-32 usando **SHAKE-256** como KDF (en lugar de HMAC-SHA512), con **hardening obligatorio** (Slip-0010 style para claves PQ).

### API
- `master_seed_from_bip39(bip39_seed) -> [u8; 48]` — SHAKE-256 con domain tag `Dilithium-HD-Master-v1`.
- `derive_child_hardened(parent, index) -> [u8; 48]` — tag `Dilithium-HD-Child-v1`, índice OR `0x80000000`.
- `derive_path(root, "m/44'/0'/0'")` — todos los niveles hardened.
- `DilithiumSeed` — wrapper con `Zeroize`/`ZeroizeOnDrop`.

### Vectores de test (root = 48 bytes de `0x42`)
Verificados contra una implementación independiente en Python (`hashlib.shake_256`):
```
m/0'        : 7fa399314e71ce148e8b533806318493213b6b7c6146a935bf3403e62f927295dc6457a79ab6d7459fda1cd135dde329
m/1'        : 57ed34b8ab4d6f7ae98bb9ed508a5b34d052c342d558a97de86abd31f2eb91aa6d7ed722ad0cbcfc882bf041e91c547b
m/44'/0'/0' : 197d6b741b7c9060e2e1390bb1bfdd3086be4d448e813ed73201d91a6b4f06ef047024ec4265ad21c02f75d3dc54d755
master(0x42*64): 3f7f87170092c58ec354f48f5f93a9eeab16b7db52ed1b39265f567db469eb5739344d828619e0c511f537c922ee46e9
```
**Tests:** 16 (determinismo, paths, sufijo `h`, wrappers, vectores hex).

---

## 3. Fase 2 — BTQ mainnet (mejoras de btq-core v0.5.0)

### 3.1 Multisig Dilithium M-of-N — `src/btq_multisig.rs` (13 tests)

Implementa la **hoja acumuladora de producción** de btq-core (`GetScriptForDilithiumThreshold`), **NO** el `OP_CHECKMULTISIGDILITHIUM` legacy:

```
OP_0
for each pubkey pk[k] en orden de script:
  OP_TOALTSTACK <pk[k]> OP_CHECKSIGDILITHIUM OP_FROMALTSTACK OP_ADD
OP_m OP_GREATERTHANOREQUAL
```

- Las pubkeys van **en el orden dado** (no sorted); todos los co-firmantes deben registrar el mismo `m` y el mismo orden.
- **Witness stack** (script path): `[sig[n-1], …, sig[1], sig[0], leaf_script, control_block]` — orden reverso de claves (clave 0 arriba), **vector vacío** para claves no firmantes.
- Control block de una sola hoja = `0xc1` (`leaf_version 0xc0 | parity 1`, sin internal key).
- Firma parcial por co-firmante (`sign_input`), verificación **fail-closed** (`verify_partial_sig`: pubkey autorizada, 2421 B, solo `SIGHASH_ALL`, validez ML-DSA-44), finalización con umbral `m` (`finalize_witness`).

### 3.2 BTQ-PSBT v1 — `src/btq_psbt.rs` (7 tests)

Extensión de BIP174 para el workflow multi-firmante (ref: `doc-btq/DILITHIUM_PSBT_DESIGN.md`):
- Campos tipados de input: `0x19` (leaf script, key=control_block), `0x1A` (merkle root), `0x1B` (partial sig, key=pubkey‖leaf_hash, value=sig‖sighash).
- `serialize`/`deserialize`, **merge** (unión idempotente, conflicto→rechazo), `finalize_input`.
- **Importante:** el sighash BIP-342 necesita amount+scriptPubKey de cada input; en BIP174 viajan en `witness_utxo`, no en el unsigned tx → se repueblan tras deserializar.

### 3.3 Cliente JSON-RPC btq-core — `src/rpc/btq_node.rs` (5 tests)

Habla con un nodo real (no solo el explorer REST). Puertos RPC: mainnet `8332`, testnet `18332`.

**Formatos de respuesta REALES de v0.5.0** (descubiertos y corregidos vía interop en vivo):
- `getnewdilithiumaddress (label "p2mr")` → **objeto** `{address, p2mr_id, scriptPubKey, merkle_root}` (no un string).
- `createdilithiummultisig n ["pubkeyhex",…]` → `{address, p2mr_id, scriptPubKey, merkle_root, leaf_script, signers_available}`. La hoja es **`leaf_script`**, no `redeemScript`.
- `getdilithiumpubkey "p2mr_id"` → toma **`p2mr_id`** (no la address); devuelve `{address, pubkeys:[{pubkey,…}]}` en orden de hoja.
- PSBT: `walletcreatefundedpsbt` / `walletprocesspsbt` / `combinepsbt` / `finalizepsbt` / `decodepsbt`, `sendrawtransaction`, `testmempoolaccept`.

### 3.4 Migración P2MR-only (issue #33, v0.4.2+)
- Deprecado `to_legacy_base58` (btq-core rechaza Dilithium legacy P2DPK/P2DPKH).
- Añadido `is_p2mr_compliant()` (witness v2, root 32 B).
- Opcodes verificados de `src/script/script.h` y constantes de consenso (ver §8).

---

## 4. Fase 3 — Monitoreo de exposición PQ

**Módulo:** `src/monitoring.rs` (12 tests). Solo lectura: detecta fondos en direcciones cuánticamente vulnerables y emite alerta de migración.

### Modelo de amenaza
- **Shor**: rompe ECDSA/Schnorr/ed25519 cuando la **pubkey está expuesta** on-chain.
- **Grover**: acelera búsqueda sobre hashes (~mitad de bits de seguridad).

### Criterio por cadena
| Caso | Riesgo |
|------|--------|
| BTC P2PK / P2TR | **Alto** (pubkey siempre expuesta) |
| BTC P2PKH/P2WPKH **gastado** | **Alto** (pubkey revelada en scriptSig/witness) |
| BTC P2PKH/P2WPKH no gastado | **Medio** (solo hash; se revela al gastar) |
| BTC P2MR (hojas Dilithium) | **Ninguno** (PQ-seguro) |
| ETH EOA nonce > 0 | **Alto** (pubkey recuperable vía ecrecover) |
| ETH EOA virgen (nonce 0) | **Medio** |
| SOL (ed25519) | **Alto** — la address **es** la pubkey, siempre expuesta |

> **Corrección técnica al roadmap original:** SOL ed25519 (Curve25519) **sí** es vulnerable a **Shor**, no solo a Grover. La pubkey expuesta es el vector real.

API: `detect_btc_script_type`, `assess_btc_output`, `assess_eth_account`, `assess_sol_account`, `generate_report` (ordenado por riesgo, alerta "⚠️ fondos en dirección PQ-vulnerable, migrar").

---

## 5. Test de interop contra nodo btq-core real

**Archivos:** `tests/btq_interop_tests.rs`, `scripts/btq-interop-test.sh`.
**Env-gated:** `BTQ_RPC_URL` / `BTQ_RPC_USER` / `BTQ_RPC_PASSWORD` / `BTQ_RPC_WALLET`. Sin nodo configurado, los tests se omiten (pasan) → CI sigue verde.

### Checks
1. **Address P2MR**: `getnewdilithiumaddress` del nodo debe decodificar con nuestro `from_bech32m` (witness v2 / root 32 B) y round-trip idéntico.
2. **Hoja multisig (EL crítico)**: el `leaf_script` de `createdilithiummultisig` del nodo debe coincidir **byte a byte** con nuestra hoja acumuladora local.
3. **Pubkey export**: `getdilithiumpubkey` devuelve 1312 B y regenera la misma address.
4. **Conectividad**: `getblockchaininfo` / `getnetworkinfo`.

### Procedimiento regtest (aislado, reversible, sin red real)
```bash
D=$(mktemp -d)
btqd -regtest -datadir="$D" -server=1 -rpcbind=127.0.0.1 -rpcallowip=127.0.0.1 \
     -rpcport=18999 -listen=0 -txindex=1 -fallbackfee=0.0001 -daemon=1
btq-cli -regtest -datadir="$D" -rpcport=18999 createwallet interop
btq-cli -regtest -datadir="$D" -rpcport=18999 -rpcwallet=interop generatetoaddress 1 "$(…getnewaddress)"
# auth por cookie: leer "$D/regtest/.cookie" → user=__cookie__, password=<tras dos puntos>
BTQ_RPC_URL=http://127.0.0.1:18999 BTQ_RPC_USER=__cookie__ BTQ_RPC_PASSWORD=*** BTQ_RPC_WALLET=interop \
  cargo test --test btq_interop_tests --all-features -- --nocapture --test-threads=1
btq-cli -regtest -datadir="$D" -rpcport=18999 stop; rm -rf "$D"
```

**Resultado (regtest, btq-core v0.5.0):** los 4 checks pasaron, incluido el **byte-match del multisig**. El interop reveló y permitió corregir 3 formatos RPC mal asumidos (§3.3).

---

## 6. Workflow PSBT financiado 2-of-3 — VALIDADO en testnet real

Ejecutado end-to-end contra la **testnet real de BTQ** (nodo sincronizado a altura **394119**). Fondos preservados (solo se gastan fees).

### Procedimiento paso a paso
1. **Nodo:** `btqd -testnet -datadir=~/.btq` (config con sección `[test]`; `btq-cli -testnet` lee credenciales automáticamente). Esperar `blocks==headers` y `initialblockdownload=false`.
2. **3 firmantes** (`mineria`, `wallet_diag`, `signerC`): cada uno `getnewdilithiumaddress … p2mr` → `getdilithiumpubkey <p2mr_id>`.
   - ⚠️ Wallets **legacy** fallan ("No ScriptPubKeyMan available for Dilithium"); usar/crear wallets **descriptor** (`createwallet signerC`).
3. **Registrar multisig:** `createdilithiummultisig 2 [pkA,pkB,pkC]` en CADA firmante + funder (mismo orden) → address idéntica, `leaf_script` 3960 B, `signers_available=1` por firmante.
4. **Funding:** funder `settxfee 0.0002` primero (fee-estimation falla tras sync, fallbackfee deshabilitado), luego `sendtoaddress <ms_addr> 0.05`; esperar ≥1 confirmación.
5. **PSBT sin firmar:** coordinador `walletcreatefundedpsbt '[{"txid","vout"}]' '[{dest:amt}]' 0 '{"add_inputs":false,"fee_rate":25}'`. El **change va al wallet coordinador**.
6. **Firmas independientes:** cada firmante `walletprocesspsbt <unsigned> true ALL true false` (`complete=false` hasta m firmas).
7. **Combine + finalize:** `combinepsbt '[signedA,signedB]'` → `finalizepsbt … true` (`complete=true`, extrae hex).
8. **Validar consenso:** `testmempoolaccept '[hex]'` → `allowed=true` (verifica merkle root P2MR, control block, hoja acumuladora, ambas firmas Dilithium, sighash BIP-342).
9. **Broadcast:** `sendrawtransaction` → confirmar.

### Evidencia on-chain
| Campo | Valor |
|-------|-------|
| Multisig address | `tbtq1zfq2xyly009hdsxwskzeam0lg30xjjyq44vfv8a3lnrw80nc69hhsrhjg67` |
| merkle_root | `4814627c8f796ed819d0b0b3ddbfe88bcd291015ab12c3f63f98dc77cf1a2def` |
| Threshold | 2-of-3 |
| Fund txid | `49e22462d19e5277abc5b22d8fdd531c7b5cbdaf8407fac812e0a8805c0e881e` |
| **Spend txid** | `82946c625cb2886c385d6aefbd14e6964dceb302c9d1d9591b46870efa284cdd` |
| testmempoolaccept | `allowed=true` |
| Tamaño tx | 8930 bytes (vsize 665 — witness PQ muy descontado) |
| Confirmaciones | 2 |
| Funder | `testnet-20261117-100124`: 0.2442375 → 0.2341631 BTQ |
| Change | 0.009796 BTQ al coordinador `mineria` |

**Fondos contabilizados:** funder 0.2341631 + change 0.009796 = original 0.2442375 − fees 0.0002784. ✅

---

## 7. Seguridad — Purga de seeds del historial + rotación (PREPARADA)

### Hallazgo
6 archivos `pq_seed.hex` (48 bytes, **seeds reales**) en `wallets/` y `backups/`, trackeados **y publicados en origin** → **comprometidos**. Los tarballs de backup sin cifrar también los contienen. Los `dist/*.tar.gz` son solo binarios release (sin seeds) → se conservan.

### Rotación (hecha)
- Wallet nuevo `wallets/qw-rotated-20261119-182004` con seed fresco de 48 bytes (aleatorio), **gitignored**, generado sin imprimir el secreto.
- `.gitignore` actualizado: `/wallets/`, `/backups/`, `*.hex`, `pq_seed*`, `*.tar.gz.gpg`.

### Purga (preparada, lista para ejecutar)
- **Clon limpio:** `/home/aethel117/.hermes/profiles/hermes-t3-control/cache/scratch/cold_wallet_clean`
  - Historial reescrito (filter-branch): **cero** seeds/wallets/backups; fuente intacta; `.gitignore` añadido; fsck OK. HEAD `86cea94`.
- **Script:** `/home/aethel117/.hermes/profiles/hermes-t3-control/cache/scratch/apply-seed-purge.sh`

**Ejecución (2 pasos, reversible):**
```bash
# Paso 1: aplicar en local (sin push). Verifica HEAD, crea backup, reset, verifica.
/home/aethel117/.hermes/profiles/hermes-t3-control/cache/scratch/apply-seed-purge.sh
# Paso 2: inspeccionar y publicar (pide escribir PURGE):
cd /home/aethel117/cold_wallet && git log --oneline -6
/home/aethel117/.hermes/profiles/hermes-t3-control/cache/scratch/apply-seed-purge.sh --push
```
**Rollback:** `git reset --hard backup/pre-purge-<timestamp>`.
**Limpieza final tras confirmar:** `git branch -D backup/pre-purge-… && git reflog expire --expire=now --all && git gc --prune=now`.

> ⚠️ Los seeds **ya eran públicos** → la purga es limpieza; la mitigación real es usar el wallet rotado. Si esas addresses tenían fondos, barrerlos al wallet nuevo. El force-push reescribe hashes: coordinar con colaboradores.

---

## 8. Referencia técnica consensus-critical (verificada)

### Opcodes Dilithium (`btq-core/src/script/script.h`)
| Opcode | Valor |
|--------|-------|
| `OP_CHECKSIGDILITHIUM` | `0xbb` |
| `OP_CHECKSIGDILITHIUMVERIFY` | `0xbc` |
| `OP_CHECKMULTISIGDILITHIUM` | `0xbd` |
| `OP_CHECKMULTISIGDILITHIUMVERIFY` | `0xbe` |
| `OP_DILITHIUM_PUBKEY` | `0xbf` |

Constantes: `MAX_PUBKEYS_PER_MULTISIG=20`, `MAX_SCRIPT_ELEMENT_SIZE=15000`, `DILITHIUM_SIGOP_COST=50`.

### Tamaños ML-DSA-44 (Dilithium2)
pubkey **1312 B** · sig cruda **2420 B** · sig+sighash **2421 B** · leaf multisig 3 claves **3960 B**.

### P2MR (BIP 360)
Witness **v2**, bech32m. HRP: mainnet `qbtc` / testnet `tbtq` / signet `qtb` / regtest `qcrt`. Address `<hrp>1z…`. scriptPubKey = `OP_2 <32-byte merkle_root>` (`5220…`).

### Sighash
BIP-341/342 TapSighash: epoch `0x00`, spend_type `0x02`, key_version `0`, codesep_pos `0xffffffff`, tapleaf_hash = `TaggedHash("TapLeaf", ver‖compact_size‖script)`. Solo `SIGHASH_ALL=0x01` (el `0x00` lo rechaza consenso para Dilithium).

### Puertos
P2P mainnet `9333` / testnet `19333` · RPC mainnet `8332` / testnet `18332`.

---

## 9. Commits

| Hash | Descripción |
|------|-------------|
| `3a76117` | feat(btq): multisig Dilithium + PSBT + node RPC (Fase 2), monitoreo PQ (Fase 3) |
| `ceab8c7` | test(btq): test de interop en vivo contra nodo btq-core testnet |
| `d6be215` | fix(btq): formatos RPC reales de btq-core v0.5.0 |

*(En el clon limpio los hashes reescritos son `22b62b2`, `e93febf`, `ab14137`, más `86cea94` de `.gitignore`.)*

---

## 10. Comandos de verificación

```bash
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo build --release --bin qwallet-testnet
cargo test --all-features                       # 256 passed / 0 failed
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --all-features
./scripts/verify-key-isolation.sh "$(mktemp -d)"
# Interop (requiere nodo):
./scripts/btq-interop-test.sh
```

---

## 11. Pendiente / próximos pasos

- **Ejecutar la purga + force-push** (§7) — preparado, en manos del usuario.
- **Barrer fondos** de las addresses comprometidas al wallet rotado (si los hay).
- **Fase 2 mainnet real**: el workflow está validado en testnet; para mainnet se requiere nodo mainnet sincronizado + auditoría (el CLI actual restringe `send` a testnet hasta v1.0 post-audit).
- **Monitoreo Fase 3 en vivo**: conectar `monitoring` a RPCs reales (Esplora/Electrum BTC, eth_getBalance/getTransactionCount ETH, getBalance SOL) para reportes automáticos.
- **PSBT con annex / múltiples hojas**: v1 no soporta annex; extender si se necesita.

---

*Documento generado tras la implementación y verificación en vivo. Skill de referencia: `btq-core-integration`.*
