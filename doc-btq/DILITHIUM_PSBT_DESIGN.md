# DILITHIUM PSBT DESIGN — BTQ P2MR multisig (normativo v1)

**Versión:** 1.1 · **Fecha:** 2026-12-02 · **Estado:** validado en BTQ testnet (ML-DSA-87)
**Audiencia:** auditoría externa de seguridad (ver `AUDIT_SCOPE.md`)
**Implementación de referencia:** crate `quantum-wallet` v0.6.0
(`src/btq.rs`, `src/btq_multisig.rs`, `src/btq_psbt.rs`, `src/dilithium.rs`,
`src/tx/btq.rs`, `src/rpc/btq_node.rs`)
**Nodo de referencia:** `btq-ag/btq-core` v0.6.0-testnet (Dilithium5-only,
fresh genesis 2026-11-24; `btq-multisig/src/multisig.cpp`,
`GetScriptForDilithiumThreshold`; `finalize.cpp` para el witness stack)

**Migración:** v1.1 migra el documento desde ML-DSA-44 (Dilithium2, v0.5.0)
a **ML-DSA-87 (Dilithium5, v0.6.0)** para alinear con BTQ Core v0.6.0-testnet.
La evidencia on-chain histórica de ML-DSA-44 se conserva en §7.2 con nota
explícita; la evidencia on-chain actual de ML-DSA-87 vive en
`docs/evidence/btq-dilithium5-p2mr-validated.md`.

Este documento es la referencia normativa citada por el código:
`btq_multisig.rs` → §2.2 y Apéndice A; `btq_psbt.rs` → §4.
Es un formato de intercambio **off-chain**: no requiere cambios de consenso.
Los valores de consenso (opcodes, epoch, leaf version, control block) sí son
consensus-critical y fueron verificados contra el source de btq-core y contra
transacciones confirmadas en testnet (§7).

---

## 1. Resumen

BTQ (Bitcoin Quantum) es un fork de Bitcoin con firmas post-cuánticas
ML-DSA (Dilithium, FIPS 204). Los outputs Dilithium usan **P2MR** (BIP 360,
witness **v2**, bech32m): el scriptPubKey compromete un merkle root de un
árbol de hojas TapScript cuyas hojas verifican firmas Dilithium.

Este wallet implementa:

1. **Single-key P2MR**: hoja `<pk> OP_CHECKSIGDILITHIUM` (§2.1).
2. **Multisig m-of-n P2MR**: hoja **acumuladora** de producción de btq-core
   (§2.2), NO el `OP_CHECKMULTISIGDILITHIUM` legacy.
3. **BTQ-PSBT v1**: extensión BIP174 con campos tipados `0x19`/`0x1A`/`0x1B`
   para coordinar firmas parciales Dilithium entre co-firmantes (§4).
4. **Sighash BIP-342** (TapScript) con epoch `0x00` (§3).

Niveles ML-DSA soportados por el crate: **ML-DSA-87 (Dilithium5)** en todos
los casos — wallet core PQ key y firmas on-chain de BTQ P2MR. La migración
desde ML-DSA-44 (Dilithium2) se hizo el 2026-12-02 para alinear con el nuevo
consenso de BTQ Core v0.6.0-testnet (Dilithium5-only, fresh genesis).

| Parámetro | ML-DSA-87 (Dilithium5) |
|-----------|------------------------|
| Seed de keygen | 32 B |
| Pubkey codificada | **2 592 B** |
| Firma cruda | **4 627 B** |
| Firma + byte sighash (witness/PSBT) | **4 628 B** |
| Clave privada expandida | 4 896 B |

---

## 2. Scripts P2MR

### 2.1 Hoja single-key

```text
<pushdata(pk, 2592 B)> OP_CHECKSIGDILITHIUM(0xbb)
```

`pushdata` usa la codificación mínima: 2592 > 255 ⇒ `OP_PUSHDATA2 (0x4d)`
+ longitud u16 LE + bytes. Tamaño total de la hoja: **2 596 B**
(1 + 2 + 2592 + 1). Verificado on-chain (§7, tx `722080e5…`).

### 2.2 Hoja acumuladora m-of-n (NORMATIVA — producción btq-core)

```text
OP_0                                        # acc = 0
for k in 0..n (orden de registro, NO sorted):
    OP_TOALTSTACK(0x6b)
    <pushdata(pk[k], 2592 B)>
    OP_CHECKSIGDILITHIUM(0xbb)
    OP_FROMALTSTACK(0x6c)
    OP_ADD(0x93)
OP_m (0x50 + m, m en 1..=16)
OP_GREATERTHANOREQUAL(0xa2)                 # acc >= m
```

Semántica (Apéndice A): cada `OP_CHECKSIGDILITHIUM` consume de la pila
principal el slot de firma correspondiente y la pubkey empujada; el
`OP_TOALTSTACK`/`OP_FROMALTSTACK` preserva el acumulador a través de la
verificación. Cada clave **no firmante** aporta un slot de firma **vacío**
(semántica `OP_CHECKSIGADD` de BIP342). El script acepta si la suma de
verificaciones exitosas ≥ m.

Reglas de política (`BtqMultisigPolicy::new`):

- `1 ≤ m ≤ n`, `m ≤ 16` (codificable como `OP_m`), `n ≤ 20`
  (`MAX_PUBKEYS_PER_MULTISIG` de btq-core).
- Cada pubkey exactamente 2 592 B (ML-DSA-87).
- **El orden de las pubkeys es el orden dado** (no se ordenan). Todos los
  co-firmantes deben registrar el mismo `m` y las mismas pubkeys en el mismo
  orden (`createdilithiummultisig` en cada wallet) para producir la misma
  dirección. Cambiar el orden cambia el merkle root y la dirección
  (test `test_key_order_matters`).
- Tamaño de hoja para n=3: ~7 800 B (3 × (1 + 3 + 2592 + 1 + 1 + 1) + 3).
  Límite de elemento de script de btq-core: `MAX_SCRIPT_ELEMENT_SIZE = 15000`
  (n=20 ≈ 26 363 B excedería el límite para el witness item; ver §8).

### 2.3 Merkle root, dirección y control block

Árbol de **una sola hoja** (v1):

```text
leaf_hash  = TaggedHash("TapLeaf", leaf_version || compact_size(script) || script)
merkle_root = leaf_hash          (árbol de una hoja)
scriptPubKey = OP_2(0x52) 0x20 <merkle_root, 32 B>      # "5220…"
witness program = (version=2, program=merkle_root)
```

- `leaf_version = 0xc0` (TapScript v0 de btq-core).
- **Control block single-leaf = `0xc1`** = `(0xc0 & 0xfe) | 0x01`
  (leaf version con bit de paridad 1, **sin internal key**, sin merkle path).
  Un solo byte. Verificado on-chain.
- Dirección: bech32m, witness v2 (`Fe32::Z`), HRP:

| Red | HRP | Ejemplo |
|-----|-----|---------|
| mainnet | `qbtc` | `qbtc1z…` |
| testnet | `tbtq` | `tbtq1z…` |
| signet | `qtb` | `qtb1z…` |
| regtest | `qcrt` | `qcrt1z…` |

- `TaggedHash(tag, data) = SHA256(SHA256(tag) || SHA256(tag) || data)` (BIP340).
- Legacy Base58 (P2DPK/P2DPKH, prefijos `0x19`/`0x1E`): **obsoleto desde
  btq-core v0.4.2** (migración P2MR-only, issue #33). `sendtoaddress` a
  destino legacy → error `-5`; non-standard en relay. El código lo mantiene
  `#[deprecated]` solo por compatibilidad histórica.

---

## 3. Sighash BIP-342 (TapScript) para P2MR

`BtqTransaction::sighash(input_index, leaf_script, sighash_type)`:

```text
preimage =
  epoch          (1)   = 0x00        ← P2MR_SIGHASH_EPOCH (consenso)
  hash_type      (1)   = 0x01        ← SIGHASH_ALL (único aceptado)
  nVersion       (4 LE)
  nLockTime      (4 LE)
  sha_prevouts   (32)  = SHA256(∀ inputs: txid LE(32) || vout LE(4))
  sha_amounts    (32)  = SHA256(∀ inputs: amount LE(8))
  sha_scriptpubkeys(32)= SHA256(∀ inputs: compact_size(spk) || spk)
  sha_sequences  (32)  = SHA256(∀ inputs: sequence LE(4))
  sha_outputs    (32)  = SHA256(∀ outputs: value LE(8) || compact_size(spk) || spk)
  spend_type     (1)   = 0x02        ← ext_flag=1 (script path), annex=0
  input_index    (4 LE)
  tapleaf_hash   (32)  = TaggedHash("TapLeaf", 0xc0 || compact_size(leaf) || leaf)
  key_version    (1)   = 0x00
  codesep_pos    (4 LE)= 0xffffffff  (sin OP_CODESEPARATOR ejecutado)

sighash = TaggedHash("TapSighash", preimage)
```

Hechos consensus-critical (verificados contra btq-core y testnet):

1. **Epoch `0x00`**. Usar `0x02` produce firmas que la red rechaza con
   `NULLFAIL` — aunque un nodo local con la clave importada pueda aceptarlas
   usando su propio sighash. Este fue un bug real corregido en Fase 2.
2. **Solo `SIGHASH_ALL = 0x01`**. `0x00` (default implícito) es rechazado por
   consenso para Dilithium; `0x02`/`0x03`/`0x8x` no soportados en v1 y
   rechazados fail-closed en PSBT y witness.
3. **Sin annex** (`spend_type = 0x02`). Annex (`0x50`) fuera de alcance v1.
4. `sha_amounts` y `sha_scriptpubkeys` requieren **amount y scriptPubKey de
   cada input**. En BIP174 estos datos viajan en `witness_utxo`, NO en el
   unsigned tx: tras deserializar un PSBT hay que repoblarlos (§4.4) o el
   sighash queda incorrecto.
5. El `tapleaf_hash` usa siempre `leaf_version = 0xc0` (constante); v1 no
   soporta otras versiones de hoja.
6. Defaults de transacción: `nVersion = 2`, `nLockTime = 0`,
   `sequence = 0xffffffff` por input.
7. `txid = SHA256(SHA256(serialize_without_witness))` (display order invertido
   respecto al wire LE).

---

## 4. BTQ-PSBT v1 (extensión BIP174)

### 4.1 Estructura general

```text
magic "psbt\xff" (5 B)
global map:
    0x00 (PSBT_GLOBAL_UNSIGNED_TX) → tx sin witness (BIP141 style, sin marker/flag)
    0x00 (separador)
input maps (uno por input):
    0x01 (PSBT_IN_WITNESS_UTXO)            → amount LE(8) || compact_size(spk) || spk
    0x19 (PSBT_IN_P2MR_LEAF_SCRIPT)        key = control_block
                                           value = leaf_script || leaf_version(1)
    0x1A (PSBT_IN_P2MR_MERKLE_ROOT)        key vacío → uint256 (32 B)
    0x1B (PSBT_IN_P2MR_DILITHIUM_SCRIPT_SIG)
                                           key = pubkey(2592) || leaf_hash(32)
                                           value = sig(4627) || sighash_type(1)
    0x00 (separador)
output maps: vacíos en v1 (un 0x00 por output)
```

Codificación kv BIP174: `compact_size(keylen) || key || compact_size(valuelen) || value`.
`compact_size` = varint Bitcoin (0xfd/0xfe/0xff prefijos LE).

### 4.2 Campos tipados (única codificación normativa v1)

| Type | Nombre | Key | Value |
|------|--------|-----|-------|
| `0x19` | `PSBT_IN_P2MR_LEAF_SCRIPT` | `control_block` (1 B = `0xc1` en v1) | `leaf_script \|\| leaf_version` |
| `0x1A` | `PSBT_IN_P2MR_MERKLE_ROOT` | *(vacío)* | `uint256` |
| `0x1B` | `PSBT_IN_P2MR_DILITHIUM_SCRIPT_SIG` | `pubkey(2592) \|\| leaf_hash(32)` (key total 2625 B + type) | `sig(4627) \|\| sighash(1)` = 4628 B |

Notas:

- El `leaf_version` viaja como **último byte del value** de `0x19` (no en el
  key). El parser lo extrae de ahí; el default al crear inputs es `0xc0`.
- `leaf_hash` del key de `0x1B` = `TaggedHash("TapLeaf", leaf_version ||
  compact_size(leaf_script) || leaf_script)` — el mismo que `merkle_root`
  en árbol de una hoja.
- Una firma parcial por pubkey firmante; el número de campos `0x1B` por
  input es el número de co-firmantes que ya firmaron (≤ n).

### 4.3 Reglas fail-closed (parser y merge)

`BtqPsbt::deserialize` rechaza:

| Condición | Error |
|-----------|-------|
| Magic ≠ `psbt\xff` | `INVALID_PSBT: bad magic` |
| Falta `PSBT_GLOBAL_UNSIGNED_TX` o key no vacía | `INVALID_PSBT` |
| `0x19` sin control block en key o value vacío | `INVALID_PSBT` |
| Dos hojas con distinto control block en un input | `PSBT_P2MR_METADATA_MISMATCH: multiple leaves` (v1: una hoja por input) |
| `0x1A` key no vacía o value ≠ 32 B | `INVALID_PSBT` |
| `0x1B` key ≠ 2625 B (type+2592+32) | `PSBT_DILITHIUM_SIG_INVALID: bad sig key length` |
| `0x1B` value ≠ 4628 B | `PSBT_DILITHIUM_SIG_INVALID` |
| sighash byte ≠ `0x01` | `PSBT_DILITHIUM_SIGHASH_UNSUPPORTED: 0x…` |
| Duplicate `(pubkey, leaf_hash)` con firma distinta | `PSBT_DILITHIUM_SIG_INVALID: conflicting sigs` |
| Duplicate `(pubkey, leaf_hash)` idéntico | `INVALID_PSBT: duplicate partial sig key` |
| Output scriptPubKey no segwit | `not a segwit scriptPubKey` (limitación v1, §8) |

`BtqPsbt::merge`:

- txid distinto → rechazo; input count distinto → rechazo.
- Metadatos (`leaf_script`, `merkle_root`, `witness_utxo`) se copian solo si
  faltan en el destino (no se sobrescriben).
- Firmas: unión **idempotente** por pubkey — misma firma exacta no duplica;
  misma pubkey con firma distinta → `PSBT_DILITHIUM_SIG_INVALID: conflicting sig`.
- Asimetría deliberada: el parser rechaza duplicados idénticos dentro de un
  mismo PSBT (stream malformado), mientras merge los tolera (re-envío inocuo).

### 4.4 Round-trip y repoblado de witness_utxo

El unsigned tx de BIP174 no lleva amount ni scriptPubKey de los inputs. Tras
parsear, `deserialize` **repuebla** `inputs[i].amount` y
`inputs[i].script_pubkey` desde `witness_utxo` — sin esto, el sighash BIP-342
tras un round-trip sería incorrecto (sha_amounts/sha_scriptpubkeys vacíos).
Este es el bug clásico de PSBT segwit; está cubierto por
`test_serialize_deserialize_roundtrip` + workflow firmado tras round-trip.

### 4.5 Verify y finalize

- `verify_input(i, policy)`: por cada firma parcial →
  `verify_partial_sig`: pubkey ∈ política, longitud 4628, sighash `0x01`,
  y verificación criptográfica ML-DSA-87 contra el sighash recomputado
  (`btq_verify_raw` reconstruye la `VerifyingKey` desde los 2592 B).
- `finalize_input(i, policy)`:
  1. Si el PSBT trae `leaf_script`, debe ser **byte-idéntico** al
     `policy.leaf_script()` (si no, `PSBT_P2MR_METADATA_MISMATCH`).
  2. `finalize_witness`: verifica cada parcial (fail-closed), deduplica por
     pubkey (duplicado → error), exige ≥ m firmas válidas de claves distintas.
  3. Ensambla el witness (§5.1).

### 4.6 Witness stack (NORMATIVO — `finalize.cpp` de btq-core)

```text
[sig[n-1], …, sig[1], sig[0], leaf_script, control_block]
```

- `sig[k]` = 4 628 B si la clave k firmó; **vector vacío** si no.
- Orden **reverso** de claves: la clave 0 se procesa primero en el script ⇒
  su slot debe quedar **arriba** de la pila ⇒ se empuja al final de los slots.
- Ejemplo 2-of-3 firmando A (key 0) y B (key 1), C (key 2) no firma:

```text
stack[0] = []            (key 2, vacío)
stack[1] = sig_B (4628)  (key 1)
stack[2] = sig_A (4628)  (key 0)
stack[3] = leaf_script (~7800)
stack[4] = [0xc1]
```

- Single-key: `[sig(4628), leaf_script(2596), 0xc1]` (3 items).

---

## 5. Workflow end-to-end

### 5.1 Flujo local (Rust, `BtqPsbt`)

```text
coordinador                         firmante A              firmante B
-----------                         ----------              ----------
BtqPsbt::new(unsigned_tx)
 + witness_utxo (amount, spk)
 + leaf_script / leaf_version
 + control_block / merkle_root
        │  serialize() ────────────► deserialize()          deserialize()
        │                            sign_input(tx,i,policy,kpA)
        │                            push partial_sig        sign_input(...kpB)
        │  ◄──────── serialize() ──┘                         │
        │  ◄──────────────────────── serialize() ────────────┘
deserialize + merge(A) + merge(B)
verify_input(i, policy)            [cada firma: ML-DSA-87 verify]
finalize_input(i, policy)          [≥ m válidas → witness §4.6]
unsigned_tx.inputs[i].witness = witness
serialize() → testmempoolaccept → sendrawtransaction
```

`sign_input` rechaza claves fuera de la política; cada firmante firma
**independientemente** su copia (no hay estado compartido). El sighash es
idéntico para todos porque cubre la tx completa + la misma hoja.

### 5.2 Flujo con nodo btq-core (RPC, validado en testnet)

Formas de respuesta reales de v0.5.0 (no asumir strings donde hay objetos):

| RPC | Respuesta |
|-----|-----------|
| `getnewdilithiumaddress (label "p2mr")` | objeto `{address, p2mr_id, scriptPubKey, merkle_root}` |
| `createdilithiummultisig n ["pkhex",…] (label)` | `{address, p2mr_id, scriptPubKey, merkle_root, leaf_script, signers_available}` — la hoja es **`leaf_script`**, NO `redeemScript` |
| `getdilithiumpubkey "p2mr_id"` | toma **p2mr_id** (no address); `{address, pubkeys:[{pubkey,…}]}` en orden de hoja |

Pasos (2-of-3, ejecutado y confirmado en testnet):

1. 3 wallets **descriptor** (legacy falla: "No ScriptPubKeyMan available for
   Dilithium") → `getnewdilithiumaddress` → `getdilithiumpubkey`.
2. `createdilithiummultisig 2 [pkA,pkB,pkC]` en CADA firmante + funder,
   mismo orden → address idéntica; `signers_available=1` por firmante.
3. Funder: `settxfee 0.0002` (fee estimation falla tras sync; fallbackfee
   deshabilitado) → `sendtoaddress <ms_addr> 0.05` → ≥1 conf.
4. Coordinador: `walletcreatefundedpsbt '[{"txid","vout"}]' '[{dest:amt}]' 0
   '{"add_inputs":false,"fee_rate":25}'`. **El change va al wallet coordinador.**
5. Cada firmante: `walletprocesspsbt <unsigned> true ALL true false`
   (complete=false hasta m firmas).
6. `combinepsbt '[signedA,signedB]'` → `finalizepsbt … true` (extrae hex).
7. `testmempoolaccept '[hex]'` → `allowed=true` (el nodo verifica root P2MR,
   control block, hoja acumuladora, ambas firmas Dilithium y sighash BIP-342)
   → `sendrawtransaction`.

### 5.3 Derivación de claves BTQ (single-key P2MR del wallet)

```text
seed32 = HMAC-SHA512(key = "QuantumWallet BTQ ML-DSA-87 keygen",
                     data = master_seed[48])[0..32]
signing_key = ML-DSA-87.SigningKey.from_seed(seed32)     # RustCrypto ml-dsa 0.1.1
pubkey = signing_key.verifying_key().to_bytes()          # 2592 B
```

Determinista; `seed32` se zeroiza tras el keygen. La verificación
(`btq_verify_raw`) reconstruye la `VerifyingKey` desde bytes — no requiere
clave privada. (El aislamiento por red de claves *clásicas* es Fase 1.1,
fuera de este documento.)

---

## 6. Constantes de consenso (tabla de referencia)

| Constante | Valor | Fuente |
|-----------|-------|--------|
| `OP_CHECKSIGDILITHIUM` | `0xbb` | btq-core `src/script/script.h` |
| `OP_CHECKSIGDILITHIUMVERIFY` | `0xbc` | idem |
| `OP_CHECKMULTISIGDILITHIUM` | `0xbd` (legacy, NO usado en producción) | idem |
| `OP_CHECKMULTISIGDILITHIUMVERIFY` | `0xbe` | idem |
| `OP_DILITHIUM_PUBKEY` | `0xbf` | idem |
| `OP_TOALTSTACK` / `OP_FROMALTSTACK` | `0x6b` / `0x6c` | BIP342 semantics |
| `OP_ADD` / `OP_GREATERTHANOREQUAL` | `0x93` / `0xa2` | idem |
| `MAX_PUBKEYS_PER_MULTISIG` | 20 | btq-core |
| `MAX_SCRIPT_ELEMENT_SIZE` | 15 000 | btq-core |
| `DILITHIUM_SIGOP_COST` | 50 | btq-core |
| `LEAF_VERSION` | `0xc0` | btq-core |
| `CONTROL_BLOCK` (single leaf) | `0xc1` | `(0xc0 & 0xfe) \| 1` |
| `P2MR_SIGHASH_EPOCH` | `0x00` | consenso (0x02 → NULLFAIL) |
| `P2MR_SPEND_TYPE` | `0x02` | script path, sin annex |
| `SIGHASH_ALL` | `0x01` (único aceptado) | consenso Dilithium |
| witness version P2MR | 2 | BIP 360 |
| `BTQ_WITNESS_SCALE_FACTOR` | 32 (declarado) | btq-core (descuento witness PQ) |
| Puertos P2P | mainnet 9333 / testnet 19333 | btq-core |
| Puertos RPC | mainnet 8332 / testnet 18332 | btq-core |

---

## 7. Vectores de test y evidencia on-chain

### 7.1 Tests en el crate (todos verdes en v0.5.0)

`btq_multisig.rs` (13): validación de política (m=0, m>n, pubkey tamaño),
estructura de hoja (OP_0 inicial, OP_m+OP_GREATERTHANOREQUAL final, ~3960 B
para n=3), determinismo, orden de claves cambia root, bech32m roundtrip
(`tbtq1z…`), control block `[0xc1]`, sign+verify parcial, clave no autorizada
rechazada, layout witness 2-of-3 (5 items, slot vacío key 2), firmas
insuficientes, firma corrompida, sighash `0x02` rechazado, 3-of-3 completo.

`btq_psbt.rs` (7): roundtrip serialize/deserialize (txid + metadatos),
workflow sign→merge→finalize con round-trip por bytes, merge idempotente,
merge conflictivo rechazado, magic inválida rechazada, finalize con firmas
insuficientes, verify_input.

`btq.rs` (3): constantes, sighash determinista, witness single-key
(4628 / 2596 / `0xc1`).

Interop: `tests/btq_interop_tests.rs` (env-gated `BTQ_RPC_*`) — check crítico:
la hoja acumuladora local debe ser **byte-for-byte igual** al `leaf_script`
de `createdilithiummultisig` del nodo real. Script: `scripts/btq-interop-test.sh`
(regtest aislado, reversible).

### 7.2 Evidencia on-chain — ML-DSA-87 (v0.6.0-testnet, actual)

| Tx | Tipo | Datos |
|----|------|-------|
| `721ca1f8979ab1467633fe223e14646888e884fe9c75734b9b87971026ca9b8b` | P2MR single-key receive | 7 329 B / 547 vB, Dilithium 5, witness 3 items, confirmada |
| `3a2a5f396c8aa42eee6ebaabde47a80a8895d2b747f5b01ef548815d330f0354` | P2MR→P2MR + change single-key spend | 7 372 B / 590 vB, Dilithium 5, witness 3 items, fee 0.00001 BTQ, confirmada |

Detalle completo: docs/evidence/btq-dilithium5-p2mr-validated.md

### 7.3 Evidencia on-chain — ML-DSA-44 (v0.5.0-testnet, histórica)

> ⚠️ **Historical evidence (pre-migration).** The txs below were created
> with the original ML-DSA-44 (Dilithium2) implementation and are preserved
> as-is for audit continuity. See `docs/evidence/btq-dilithium5-p2mr-validated.md`
> for the current ML-DSA-87 (Dilithium5) evidence.

| Tx | Tipo | Datos |
|----|------|-------|
| `722080e50e3a7e8e92cd0d82d5ddcbb1a0a9c454ba24889205f4447021e8229d` | P2MR→P2MR single-key | 3885 B, weight 5940, 1 input (witness 3 items), 2 outputs v2, fee 1000 sat, epoch 0x00, leaf 0xc0, cb 0xc1. Confirmada (157 confs al verificar). |
| `82946c625cb2886c385d6aefbd14e6964dceb302c9d1d9591b46870efa284cdd` | **Spend multisig 2-of-3** (PSBT workflow nodo) | address `tbtq1zfq2xyly009hdsxwskzeam0lg30xjjyq44vfv8a3lnrw80nc69hhsrhjg67`, root `4814627c8f796ed819d0b0b3ddbfe88bcd291015ab12c3f63f98dc77cf1a2def`, fund tx `49e22462…`, 8930 B / **vsize 665**, `testmempoolaccept allowed=true`, confirmada. Fondos contabilizados: funder 0.2341631 + change 0.009796 = 0.2442375 − fees 0.0002784. |
| `e6f516342f2ba47941c3ba52b722eff0bbddcce673c3ae895e68a220901603e9` | Sweep P2MR single-key (cliente Rust `tx/btq.rs`, broadcast explorer) | 3842 B, sig 2421 / leaf 1316 / cb 0xc1, 500 sat al wallet rotado, confirmada (339 confs al cierre). **Pre-migration ML-DSA-44** |

Detalle completo del workflow 2-of-3: `docs/FASES_IMPLEMENTADAS.md` §6.
Evidencia single-key: `docs/evidence/btq-p2mr-p2mr-confirmed.md`.

**Cualquier cambio a las constantes de §6 debe re-validarse contra testnet.**

---

## 8. Limitaciones v1 y notas para el auditor

Limitaciones deliberadas (documentadas, no bugs ocultos):

1. **Una sola hoja TapTree por input** (`PSBT_P2MR_METADATA_MISMATCH` si
   llegan dos control blocks distintos). Sin múltiples hojas, sin annex.
2. `m ≤ 16` (OP_m), `n ≤ 20`. Ojo: con n grande la hoja acumuladora
   (1319·n + 3 B) puede exceder `MAX_SCRIPT_ELEMENT_SIZE = 15000` como
   witness item (n ≥ 12). El validador de política no comprueba este límite
   de tamaño de hoja — **punto de auditoría**: verificar el comportamiento
   del nodo con n cercano al límite y añadir cota si procede.
3. `parse_unsigned_tx` solo acepta outputs **segwit** (`OP_v <len> <program>`);
   outputs legacy (P2PKH/P2SH) en la tx sin firmar → error. TXs mixtas no
   soportadas en v1.
4. Campos desconocidos (global/input/output) se **ignoran y descartan** al
   parsear (BIP174 recomienda preservarlos); los output maps se consumen y
   descartan. Round-trip con PSBTs de terceros que usen campos extra puede
   perder información — acceptable en v1 porque el flujo es cerrado entre
   wallets BTQ, pero **punto de auditoría** si se integra con herramientas
   BIP174 genéricas.
5. El `leaf_hash` del key de `0x1B` se parsea pero **no se valida contra la
   hoja en deserialize** (se descarta tras extraer la pubkey); la
   consistencia se garantiza en finalize por (a) comparación byte-idéntica
   leaf_script vs política y (b) verificación criptográfica de cada firma
   contra el sighash recomputado con la hoja de la política. Una firma
   válida con leaf_hash erróneo en el key sobreviviría al parseo —
   **punto de auditoría**: validar consistencia de metadatos en parseo
   (defecto de robustez, no de consenso: el witness final usa la hoja de la
   política).
6. El sighash usa `LEAF_VERSION` constante (`0xc0`) aunque el input traiga
   otro `leaf_version` — coherente con v1 single-version, pero verificar que
   finalize rechaza hojas con versión ≠ 0xc0 (hoy la comparación byte-idéntica
   contra la política lo cubre indirectamente).
7. Fee estimation delegada al nodo/explorer; el cliente Rust usa amount+fee
   explícitos (sin estimación). Change single-key vuelve al address origen.
8. Mainnet bloqueado en el CLI hasta auditoría + nodo mainnet (v0.5.0 es
   testnet-only por diseño).

Invariantes que el auditor debe verificar (lista completa en `AUDIT_SCOPE.md` §6):
aceptación exacta de m firmas en cualquier combinación; orden no sorted;
witness reverso con slots vacíos; sighash SIGHASH_ALL epoch 0x00; control
block `0xc1`; round-trip PSBT con witness_utxo; ninguna ruta imprime secretos.

---

## Apéndice A — Semántica de la hoja acumuladora (traza de pila)

Para n=3, m=2, firman keys 0 y 1 (slots: sigA, sigB, vacío). Pila inicial
(del witness, bottom→top tras los pushes del script): los slots se empujan
en orden reverso, así que al ejecutar el script la pila principal tiene
`[sigA, sigB, empty]` con sigA arriba (key 0 se procesa primero).

```text
OP_0                    acc=0                          altstack: []
OP_TOALTSTACK           acc→alt                        pila: [sigA,sigB,empty] alt:[0]
<pk0> OP_CHECKSIGDILITHIUM  consume sigA+pk0 → 1       pila: [sigB,empty,1]
OP_FROMALTSTACK         recupera acc                   pila: [sigB,empty,1,0]
OP_ADD                  1+0=1                          pila: [sigB,empty,1]
OP_TOALTSTACK           acc→alt                        alt:[1]
<pk1> OP_CHECKSIGDILITHIUM  consume sigB+pk1 → 1       pila: [empty,1,1]
OP_FROMALTSTACK OP_ADD  1+1=2                          pila: [empty,2]
OP_TOALTSTACK           acc→alt                        alt:[2]
<pk2> OP_CHECKSIGDILITHIUM  consume empty+pk2 → 0      pila: [2,0]
OP_FROMALTSTACK OP_ADD  2+0=2                          pila: [2]
OP_2 OP_GREATERTHANOREQUAL  2>=2 → true                ✓
```

(El orden exacto de operandos de `OP_CHECKSIGDILITHIUM` y el manejo del
acumulador siguen `GetScriptForDilithiumThreshold` de btq-core; la traza
ilustra la semántica BIP342-style. La prueba normativa es el byte-match
contra el nodo + `testmempoolaccept`/confirmación on-chain, §7.)

## Apéndice B — Tamaños de referencia

### B.1 ML-DSA-87 (Dilithium5) — actual, v0.6.0

| Elemento | Bytes |
|----------|-------|
| Pubkey ML-DSA-87 | 2 592 |
| Firma parcial (value 0x1B) | 4 628 |
| Key 0x1B (type+pubkey+leaf_hash) | 2 625 |
| Hoja acumuladora n=3 | ~7 800 |
| Hoja single-key | 2 596 |
| Control block | 1 (`0xc1`) |
| Witness multisig 2-of-3 (2 firmas + 1 vacío + hoja + cb) | ~17 069 |
| Witness single-key |~7 226 |
| PSBT sin firmar 1 input (unsigned tx + witness_utxo + 0x19 + 0x1A) | ~8 000 |
| PSBT con 2 firmas parciales (+2 × ~5 259 B de kv 0x1B) | ~18 500 |

(Los tamaños de PSBT son orientativos; los on-chain son medidos.)

### B.2 Txs on-chain confirmadas — ML-DSA-87 (v0.6.0-testnet)

Ver §7.2: `721ca1f8…` (receive 7 329 B / 547 vB) y `3a2a5f39…` (spend 7 372 B / 590 vB).

### B.3 Txs históricas — ML-DSA-44 (v0.5.0-testnet, pre-migration)

Ver §7.3. Los tamaños abajo corresponden a ML-DSA-44 (antes de la migración).
