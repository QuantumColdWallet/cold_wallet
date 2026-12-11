# Audit Scope — Quantum Wallet v0.7.0 (BTQ / P2MR / Dilithium)

Paquete de alcance para la auditoría externa de seguridad. Objetivo: validar
que la construcción de scripts, sighash, witness y PSBT para BTQ (fork de
Bitcoin con ML-DSA/Dilithium, BIP-360 P2MR) es correcta en **todos** los
caminos, no solo el camino feliz validado en testnet.

## 1. Contexto

- Nodo de referencia: `btq-ag/btq-core` v0.6.0-testnet (binarios `btqd`/`btq-cli`);
  consenso Dilithium5-only, fresh genesis.
- Wallet: crate Rust `quantum-wallet` v0.7.0, CLI `qwallet-testnet`.
- Estado: P2MR ML-DSA-87 **confirmado en BTQ v0.6.0-testnet** (receive +
  spend; evidencia: `docs/evidence/btq-dilithium5-p2mr-validated.md`). La
  evidencia histórica de multisig 2-of-3 ML-DSA-44 (v0.5.0) se conserva en
  `docs/evidence/btq-p2mr-p2mr-confirmed.md`.
- Mainnet bloqueado en CLI hasta completar esta auditoría.

## 2. Dentro de alcance (consensus-critical)

| Componente | Archivo | Qué verificar |
|------------|---------|---------------|
| Hoja acumuladora m-of-n | `src/btq_multisig.rs` | `OP_0` + n×(`OP_TOALTSTACK <pk> OP_CHECKSIGDILITHIUM OP_FROMALTSTACK OP_ADD`) + `OP_m OP_GREATERTHANOREQUAL`; orden de pubkeys NO sorted; m y orden idénticos entre co-firmantes; límites (MAX_PUBKEYS_PER_MULTISIG=20, MAX_SCRIPT_ELEMENT_SIZE=15000, sigop cost 50) |
| Direcciones P2MR | `src/btq.rs`, `src/address/btq.rs` | witness v2 bech32m; HRP qbtc/tbtq/qtb/qcrt; scriptPubKey `OP_2 <32B merkle_root>`; tagged hash TapLeaf/TapBranch |
| Control block / leaf version | `src/btq.rs` | leaf_version 0xc0, control block 0xc1 (single leaf, sin internal key); paridad |
| Sighash | `src/btq_psbt.rs`, `src/chains/bitcoin.rs` | BIP-341/342 TapSighash, epoch 0x00, spend_type 0x02, key_version 0, codesep_pos 0xffffffff; solo SIGHASH_ALL=0x01 (0x00 rechazado por consensus para Dilithium); annex ausente |
| Witness stack | `src/btq.rs`, `src/tx/btq.rs` | orden reverso `[sig[n-1],…,sig[0], leaf_script, control_block]`; vector vacío para claves no firmantes |
| PSBT BTQ | `src/btq_psbt.rs` | typed fields 0x19 (leaf script), 0x1A (merkle root), 0x1B (partial sig: key=pubkey‖leaf_hash, value=sig‖sighash); `witness_utxo` con amount+scriptPubKey repoblado tras deserializar; combine/finalize |
| Firmas ML-DSA-87 | `src/dilithium.rs` | pubkey 2592 B, sig raw 4627 B, sig+sighash 4628 B; determinismo; verificación |
| HD Dilithium | `src/hd_dilithium.rs` | derivación determinista desde seed; vectores de test |
| Envío P2MR/P2WPKH BTQ | `src/tx/btq.rs` | selección de UTXOs, change, serialización, broadcast |
| Cliente RPC nodo | `src/rpc/btq_node.rs` | formas de respuesta reales de btq-core v0.6.0-testnet (objetos, `leaf_script`, `p2mr_id`) |

## 3. Dentro de alcance (cripto y claves, no consensus)

- `src/shamir.rs` + `src/gf256.rs`: Shamir 4-of-4 sobre GF(256); aritmética
  de campo (Add/Sub = XOR), interpolación, fugas de información con <4 shares.
- `src/hd.rs`: BIP32 (hardened/non-hardened, chain codes, zeroize).
- `src/bip39_migration.rs`: migración BIP39 → seed 48 B (PBKDF2).
- Keystore: argon2id + AES-GCM (parámetros, nonces, zeroize).
- `src/monitoring.rs` + `src/monitoring/live.rs`: lógica de riesgo PQ
  (solo lectura; verificar que nunca expone claves ni firma).

## 4. Fuera de alcance

- Implementación de ML-DSA de RustCrypto (`ml-dsa` crate) y primitivas
  RustCrypto (se asumen correctas; revisar solo su uso).
- Nodo btq-core mismo (auditoría separada del fork).
- Endpoints de terceros (explorers, RPCs públicos).
- UI/UX, Android JNI (stub simulado, fuera de alcance; endurecido en v0.7.0:
  sin `unwrap`, devuelve `null` en error), QKD simulado, features experimentales
  (`tock`, `pbit`, `sidechannel`, `noise`).
- Mainnet (no soportado en v0.7.0).

## 5. Vectores y evidencia existente

- `tests/btq_interop_tests.rs`: interop contra nodo real (env-gated
  `BTQ_RPC_URL/USER/PASSWORD/WALLET`); check crítico: hoja acumuladora
  byte-for-byte igual a `createdilithiummultisig` del nodo.
- Tests multisig (13) y PSBT (7) en la suite de librería.
- `docs/evidence/btq-p2mr-p2mr-confirmed.md`: tx 2-of-3 financiada y
  confirmada en testnet (8930 B, vsize 665).
- Script de interop: `scripts/btq-interop-test.sh` (regtest aislado).
- Suite completa: `cargo test --all-features` (CI verde con `-D warnings`).

## 6. Invariantes a verificar por el auditor

1. La hoja acumuladora acepta exactamente m firmas válidas de las n claves
   registradas, en cualquier combinación, y rechaza m-1.
2. El orden de pubkeys en la hoja es el orden de registro (no sorted);
   cambiar el orden cambia el merkle root y la address.
3. El witness stack invierte el orden de claves (key 0 arriba) y usa
   vectores vacíos para no firmantes.
4. El sighash cubre todos los inputs/outputs (SIGHASH_ALL) con epoch 0x00;
   ningún sighash alternativo es aceptado.
5. El control block single-leaf es exactamente 0xc1 (1 byte, sin internal
   key ni merkle path).
6. PSBT round-trip: serialize → deserialize conserva witness_utxo
   (amount + scriptPubKey) y los typed fields BTQ.
7. Ninguna ruta de código imprime/loggea seeds o claves privadas.

## 7. Entregables esperados de la auditoría

- Reporte con hallazgos por severidad + PoC de cada bug consensus-critical.
- Verificación independiente de vectores (nodo regtest propio).
- Recomendación explícita: apto / no apto para mainnet con límites
  operativos (ver `docs/ROADMAP.md`, Prioridad 2).

## 8. Paquete de diseño (completo)

- `doc-btq/DILITHIUM_PSBT_DESIGN.md`: documento normativo v1 (scripts §2,
  sighash §3, BTQ-PSBT §4, workflows §5, constantes §6, vectores/evidencia
  §7, limitaciones y puntos de auditoría §8, apéndices A/B). Redactado
  2026-11-20 desde el código real; citado por `btq_multisig.rs` y `btq_psbt.rs`.
- Diagrama de flujo PSBT 2-of-3 incluido (§5.1 local, §5.2 nodo RPC).
  Variantes 1-of-N / N-of-N cubiertas por tests; m<N genérico soportado.

## 9. Limitaciones conocidas (declaradas antes de la auditoría)

Esta sección existe para que el auditor no descubra por su cuenta algo que el
equipo ya sabe. Cada punto indica consecuencia, mitigación y si afecta al flujo
BTQ.

### 9.1 Derivación HD no estándar (`src/hd.rs`)

- **Qué es.** `derive_pubkey` no usa secp256k1: hashea la clave privada con
  HMAC-SHA512 y usa 32 B como coordenada X. `fingerprint()` usa
  `SHA256(privkey)[..4]` en vez de `HASH160(pubkey)[..4]`.
- **Consecuencia.** Los tramos no endurecidos (`/0/0` de `m/84'` y `m/44'`)
  derivan claves distintas de BIP32. Las direcciones son válidas y gastables
  con este binario, pero el mismo seed en Sparrow/Electrum/Ledger produce otras
  direcciones: no hay interoperabilidad de recuperación.
- **Alcance del impacto.** No afecta a BTQ P2MR (`BtqDilithiumKeyPair` con
  domain tag propio), ni a multiplicadores, Shamir, PSBT, NFC, QR ni
  monitorización. Solo a BTC/ETH/SOL clásicos derivados por `src/hd.rs`.
- **Mitigación planificada.** `derivation_version` (v0 = actual, v1 = BIP32
  estándar) con migración explícita; las wallets existentes se quedan en v0.
  Se implementará en paralelo a la auditoría, antes de mainnet.
- **Estado.** Documentado, no corregido: cambiarlo hoy dejaría inmovilizados
  los fondos derivados con v0.

### 9.2 Serialización Bitcoin: CompactSize

Resuelto en esta revisión. `src/chains/bitcoin.rs` usaba `len as u8` para los
varints, lo que truncaba scripts o elementos witness de ≥253 B. Ahora todos los
campos de longitud usan `compact_size()`, con dos tests nuevos: serialización
con script de 253 B (prefijo `fd fd 00`) y sighash con output de 253 B. El
opcode de push del witness program (≤40 B) sigue siendo un único byte por
definición de BIP-141/341.

### 9.3 Android JNI

`src/android.rs` es un stub simulado y queda **fuera de alcance**. Aun así se
endureció en esta revisión: los 8 `unwrap()` sobre `JNIEnv` se sustituyeron por
`match`/`let-else` que devuelven `null`, y un seed de menos de 48 B se rechaza
en vez de provocar un panic. Compila con
`cargo check --target aarch64-linux-android --lib` y `-D warnings` sin avisos.
No se ha probado en hardware.

### 9.4 Lints pedantic no aplicados

`clippy::pedantic` no se aplica: 632 avisos, en su mayoría
`uninlined_format_args` (291), `must_use_candidate` (266),
`missing_errors_doc` (180) y `cast_possible_truncation` (126). Aplicarlo
exigiría tocar miles de líneas sin cambiar comportamiento y rompería el gate
`-D warnings` que sí se exige. Política actual:
`cargo clippy --all-targets --all-features -- -D warnings` en verde en cada
cambio.

### 9.5 `unwrap()` con rutas constantes

`src/bip39_migration.rs` usa `derive_path("m/44'/…").unwrap()`: las rutas son
literales y `derive_path` solo falla al parsear el índice. Se mantiene el
`unwrap` por claridad; no hay entrada externa. Cualquier ruta nueva debe usar
`?`.

## 10. Modelo de custodia (decisión vigente)

La pregunta que el auditor hará primero es «¿dónde está la seed?». La respuesta
está aquí y el código la respalda.

### 10.1 Decisión

- **Vigente: modelo D — air-gap manual por archivo.** La GUI prepara el mensaje a
  firmar y verifica la firma; firmar ocurre siempre en otro dispositivo, con
  `qwallet-testnet sign`. El transporte entre ambos es un archivo y copia-pega.
- **Objetivo: modelo B — air-gap con QR** (semana 5, cuando `bc-mur` esté
  integrado). El payload no cambia: solo el transporte (archivo → QR).
- **Descartados.** A (la GUI custodiaría la seed cifrada): contradice «cold
  wallet» y produce un hallazgo High en cualquier auditoría. C (Ledger/Trezor):
  seguro, pero fuera de alcance del proyecto.
- Registrada el 2026-12-11 a partir de la recomendación del plan de GUI. Un
  cambio de modelo obliga a actualizar esta sección antes de tocar el código.

### 10.2 Dónde vive la seed

- **Único almacén:** `pq_seed.hex` (permisos 0600) dentro del directorio de la
  wallet, en el dispositivo que el usuario designe como cold. Formato: 96
  caracteres hex = 48 bytes.
- **SQLite de la GUI** (`cold_wallet.db`, tabla `wallets`): `name`, `path`,
  `created_at`, `network`. No existe columna ni blob para material secreto.
- **La GUI no pide la seed, no la deriva, no la cifra y no la guarda.** La única
  excepción es `import_wallet`: recibe una seed que el usuario ya tenía y la
  reenvía al sidecar **por stdin** (nunca por argv, para que no aparezca en
  `ps`); el sidecar la escribe y la GUI no la persiste. Ese comando es la única
  superficie por la que una seed atraviesa la GUI y desaparecerá cuando el
  import se ejecute en el dispositivo cold.

### 10.3 Flujo de firma (modelo D)

1. GUI → `prepare_signature`: valida mensaje (≤2048 B) y que la wallet esté
   registrada; escribe `intents/pending_signature.json` con
   `{version, message, wallet, created_at}` y muestra el comando exacto a
   ejecutar. El archivo no lleva firma ni seed: es una intención.
2. Usuario, en el cold: `qwallet-testnet sign --btq --wallet '<dir>'
   --message '<msg>'`. El binario lee `pq_seed.hex` local y firma con ML-DSA-87
   (dominio BTQ). Imprime firma (4627 B) y clave pública (2592 B) en hex.
3. Usuario: pega firma y clave pública en la GUI.
4. GUI → `verify_signature`: ejecuta `qwallet-testnet verify`, y si la firma es
   válida guarda `intents/signed_<unixts>.json` con
   `{message, wallet, signature, public_key, verified_at}` (todo público).

### 10.4 Qué garantiza y qué no

**Garantiza**

- La GUI no puede producir una firma por sí sola: no tiene clave ni seed.
- Una firma válida implica posesión de la clave privada BTQ asociada.
- El registro verificado es autocontenido: mensaje + clave + firma + fecha.

**No garantiza**

- Que el mensaje firmado sea el que el usuario leyó: eso se comprueba en el
  paso 2, mirando la salida del comando en el cold. El usuario debe compararla.
- Que la máquina online esté limpia: puede alterar el mensaje al preparar la
  intención. Por eso el paso 2 es el punto de control humano.
- Que `pending_signature.json` sea auténtico: no está firmado (ver 10.7).
- Que el copia-pega del paso 3 no introduzca errores (se detectan: la
  verificación falla).

### 10.5 Evidencia verificable

```bash
# 1. Ningún comando de firma recibe semilla
grep -n "seed" GUI/src-tauri/src/commands/mod.rs   # solo import_wallet y validaciones
# 2. El esquema no tiene material secreto
sqlite3 ~/.local/share/com.quantumcoldwallet.gui/cold_wallet.db ".schema wallets"
# 3. El contrato D funciona de extremo a extremo
qwallet-testnet sign --btq --wallet <dir> --message 'compra:10:puntos'
qwallet-testnet verify --message 'compra:10:puntos' --signature <hex> --public-key <hex>
```

### 10.6 Transición a B (QR)

El mismo `pending_signature.json` será el payload del QR; la respuesta (firma +
clave pública) llegará por QR y alimentará el mismo `verify_signature`. El
backend y el registro en `intents/` no cambian: solo el transporte.

### 10.7 Limitación declarada: la intención no está autenticada (pendiente, semana 6)

`intents/pending_signature.json` es un archivo normal del directorio de datos:
cualquiera con acceso de escritura al filesystem del usuario puede sustituirlo
antes de que el usuario firme. Entonces el usuario firma en el cold el mensaje
malicioso, la GUI verifica contra ese mismo mensaje y la firma valida. La
comprobación «mensaje del formulario == mensaje de la intención» **no** cubre
este caso: solo evita verificar un texto distinto del preparado.

- **Control real hoy:** humano. El paso 2 del flujo muestra el mensaje en el
  dispositivo cold; el usuario debe compararlo con el que pretendía firmar antes
  de autorizar. Es el único punto que un atacante local no puede falsificar.
- **Mitigación planificada (semana 6, junto con QR):** el cold firma
  `intent_hash = SHA256(message ‖ wallet ‖ created_at)` además (o en lugar) del
  mensaje; la GUI recomputa ese hash desde el registro y lo compara con el
  firmado. Si el archivo se manipuló, el hash no coincide y la firma se rechaza.
- **Alcance:** aceptable en testnet mientras el flujo sea manual y el usuario
  compare. **Obligatorio antes de mainnet.**

### 10.8 Permisos del seed en Windows (limitación conocida)

`restrict_permissions` es no-op fuera de Unix. En Windows, `pq_seed.hex` queda
con las ACL heredadas de `%APPDATA%\com.quantumcoldwallet.gui\` (propietario +
Administradores + SYSTEM con acceso completo), no con 0600.

**Impacto.** En Windows, un proceso con privilegios de administrador o SYSTEM
puede leer el seed. En Linux/macOS, solo el propietario.

**Alcance.** No afecta al modelo B (cold wallet física, mainnet), porque en ese
modelo el seed nunca se importa a la GUI. Solo afecta al modelo D en Windows, que
es fase testnet.

**Mitigación futura** (fuera de testnet):

- Windows DPAPI (`CryptProtectData`) para el seed en reposo.
- O forzar el modelo B en Windows (seed solo en el dispositivo cold).

**Verificación para el auditor.** `grep -rn "restrict_permissions" src/` muestra
tres líneas: la definición en `helpers.rs`, con su `#[cfg(unix)]` explícito, y el
único uso en `cmd_init.rs`. No hay otro punto donde se escriban permisos.
