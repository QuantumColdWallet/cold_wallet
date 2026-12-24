# G10PQC2 — diseño de atestación ML-DSA-87 para el horizonte mainnet

Estado: **diseño + implementación inicial** (`src/attest_v2.rs`,
`src/bin/g10_verify_binding_v2.rs`; vector `7e58bb7c…eb05` verificado byte a
byte). Fecha: 24-12-2026. Sustituye a
G10PQC1 conservando el fee mínimo on-chain (payload de 39 B binario o 72 B
ASCII; el mensaje completo y la firma ML-DSA-87 siguen off-chain en el
recibo). El objetivo de v2 es eliminar ambigüedades de G10PQC1: `network` y
`fee_unit` dentro del mensaje firmado, `nonce` como bytes crudos (no hex),
importes `u128` para wei de Ethereum y direcciones en bytes canónicos de cada
cadena en vez de strings (sin depender de mayúsculas EIP-55 ni del HRP de
bech32).

## 1. Decisiones de diseño

1. **Formato binario canónico con longitudes**, no concatenación de texto.
   Cada campo tiene offset, tamaño y endianness fijos (big-endian); las
   cadenas variables llevan longitud `u16` delante. No hay separadores `|`,
   comillas, espacios ni mayúsculas/minúsculas alternativas en el mensaje
   firmado.
2. **`network` y `fee_unit` firmados**: `chain_id`, `network_id` y
   `fee_unit_code` son enteros dentro del mensaje y se validan contra una
   tabla de registro. Un recibo de testnet no puede pasar como mainnet ni un
   `fee_unit` cambiado puede colarse.
3. **`nonce` como bytes crudos**: campo fijo de **32 bytes** (256 bits),
   generado con CSPRNG, único por atestación y nunca reutilizado. En el JSON
   de transporte se muestra como `nonce_hex`, pero el mensaje firmado contiene
   los 32 bytes originales, no su representación hexadecimal.
4. **Importes `u128` big-endian**: 16 bytes para `amount` y `fee`. En G10PQC1
   eran `u64`, insuficiente para wei de Ethereum (1 ETH = 10^18 wei; `u64`
   solo cubre ~18,4 ETH). En JSON se serializan como string decimal para no
   perder precisión en JavaScript.
5. **Direcciones en bytes nativos de la cadena** (autoritativos), no como
   texto:
   - Bitcoin: `scriptPubKey` canónico (p. ej. P2WPKH `00 14 <20 B hash160>`
     = 22 B; P2TR `51 20 <32 B>` = 34 B; P2MR `52 20 <32 B>` = 34 B).
   - Ethereum: 20 bytes de dirección.
   - Solana: 32 bytes de pubkey ed25519.
   Las cadenas `bc1q...`, `0x...`, base58 son solo presentación; si el recibo
   incluye un bloque `display`, el verificador lo recalcula y rechaza
   discrepancias.
6. **Separación de dominios y versiones**: magic `G10PQC2` en el payload y en
   el mensaje, dominio `G10PQC2-attestation-v1` en el digest, y magic
   `G10PQC2` en el mensaje firmado. Un payload o recibo G10PQC1 no es válido
   como G10PQC2 (anti-replay entre versiones).
7. **La verificación no confía en campos derivados**: se elimina
   `ml_dsa87_verified` del camino de confianza (si se incluye como aviso, se
   ignora); `digest_hex`, `message_hex`, `payload_hex`, longitudes y códigos
   se recalculan desde los bytes.

## 2. Mensaje canónico G10PQC2

Todos los enteros son **big-endian**. El mensaje mide 132 B (BTC con dos
scripts P2WPKH de 22 B), 128 B (ETH con dos direcciones de 20 B) o 152 B
(SOL con dos pubkeys de 32 B). `N1`/`N2` son las longitudes de `from`/`to`.
Longitud total = `88 + N1 + N2` bytes.

| Offset | Tamaño | Campo | Valor / regla |
|---:|---:|---|---|
| 0 | 7 | `magic` | ASCII `G10PQC2` = `47 31 30 50 51 43 32` |
| 7 | 1 | `format_version` | `0x01` (única versión v2 aceptada; otra → rechazar) |
| 8 | 1 | `chain_id` | 1=bitcoin, 2=ethereum, 3=solana; otro → rechazar |
| 9 | 2 | `network_id` | `u16` BE; ver registro §3 |
| 11 | 1 | `fee_unit_code` | 0=sat, 1=wei, 2=lamports; debe corresponder a `chain_id` |
| 12 | 16 | `amount` | `u128` BE, unidades base de la cadena (0 permitido: solo atestación) |
| 28 | 16 | `fee` | `u128` BE, unidades base de la cadena |
| 44 | 8 | `timestamp_unix` | `u64` BE, segundos Unix |
| 52 | 2 | `from_len` | `u16` BE = `N1` |
| 54 | `N1` | `from_bytes` | bytes canónicos de la cadena (§1.5); longitud válida por `chain_id` |
| 54+N1 | 2 | `to_len` | `u16` BE = `N2` |
| 56+N1 | `N2` | `to_bytes` | bytes canónicos de la cadena (§1.5) |
| 56+N1+N2 | 32 | `nonce` | 32 bytes crudos (CSPRNG, único; sin hex ni longitud variable) |

Reglas de canonicalización:

- `nonce` es exactamente 32 bytes; no se admite `nonce_len` distinto ni una
  cadena hexadecimal dentro del mensaje firmado.
- `from_bytes`/`to_bytes` deben tener longitud válida para la cadena:
  Bitcoin scriptPubKey estándar de la cartera (mínimo 22 B P2WPKH, 34 B
  P2TR/P2MR; el verificador define la lista exacta de scripts aceptados),
  Ethereum exactamente 20 B, Solana exactamente 32 B.
- No se permiten campos extra, campos ausentes, longitudes no mínimas ni
  otra codificación de los mismos valores (por ejemplo, `amount` con ceros
  extras fuera de los 16 B fijos, o `from` como ASCII en vez de bytes).

## 3. Registro de cadenas, redes y unidades

| `chain_id` | Cadena | `network_id` | Red | `fee_unit_code` |
|---:|---|---:|---|---:|
| 1 | bitcoin | 0 | bitcoin-mainnet | 0 (sat) |
| 1 | bitcoin | 1 | bitcoin-testnet3 | 0 |
| 1 | bitcoin | 2 | bitcoin-testnet4 | 0 |
| 1 | bitcoin | 3 | bitcoin-regtest | 0 |
| 2 | ethereum | 0 | ethereum-mainnet (EVM chain id 1) | 1 (wei) |
| 2 | ethereum | 1 | ethereum-sepolia (EVM chain id 11155111) | 1 |
| 2 | ethereum | 2 | ethereum-holesky (EVM chain id 17000) | 1 |
| 3 | solana | 0 | solana-mainnet-beta | 2 (lamports) |
| 3 | solana | 1 | solana-devnet | 2 |
| 3 | solana | 2 | solana-testnet | 2 |
| 3 | solana | 3 | solana-edgenet (extensión de pruebas) | 2 |

Cualquier combinación no listada (chain desconocida, network desconocida o
`fee_unit_code` que no sea el de la cadena) se rechaza. Para Ethereum, el
verificador comprueba además que el `network_id` corresponda al `chain_id`
EVM de la red (1, 11155111, 17000). No se define `chain_id=4` (BTQ) en v2.0;
si se añade, requiere nueva versión de formato.

## 4. Firma ML-DSA-87

- Algoritmo: ML-DSA-87 puro según FIPS 204, contexto FIPS 204 vacío
  (`ctx = ""`). Tamaños: pk 2 592 B, firma 4 627 B.
- Se firma **exactamente** el mensaje canónico de §2 (sus bytes crudos, no su
  hex ni una serialización JSON).
- El verificador exige longitudes exactas de pk/firma y que dos
  implementaciones independientes coincidan (`ml-dsa 0.1.3` y `fips204 0.5.2`
  o superiores auditadas), igual que en G10PQC1.
- El `magic`/`format_version` dentro del mensaje impide reutilizar una firma
  G10PQC1 como G10PQC2 aunque coincidieran todos los metadatos.

## 5. Digest, payload on-chain y recibo

Dominio de digest (22 bytes ASCII):
`G10PQC2-attestation-v1`. Preimagen con longitudes big-endian:

```text
digest = SHA-256(
    "G10PQC2-attestation-v1"
    || u16_be(len(pk))   || pk          // 0x0A20 || 2592 B
    || u16_be(len(sig))  || sig         // 0x1213 || 4627 B
    || u32_be(len(msg))  || msg         // longitud mensaje §2 || mensaje §2
)
```

Las longitudes hacen imposible mover bytes entre pk, firma y mensaje. El
digest es de 32 B.

Payload on-chain (se mantiene el fee mínimo; mismas longitudes que v1):

- Binario BTC/ETH: `G10PQC2` (7 B) || digest (32 B) = **39 B**.
- ASCII Solana (memo UTF-8): `G10PQC2:<64 hex minúsculas>` = **72 B**.
- Se rechazan mayúsculas en el hex ASCII, longitudes distintas y el tag
  `G10PQC1`. El batch2 BTC sigue cabe en un OP_RETURN estándar de 71 B:
  `G10PQC2` (7) + 2 digests (64) = 71 B; 96 sat/firma.

Recibo JSON v2 (transporte; los bytes mandan):

```json
{
  "schema": "G10PQC2",
  "format_version": 1,
  "chain_id": 1,
  "network_id": 0,
  "fee_unit_code": 0,
  "from_bytes_hex": "0014<20 bytes>",
  "to_bytes_hex": "0014<20 bytes>",
  "amount": "100000",
  "fee": "200",
  "timestamp_unix": 1800000000,
  "nonce_hex": "64 hex de los 32 bytes crudos",
  "message_hex": "bytes canónicos §2 en hex minúsculas",
  "payload_hex": "47313050514332<32 bytes digest>",
  "digest_hex": "64 hex del digest",
  "ml_dsa87_pubkey_hex": "2592 B en hex",
  "ml_dsa87_signature_hex": "4627 B en hex",
  "display": {
    "chain": "bitcoin",
    "network": "bitcoin-mainnet",
    "fee_unit": "sat",
    "from": "bc1q...",
    "to": "bc1q..."
  }
}
```

- `amount`/`fee` en JSON son strings decimales (`u128`); en el mensaje son
  16 B BE.
- `nonce_hex` es solo transporte: el verificador lo decodifica a 32 bytes y
  exige que la reconstrucción canónica con esos bytes sea idéntica a
  `message_hex`.
- `display` es opcional y **no autenticado**; si está presente, el
  verificador deriva la representación de `from_bytes`/`to_bytes`/ids y
  rechaza cualquier discrepancia. No existe campo `ml_dsa87_verified` de
  confianza.

## 6. Algoritmo de verificación (obligatorio)

1. Parsear JSON; exigir `schema == "G10PQC2"` y `format_version == 1`.
   Rechazar cualquier otro esquema (incluido G10PQC1).
2. Validar `chain_id`, `network_id`, `fee_unit_code` contra §3; exigir la
   combinación exacta y el `chain_id` EVM para Ethereum.
3. Decodificar `from_bytes_hex`, `to_bytes_hex`, `nonce_hex`,
   `ml_dsa87_pubkey_hex` y `ml_dsa87_signature_hex`; exigir longitudes
   exactas (nonce 32 B, pk 2 592 B, firma 4 627 B) y bytes de dirección
   válidos para la cadena.
4. Parsear `amount` y `fee` como `u128` decimal; comprobar rango. Reconstruir
   el mensaje canónico §2 con esos valores y los bytes crudos; exigir
   igualdad byte a byte con `hex::decode(message_hex)`. Cualquier diferencia
   (cadena, red, unidad, importe, fee, timestamp, from, to o nonce) → error.
5. Decodificar `payload_hex`; exigir 39 B binario con tag `G10PQC2` o 72 B
   ASCII `G10PQC2:<hex minúsculas>`; extraer el digest. Exigir que
   `digest_hex` coincida con el digest extraído.
6. Recalcular el digest de §5 con pk/firma/mensaje y sus longitudes; exigir
   igualdad con el digest del payload on-chain.
7. Verificar la firma ML-DSA-87 sobre los bytes del mensaje con
   `ml_dsa87_pubkey_hex`; exigir válida en dos implementaciones.
8. Si hay `display`, derivar la representación canónica y comparar; rechazar
   si no coincide. El verificador debe obtener el payload de la cadena
   (datos de la tx minada, no de un RPC no confiable sin comprobar la tx).

## 7. Vector de prueba normativo (serialización)

Vector solo para comprobar la serialización del mensaje y el digest (pk y
firma en ceros **no** son una clave/firma válida; no usar como firma real):

- Campos: `chain_id=1` (bitcoin), `network_id=0` (mainnet),
  `fee_unit_code=0` (sat), `amount=100000`, `fee=200`,
  `timestamp_unix=1800000000`.
- `from_bytes = 0014` + 20 × `11`; `to_bytes = 0014` + 20 × `22`.
- `nonce = 00 01 02 ... 1f` (32 bytes).
- Mensaje canónico (132 B):

```text
473130505143320101000000000000000000000000000000000186a0000000000000000000000000000000c8000000006b49d200001600141111111111111111111111111111111111111111001600142222222222222222222222222222222222222222000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
```

- Con `pk = 2592 × 0x00`, `sig = 4627 × 0x00`, el digest de §5 es:

```text
7e58bb7cb287e6bb9fa686513acd121848ed1285ae952f0f359cb93998a0eb05
```

- Payload binario esperado (39 B):

```text
473130505143327e58bb7cb287e6bb9fa686513acd121848ed1285ae952f0f359cb93998a0eb05
```

La implementación futura debe incluir además vectores reales de
`ml-dsa 0.1.3` y `fips204 0.5.2`, y un test de manipulación de cada campo
como `g10_verify_binding` de v1.

## 8. Compatibilidad y migración

- G10PQC1 sigue siendo verificable con su verificador v1 para las evidencias
  históricas; los emisores nuevos emiten G10PQC2 y los verificadores v2
  rechazan G10PQC1 (tags y dominios distintos).
- Durante la transición puede haber un verificador dual que acepte v1 y v2
  por separado, reportando la versión; nunca reinterpretar un recibo v1 como
  v2.
- El fee on-chain no cambia: 39 B / 72 B; BTC batch2 71 B → 96 sat/firma,
  ETH 14 496 gas con 39 B, SOL 5 000 lamports con memo ASCII de 72 B. El
  mensaje canónico v2 crece solo off-chain (~128–152 B frente a ~80 B de
  texto en v1).
- El campo `network` deja de ser metadato semántico: pasa a estar firmado.
  `fee_unit` también. `nonce` deja de ser hex en el mensaje: son 32 bytes
  crudos. Esto cierra el punto abierto de v11 y la observación de que v2 sin
  nonce en bytes no estaba completo.

## 9. Prerrequisitos mainnet (fuera del formato G10PQC2)

G10PQC2 resuelve la atestación; antes de habilitar mainnet siguen abiertos
los hallazgos de la verificación de código (ronda de revisión):

1. Derivación HD BIP32 real (hoy `derive_pubkey`/`fingerprint`/suma byte a
   byte no son BIP32; rompe interoperabilidad de seed BTC/ETH/SOL).
2. Bloqueo de mainnet en la librería (`dispatch_send`), no solo en el CLI.
3. Política de fees Ethereum con `baseFeePerGas` real y defaults por cadena.
4. Dust check de cambio en Bitcoin y RBF/reemplazo con fee bumping operativo
   (el flujo RBF ya quedó validado en testnet4 con `g10_btc_rbf_replace`).
5. Permisos 0600 desde la creación del seed/keystore.
6. Auditoría externa y ventana de migración 2027; G10PQC2 no sustituye esa
   auditoría ni la revisión de criptografía de la cartera.

## 11. Error codes y estabilidad

`VerificationError` (`src/attest_v2.rs`) tiene 17 variantes con códigos
estables 1..17 (ver tabla completa y mapa de los 21 casos en
`docs/AUDIT_SCOPE.md`). Regla de compatibilidad: los códigos no se
renumeran; cualquier variante nueva se añade con código >= 18. Varios casos
de manipulación pueden compartir código cuando una comprobación anterior los
rechaza; el orden de verificación de §6 es parte del contrato.

## 12. Recibo JSON no autoritativo

El recibo JSON es transporte, no fuente de verdad. `AttestationV2` y
`DisplayV2` usan `#[serde(deny_unknown_fields)]` (rechazan campos extra como
`"verified"`, `"ml_dsa87_verified"` o `"trusted"`) y los campos requeridos
faltantes fallan al deserializar. Aun así, cualquier consumidor debe:
(1) obtener el payload de la cadena y verificarlo, (2) recalcular digest y
(3) verificar la firma ML-DSA-87; nunca confiar en un booleano del JSON.

## 13. Criterios de aceptación para la implementación futura

- [ ] Módulo `attest_v2` con serializador/parser único y rechazo de toda
      forma no canónica.
- [ ] `verify_attestation_v2` aplica §6 en orden y falla cerrado.
- [ ] Bin `g10_verify_binding_v2` con batería de manipulación de
      chain/network/fee_unit/amount/fee/timestamp/from/to/nonce/message/
      payload/digest/pk/sig; todas rechazadas y vector §7 exacto.
- [ ] Verificación dual `ml-dsa 0.1.3` + `fips204 0.5.2` sobre el mensaje
      binario.
- [ ] Tests de vectores reales de firma y de emisión BTC/ETH/SOL en testnet
      con payload G10PQC2 (mismos fees que v1).
- [ ] README de verificación en dos pasos actualizado a v2 y guía para un
      observador externo (recibo JSON + txid → verificar sin el código).
