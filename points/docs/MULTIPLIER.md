# Multiplicadores de puntos — especificación normativa

Versión: programa de puntos v0.1.0 (sidecar de la cartera, sin cambios en ella).

## 1. Tiers

| Tier | Precio | Base units (6 dec) | TTL |
|------|--------|--------------------|-----|
| x3  | 3 USDC  | 3 000 000  | 604 800 s (7 d)   |
| x5  | 5 USDC  | 5 000 000  | 1 296 000 s (15 d)|
| x10 | 10 USDC | 10 000 000 | 2 592 000 s (30 d)|
| x20 | 20 USDC | 20 000 000 | 2 592 000 s (30 d)|

`Config.validate()` exige TTL > 0 y precios monótonos (x3 ≤ x5 ≤ x10 ≤ x20).
Cualquier otro multiplicador es `InvalidMultiplier`.

## 2. Reglas de compra

`plan_purchase(existing, table, req, now)` — misma función que ejecuta el
programa on-chain.

1. **No acumulable**: el multiplicador se reemplaza, nunca se suma.
2. **No degradación vigente**: si `multiplier > 0 && now < expires_at` y el
   actual es mayor que el pedido → `CannotDowngrade`.
3. **TTL justo**: si está vigente, `expires_at = old_expires_at + nuevo_ttl`;
   si expiró o no existía, `expires_at = now + nuevo_ttl`.
4. **Antirreplay**: si `last_challenge_hex == challenge_hex` →
   `ChallengeAlreadyUsed` (además del challenge single-use del backend).

| Caso | Resultado | `expires_at` |
|------|-----------|--------------|
| sin registro, x3 | x3, 3 USDC | now + 7 d |
| x10 vigente, x10 | x10 | anterior + 30 d (no se pierden días) |
| x10 vigente, x20 | x20 | anterior + 30 d |
| x20 vigente, x10 | `CannotDowngrade` | — |
| x20 expirado, x3 | x3 | now + 7 d |
| x3 expirado, x3 | x3 | now + 7 d (no acumula) |

El borde es exclusivo: con `now == expires_at` el multiplicador ya expiró.

## 3. Modelo de puntos

- Cada transacción acreditada suma `points` (parámetro firmado por el backend)
  a `PointCounter.points` y +1 a `tx_count`.
- **Límite diario**: máximo 10 acreditaciones por dirección BTQ y día UTC.
  `day_index(now) = now.div_euclid(86_400)`; al cambiar el día el contador
  diario se resetea (determinista, sin depender del reloj local).
- **Valor efectivo**: `effective_points = points × multiplier` mientras
  `now < expires_at`; si expiró, `points`.
- Consecuencia asumida: el multiplicador revaloriza *todos* los puntos base,
  incluidos los ganados antes de comprarlo. Si se prefiere acreditar
  `base × mult` por transacción, hace falta un campo `effective_points` en
  `PointCounter` (cambio de layout antes del deploy).

## 4. Layouts de cuenta (contrato público)

`MultiplierRecord` — 126 B + 8 de discriminador = **134 B** reservados:

```
0..8     sha256("account:MultiplierRecord")[..8]
8..12    len(btq_address) u32 LE
12..     btq_address UTF-8 (máx. 64 B; el runtime rellena con ceros)
+0       multiplier  u8
+1..+9   purchased_at i64 LE
+9..+17  expires_at   i64 LE
+17..+25 amount_paid  u64 LE
+25..+57 last_challenge_hex [u8; 32]
+57      bump u8
```

`Config` — **193 B**: `admin(32) backend_signer(32) usdc_mint(32)
treasury_usdc_ata(32)` + 4 × `(price u64, ttl i64)` + `bump(1)`.

`PointCounter` — **158 B**: `authority(32) btq_address(4+64) points(8)
tx_count(8) last_reset_day(8) daily_tx_count(1) last_ip_commitment(32) bump(1)`.

PDAs: `["config"]`, `["points", sha256(btq_address)]`,
`["multiplier", sha256(btq_address)]`, `["treasury_authority"]`.

Una semilla de PDA no puede exceder 32 B y una dirección P2MR ocupa ~58 B, así
que la dirección **nunca** se usa cruda como seed: se usa su `sha256`, que el
cliente pasa como argumento y el programa recalcula y compara
(`AddressHashMismatch` si no coincide).

`points_core::record` implementa encode/decode de estos bytes y los tests fijan
los offsets; el programa declara `const _: () = assert!(…)` contra esos tamaños.

## 5. Instrucciones

| Instrucción | Argumentos (Borsh) |
|---|---|
| `initialize_config` | `backend_signer[32], usdc_mint, treasury_usdc_ata, price_x3, ttl_x3, price_x5, ttl_x5, price_x10, ttl_x10, price_x20, ttl_x20` |
| `update_prices` | los 8 de tiers |
| `update_backend_signer` | `new_signer[32]` |
| `init_counter` | `btq_address: String, btq_hash: [u8; 32]` |
| `increment_points` | `points u64, ip_commitment[32], nonce u64` |
| `purchase_multiplier` | `btq_address, btq_hash[32], multiplier u8, challenge_hex[32], nonce u64` |
| `withdraw_treasury` | `amount u64` |

Discriminador: `sha256("global:<ix>")[..8]`. `points_core::ix` construye el
`data` completo sin `solana-sdk`.

## 6. Autenticación (Opción B)

Flujo completo, en orden (fail-closed):

```
1. backend   challenge 32 B single-use (10 min) para la dirección BTQ
2. cold wallet --ML-DSA-87 (clave BTQ)--> purchase:{btq}:{mult}:{challenge}:{nonce}
   (`qwallet-testnet sign --btq`; el pubkey emitido deriva la dirección P2MR)
3. backend   --verifica--> firma ML-DSA-87 (4627 B) + binding pubkey→P2MR
4. backend   --anti-sybil--> 1 wallet/IP (lookback), ≥10 tx on-chain,
   atestación de dispositivo, IP no VPN/datacenter
5. backend   --Ed25519--> purchase_authorized:{btq}:{mult}:{challenge}:{nonce}
   y solo entonces el programa on-chain acepta (introspección)
```

Si el paso 3 o el 4 falla, **no se firma nada** y el challenge queda consumido.
La clave que firma el paso 2 es la **BTQ** (`QuantumWallet BTQ ML-DSA-87
keygen`), no la maestra: solo ella deriva la dirección P2MR reclamada.
El `tx_count` del paso 4 lo consulta el backend al indexador BTQ
(`/api/v1/address/<addr>/txs` → `total`), nunca lo aporta el usuario; y la IP
sale del request HTTP (`serve`), no de un flag.

`increment:` y `purchase_authorized:` son prefijos distintos: una autorización
de puntos no vale para comprar ni al revés (hay test).

Formato del precompilado: `[1, 0]` + 6 u16 LE (offsets de firma, pubkey y
mensaje, todos con índice `0xFFFF`) + firma(64) + pubkey(32) + mensaje.
El programa exige que la instrucción anterior sea
`Ed25519SigVerify111111111111111111111111111`, que el firmante sea
`Config.backend_signer` y que el mensaje sea exactamente el esperado;
`last_challenge_hex` bloquea el replay de la misma autorización.

## 7. Modelo de confianza

- On-chain se prueba *quién autorizó* (backend) y *qué exactamente*
  (dirección, tier, challenge, nonce). No se prueba ML-DSA-87 on-chain: Solana
  no tiene precompilado y un verificador ZK es un proyecto aparte.
- El backend es TCB. Si se compromete, puede autorizar compras sin prueba
  ML-DSA-87. `update_backend_signer` rota la clave e invalida autorizaciones
  pendientes.
- La tesorería es una ATA cuyo authority es el PDA `["treasury_authority"]`;
  solo `withdraw_treasury` (admin) mueve fondos.
- El `server_salt` de los hashes de IP y la seed Ed25519 del backend van en
  KMS/HSM, nunca en `argv` ni en el repo.

## 8. Cobertura de tests (107 en total)

`ProgramTest` ejecuta el `entry` real del programa con SPL Token de verdad y
reloj virtual (`Context::set_sysvar(&Clock)`), sin compilar a BPF:

- `multiplier_ttl.rs` (9): TTL de x3, recompra del mismo tier, upgrade,
  downgrade bloqueado/permitido tras expirar, replay del challenge, nonce
  alterado, firmante no autorizado, tabla de tiers de `Config`.
- `increments.rs` (5): 10 acreditaciones y la 11ª rechazada, reset a medianoche
  UTC, incremento sin precompilado, autorización de otra wallet, `init_counter`
  con dirección no BTQ.
- `daily_limit.rs` (3): 11º incremento con `DailyTxLimitReached` (Custom 6013),
  borde exacto 23:59:59 → 00:00:01 y 10+10 en días consecutivos.
- `key_rotation.rs` (2): la clave vieja deja de autorizar tras
  `update_backend_signer`; solo el admin rota.
- `core` (34): reglas puras, layouts byte a byte, mensajes/firmas, P2MR.
- `backend` (49): store v0 y SQLite, compat P2MR con la cartera real,
  ML-DSA-87 → Ed25519, anti-sybil (1 wallet/IP, lookback, VPN, tx_count,
  atestación), puerta `authorize_purchase` (10), verificador del indexador (5)
  y extracción de IP del request (5).
- `multiplier-buyer` (4): orden de cuentas de la tx, PDAs, decodificación de estado.

## 9. Estado del despliegue

- Devnet corre Agave 4.5 con SIMD-0500: solo se despliega **SBPF v3**. Build:
  `anchor build --arch v3 --tools-version v1.58` → `quantum_points.so`
  (358 096 B, `readelf` flags 0x3) y `quantum_points.json` (7 instrucciones).
- Deploy con el CLI 4.5: program id
  `GqoG6pzkAPqDejVP6q3iH9xpVNrd1Mut4YrmKaX8rARb`, slot 531 336 664.
- `init-config` (USDC devnet `4zMMC9s…`), `init-counter` y ATA de tesorería
  `DoD7cntw…` ya creados en devnet.
- Compra end-to-end verificada en `solana-test-validator` 4.5 (x10, 10 USDC,
  30 días). En devnet falta USDC real para repetirla.

Tras el deploy: `init-config` (una vez) e `init-counter` por dirección BTQ, ambos
con `multiplier-buyer`.
