# Rotación de la clave del backend (backend_signer)

Procedimiento para cambiar la clave Ed25519 con la que el backend firma las
autorizaciones de compra. Es una operación **atómica** on-chain: en cuanto se
ejecuta `update_backend_signer`, toda autorización firmada con la clave
anterior deja de valer.

## Qué pasa exactamente

- `Config.backend_signer` se reemplaza en una sola instrucción (solo admin).
- Una autorización ya emitida con la clave vieja falla con
  `UnauthorizedSigner` (Custom 6005) en la siguiente transacción.
- Una compra en vuelo (usuario con autorización en la mano) fallará; debe
  volver a pedir challenge y autorización.
- Los challenges sin consumir caducan solos a los 600 s (TTL del backend).
- No hay "dual signer": no existe una ventana en la que ambas claves valgan.

Por eso la rotación se hace en horario de baja actividad y se avisa a los
usuarios activos.

## Requisitos

1. Keypair admin de Solana (el que inicializó la config).
2. Clave Ed25519 nueva generada en KMS/HSM (o, en devnet, offline).
3. Pubkey Ed25519 nueva en hex (32 B).

Generar una seed y su pubkey en devnet (nunca en producción):

```bash
python3 - <<'PY'
import os
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
seed = os.urandom(32)
k = Ed25519PrivateKey.from_private_bytes(seed)
pub = k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
print("seed_hex", seed.hex())
print("pubkey_hex", pub.hex())
PY
```

Guardar la seed en el gestor de secretos (nunca en `argv` ni en el repo).

## Procedimiento

1. Comprobar la config actual y hacer dry-run:

```bash
cd points
cargo run -p multiplier-buyer -- pda --program-id GqoG6pzkAPqDejVP6q3iH9xpVNrd1Mut4YrmKaX8rARb
cargo run -p multiplier-buyer -- rotate-signer \
  --keypair ~/.config/solana/id.json \
  --new-signer-hex <PUBKEY_NUEVA_HEX> --dry-run
```

2. Ejecutar la rotación on-chain:

```bash
cargo run -p multiplier-buyer -- rotate-signer \
  --keypair ~/.config/solana/id.json \
  --new-signer-hex <PUBKEY_NUEVA_HEX>
```

3. Actualizar el secreto del backend **inmediatamente** (systemd EnvironmentFile,
   KMS, etc.). El backend debe reiniciarse con la clave nueva; si sigue firmando
   con la vieja, todas las compras fallarán con `UnauthorizedSigner`.

4. Verificar:

```bash
# la config ya tiene la pubkey nueva
cargo run -q -p multiplier-buyer -- pda --program-id GqoG6pzkAPqDejVP6q3iH9xpVNrd1Mut4YrmKaX8rARb

# una compra de prueba con la clave nueva debe pasar
# una autorización vieja (si se conserva) debe fallar con 0x1775
```

5. Vigilar `UnauthorizedSigner` en logs durante la hora siguiente.

## Rollback

Si la clave nueva no se puede usar, se repite el procedimiento con la pubkey
vieja (si se conservó el material). Mismo efecto: invalida al instante lo
firmado con la nueva.

## Cobertura de tests

`programs/quantum-points/tests/key_rotation.rs` (2 tests `ProgramTest`):

- rotar invalida autorizaciones firmadas con la clave vieja
  (`UnauthorizedSigner`, Custom 6005) y la nueva sí autoriza;
- solo el admin puede rotar (un usuario recibe `Unauthorized`, Custom 6007).

```bash
cargo test -p quantum-points --test key_rotation
```

## Nota para el auditor

La rotación es atómica y está probada on-chain. El riesgo residual es
operativo: entre la transacción de rotación y el reinicio del backend hay una
ventana en la que el backend firma con una clave que el programa ya no acepta
(todas esas compras fallan, ninguna se autoriza mal). Mantener la ventana
corta y hacerla en baja actividad.
