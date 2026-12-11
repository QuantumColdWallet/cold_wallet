# Quantum Cold Wallet — GUI

GUI de escritorio para la cold wallet BTQ P2MR (ML-DSA-87), con soporte de
Bitcoin/Ethereum/Solana testnet y monitorización de exposición post-cuántica.

Tauri 2 + Yew (Rust puro). Cero JavaScript propio: el frontend es WASM y el
backend es un sidecar (`qwallet-testnet`). La GUI no implementa criptografía ni
maneja claves: valida entradas, invoca el sidecar y persiste metadatos.

## Arquitectura

```
cold_wallet_gui/
├── src-tauri/            # backend Tauri: comandos IPC, SQLite, sidecar
│   ├── binaries/         # qwallet-testnet-<target-triple> (sidecar)
│   ├── capabilities/     # permisos (shell:allow-execute con sidecar)
│   └── src/
│       ├── commands/     # version, wallets, receive, balance, monitor, qr, firma
│       ├── sidecar.rs    # shell().sidecar() + timeout
│       └── state.rs      # SQLite (wallets) + rutas de datos (intents/)
└── ui/                   # frontend Yew (WASM, trunk)
    └── src/pages/        # Inicio, Wallets, Direcciones, Balance, Firma, Monitor
```

Por qué sidecar y no `std::process::Command`: en una app empaquetada el binario
vive junto al ejecutable con el sufijo del target triple. Solo la API de
`tauri-plugin-shell` resuelve esa ruta, y las capabilities limitan qué binario
puede ejecutarse.

## Requisitos

Común: Rust stable, `wasm32-unknown-unknown`, `trunk`, `tauri-cli`.

```bash
rustup target add wasm32-unknown-unknown
cargo install trunk --locked
cargo install tauri-cli --locked --version '^2'
```

Linux (Debian/Ubuntu):

```bash
sudo apt install build-essential curl wget file libssl-dev \
  libwebkit2gtk-4.1-dev libayatana-appindicator3-dev librsvg2-dev patchelf
```

Linux (Arch y derivadas: CachyOS, EndeavourOS, Manjaro):

```bash
sudo pacman -S --needed base-devel openssl webkit2gtk-4.1 \
  libayatana-appindicator librsvg patchelf
```

Fedora:

```bash
sudo dnf install openssl-devel webkit2gtk4.1-devel libappindicator-gtk3-devel \
  librsvg2-devel patchelf
```

macOS: Xcode Command Line Tools (`xcode-select --install`).

Windows: Microsoft C++ Build Tools + WebView2 (preinstalado en Windows 10/11).

## Sidecar

El binario del core debe copiarse con el sufijo del target triple:

```bash
# Linux x86_64
./scripts/prepare-sidecar.sh /ruta/a/cold_wallet_points
```

El script compila `qwallet-testnet` en release y lo copia a
`src-tauri/binaries/qwallet-testnet-<triple>`. Sin ese fichero, `tauri dev`
falla al arrancar la app (no al compilar).

## Desarrollo y build

```bash
cargo tauri dev          # ventana con hot reload del frontend
cargo tauri build        # bundles de producción
```

Artefactos:

| SO | Salida |
| --- | --- |
| Linux | `.deb`, `.rpm`, `.AppImage` |
| Windows | `.msi`, `.exe` (NSIS) |
| macOS | `.dmg` (x86_64 y aarch64) |

## Firma

macOS (notarización):

```bash
export APPLE_CERTIFICATE="<base64 .p12>"
export APPLE_CERTIFICATE_PASSWORD="<password>"
export APPLE_SIGNING_IDENTITY="Developer ID Application: …"
export APPLE_ID="…" APPLE_PASSWORD="…" APPLE_TEAM_ID="…"
cargo tauri build
```

Windows: `bundle.windows.certificateThumbprint` en `tauri.conf.json` o
`TAURI_SIGNING_PRIVATE_KEY` para updater. Linux: firma de paquetes opcional
(dpkg-sig / rpmsign).

## Alcance de la versión 0.1.0

Funcional:

- Wallets: crear (seed generada por el sidecar), importar desde seed y listar (SQLite).
- Direcciones: `receive` por red + QR estático.
- Balance: consulta por red.
- Firma air-gap manual (modelo D): la GUI prepara la intención, el usuario firma
  en el dispositivo con la seed y la GUI verifica. La GUI nunca ve la seed.
- Monitor PQ: reporte JSON de exposición.

Pendiente (no incluido, y por qué):

- **PSBT / envío firmado**: falta el flujo de aprobación por pantalla y el
  emparejamiento con el dispositivo cold; la firma de mensajes sí está (modo D).
- **Firma por QR (modelo B)**: llega con `bc-mur` (semana 5); el payload es el
  mismo `pending_signature.json`, solo cambia el transporte.
- **Compra de multiplicadores**: el `authorize` necesita el secret del backend;
  la GUI no debe custodiarlo. Se hará vía backend remoto, no sidecar local.
- **NFC**: `pcsc` funciona en las tres plataformas, pero no hay lector en el
  entorno de desarrollo para verificarlo end-to-end.

## CI

`.github/workflows/gui-release.yml` (en la raíz del monorepo, porque GitHub solo
ejecuta los workflows de la raíz) hace dos cosas:

- **lint** en cada PR que toque `GUI/**`: clippy `-D warnings` en host y en
  wasm, tests y `trunk build --release`.
- **package** en tag `gui-v*` o a mano: compila el sidecar del mismo checkout y
  empaqueta en ubuntu-22.04 (deb/rpm/AppImage), macos-latest (dmg arm64),
  macos-13 (dmg x86_64) y windows-latest (msi/nsis). Usa los binarios
  precompilados de trunk y tauri-cli, sin `cargo install`.

No necesita `CORE_REPO`: el CLI está en el mismo repositorio.

## Limitaciones conocidas

- **Permisos del seed en Windows:** no 0600; `pq_seed.hex` hereda las ACL de
  `%APPDATA%` (propietario, Administradores, SYSTEM). El modelo B (cold wallet
  física) elimina la limitación porque la seed nunca se importa a la GUI. Ver
  `AUDIT_SCOPE.md` §10.8.

## Licencia

Apache-2.0.
