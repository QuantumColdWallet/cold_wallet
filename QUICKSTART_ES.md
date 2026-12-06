# Empieza aquí (versión fácil)

Esto es una **testnet**: no hay dinero real. Puedes crear carteras, pedir
monedas de prueba a un faucet y enviarlas sin riesgo.

## 1. Descarga tu binario

En la página de releases: <https://github.com/QuantumColdWallet/cold_wallet/releases>

| Tu sistema | Archivo | Qué hacer |
|---|---|---|
| Windows 10/11 (64 bits) | `qwallet-testnet-windows-x86_64.zip` | Descomprime y ejecuta `qwallet-testnet.exe` |
| macOS con chip Apple (M1/M2/M3...) | `qwallet-testnet-macos-arm64.tar.gz` | `tar -xzf …` |
| macOS Intel | `qwallet-testnet-macos-x86_64.tar.gz` | `tar -xzf …` |
| Linux (64 bits) | `qwallet-testnet-linux-x86_64.tar.gz` | `tar -xzf …` (crea `qwallet-testnet-<versión>-linux-x86_64/`) |

El binario de Linux es **estático**: no depende de la versión de glibc, ni de
`libssl`, ni de ninguna librería del sistema. Funciona igual en Ubuntu 20.04,
Debian 11, RHEL/Rocky 8, Arch y Alpine.

En Linux/macOS, si macOS bloquea el binario:

```bash
xattr -d com.apple.quarantine ./qwallet-testnet
```

En Windows, si SmartScreen avisa: "Más información" → "Ejecutar de todas
formas". El binario no está firmado con un certificado de pago de Microsoft;
por eso GitHub publica además `SHA256SUMS` y su firma GPG.

## 2. Verifica lo que descargaste (opcional pero recomendado)

```bash
sha256sum -c SHA256SUMS --ignore-missing   # solo los archivos que descargaste
sha256sum -c qwallet-testnet-linux-x86_64.tar.gz.sha256   # o el .sha256 de tu archivo
gpg --verify SHA256SUMS.asc SHA256SUMS
```

La firma debe ser de la clave `24E8C29A7E978F0EA73CF72DA346CE966D59115D`
(está en `dist/quantum-wallet-release.asc` del repositorio).

## 3. Abre el menú (sin comandos, sin flags)

```bash
cd qwallet-testnet-<versión>-linux-x86_64   # macOS: …-macos-arm64 / …-macos-x86_64
./qwallet-testnet          # Windows: qwallet-testnet.exe
```

Verás un menú numerado:

```
1) Crear una cartera de prueba
2) Ver mis direcciones para recibir
3) Consultar mi saldo
4) Enviar monedas de prueba
5) Ayuda / guía paso a paso
6) Salir
```

El idioma se elige solo según tu sistema; puedes forzarlo con `--lang es` o
`--lang en`.

## 4. El recorrido completo en cinco pasos

1. **Crear cartera** (opción 1). Se escribe `qwallet/pq_seed.hex`: es el
   secreto. Haz copia en un USB y no lo compartas con nadie.
2. **Copiar la dirección** (opción 2). En BTQ verás dos: `tbtq1q…` (clásica,
   la aceptan los faucets) y `tbtq1z…` (post-cuántica P2MR).
3. **Pedir monedas de prueba** en el faucet de esa red
   (`qwallet-testnet networks` los lista).
4. **Consultar saldo** (opción 3). Si acabas de pedir las monedas, espera un
   minuto; puede tardar una confirmación.
5. **Enviar** (opción 4) a otra dirección tuya y abrir el enlace del
   explorador que imprime. La transacción se firma en tu máquina: la semilla
   nunca sale de ella.

## 5. Lo mismo desde la terminal, sin menú

```bash
qwallet-testnet init    --out-dir ./qwallet
qwallet-testnet receive --wallet ./qwallet --network bitcoin-quantum-testnet
qwallet-testnet balance --wallet ./qwallet --network bitcoin-quantum-testnet
qwallet-testnet send    --wallet ./qwallet --network bitcoin-quantum-testnet \
    --to tbtq1z... --amount 1000 --fee 500
```

`send` pide confirmación interactiva; en scripts hay que añadir `--confirm`.

## Problemas frecuentes

| Síntoma | Causa y solución |
|---|---|
| `Seed file not found` | La carpeta no tiene cartera: ejecuta `init` o pasa `--wallet <carpeta>` |
| `Unknown network` | El nombre no existe: `qwallet-testnet networks` |
| `Balance: 0` tras pedir faucet | Normal: espera una confirmación (1-2 min) |
| `refusing to send without --confirm` | Estás en un script; añade `--confirm` |
| Error de red / timeout | Comprueba internet; el explorer público puede tardar |
| `Address not found` en el explorer | La dirección aún no tiene actividad: saldo 0 |

## ¿Y en el móvil?

Un CLI de escritorio no se puede ejecutar en iOS ni en Android. El proyecto
tiene una librería JNI para Android y una app nativa está en el roadmap; no
hay binario móvil todavía.

## Seguridad

- Testnet solamente: el CLI rechaza mainnet por diseño hasta pasar la
  auditoría externa.
- `pq_seed.hex` es la llave completa de tus fondos de prueba. Nunca la subas
  a git, chat ni capturas de pantalla.
- Reporta fallos con `qwallet-testnet report` (genera un JSON sin secretos).
