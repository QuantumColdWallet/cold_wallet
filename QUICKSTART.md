# Quick start (easy mode)

This is a **test network**: no real money is involved. Create wallets, request
test coins from a faucet and move them around freely.

## 1. Download a binary

Releases page: <https://github.com/QuantumColdWallet/cold_wallet/releases>

| Your system | File | What to do |
|---|---|---|
| Windows 10/11 (64-bit) | `qwallet-testnet-windows-x86_64.zip` | Unzip and run `qwallet-testnet.exe` |
| macOS, Apple silicon | `qwallet-testnet-macos-arm64.tar.gz` | `tar -xzf …` |
| macOS, Intel | `qwallet-testnet-macos-x86_64.tar.gz` | `tar -xzf …` |
| Linux (64-bit) | `qwallet-testnet-linux-x86_64.tar.gz` | `tar -xzf …` (creates `qwallet-testnet-<version>-linux-x86_64/`) |

The Linux binary is **static**: it does not depend on the system glibc version,
`libssl` or any other shared library. It runs the same on Ubuntu 20.04,
Debian 11, RHEL/Rocky 8, Arch and Alpine.

If macOS refuses to run it:

```bash
xattr -d com.apple.quarantine ./qwallet-testnet
```

On Windows, if SmartScreen complains choose "More info" → "Run anyway". The
binary carries no paid Microsoft certificate, which is why the release also
ships `SHA256SUMS` and its GPG signature.

## 2. Verify the download (recommended)

```bash
sha256sum -c SHA256SUMS --ignore-missing   # only the files you downloaded
sha256sum -c qwallet-testnet-linux-x86_64.tar.gz.sha256   # or your asset's .sha256
gpg --verify SHA256SUMS.asc SHA256SUMS
```

The signature must come from key
`24E8C29A7E978F0EA73CF72DA346CE966D59115D`, published as
`dist/quantum-wallet-release.asc`.

## 3. Run the menu (no commands, no flags)

```bash
cd qwallet-testnet-<version>-linux-x86_64   # macOS: …-macos-arm64 / …-macos-x86_64
./qwallet-testnet          # Windows: qwallet-testnet.exe
```

```
1) Create a new test wallet
2) Show my receive addresses
3) Check my balance
4) Send test coins
5) Help / step-by-step guide
6) Exit
```

Language follows your system locale; force it with `--lang en` or `--lang es`.

## 4. The whole loop in five steps

1. **Create a wallet** (option 1). It writes `qwallet/pq_seed.hex` — that is
   the secret. Back it up offline and never share it.
2. **Copy an address** (option 2). On BTQ you get two: `tbtq1q…` (classical,
   accepted by faucets) and `tbtq1z…` (post-quantum P2MR).
3. **Request test coins** from that network's faucet (`qwallet-testnet
   networks` lists them).
4. **Check the balance** (option 3). If you just requested coins, give it a
   minute to confirm.
5. **Send** (option 4) to another address of your own and open the explorer
   link. Signing happens on your machine; the seed never leaves it.

## 5. Same thing from a shell

```bash
qwallet-testnet init    --out-dir ./qwallet
qwallet-testnet receive --wallet ./qwallet --network bitcoin-quantum-testnet
qwallet-testnet balance --wallet ./qwallet --network bitcoin-quantum-testnet
qwallet-testnet send    --wallet ./qwallet --network bitcoin-quantum-testnet \
    --to tbtq1z... --amount 1000 --fee 500
```

`send` asks for an interactive confirmation; scripts must pass `--confirm`.

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `Seed file not found` | No wallet in that folder: run `init` or pass `--wallet <dir>` |
| `Unknown network` | Wrong name: run `qwallet-testnet networks` |
| `Balance: 0` after using a faucet | Wait for one confirmation (1-2 min) |
| `refusing to send without --confirm` | You are in a script: add `--confirm` |
| Network error / timeout | Check connectivity; the public explorer can be slow |

## Mobile?

A desktop CLI cannot run on iOS or Android. The project ships an Android JNI
library and a native app is on the roadmap; there is no mobile binary yet.

## Security

- Testnet only: the CLI refuses mainnet by design until the external audit.
- `pq_seed.hex` controls your test funds. Never commit it, paste it into chat
  or screenshot it.
- File bugs with `qwallet-testnet report` (writes a JSON with no secrets).
