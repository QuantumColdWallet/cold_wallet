# Quantum Wallet Testnet — Guía del Tester

Bienvenido al programa de testnet pública de **Quantum Wallet**. Antes de comenzar, lee esta guía completa. El objetivo es encontrar bugs, no correr.

## Requisitos

- Linux, macOS o Windows (WSL2).
- Rust ≥ 1.75: `curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh`
- Git.

## Instalación

```bash
git clone https://github.com/quantum-wallet/quantum-wallet.git
cd quantum-wallet
cargo build --release
