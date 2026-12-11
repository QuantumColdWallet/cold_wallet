# OP_CHECKSIGDILITHIUM rejects ML-DSA-87 signatures

## Reproduction
1. Create a P2MR address with an ML-DSA-87 pubkey:
   `tbtq1z9xwcu7fad3kgx05yacknkegfr953s98zlyg7z2s44p5ew4s4mtkskd7h6x`
2. Fund it with BTQ testnet.
3. Attempt to spend with a valid ML-DSA-87 signature.

## Expected
The node should either accept the signature (if `OP_CHECKSIGDILITHIUM` is polymorphic)
or reject with a clear "unsupported Dilithium level" error.

## Actual
`mempool-script-verify-flag-failed (Non-canonical DER signature)`

## Analysis
The error comes from the ECDSA DER parser fallback. `OP_CHECKSIGDILITHIUM`
appears to have hardcoded the ML-DSA-44 signature size (2,420 bytes) and
falls back to ECDSA parsing when the signature is ML-DSA-87 (4,627 bytes).

## Impact
External wallets that derived P2MR addresses with ML-DSA-87 before the
ML-DSA-44 migration (or that follow the FIPS 204 docs literally) have
locked funds. Either:
- Make `OP_CHECKSIGDILITHIUM` polymorphic (infer level from pubkey size), OR
- Document clearly in `docs.bitcoinquantum.com` that only ML-DSA-44 is supported.
