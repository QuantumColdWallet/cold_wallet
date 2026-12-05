# BTQ Dilithium5 P2MR — on-chain validation

**Date:** 2026-12-02
**BTQ Core:** v0.6.0-testnet (Dilithium5-only)
**Genesis:** 000000e99ba14ab7b5feb7f2f290931e22472a69714c7081a2c6fe82b0d48ee2

## Receive tx (faucet → cold_wallet P2MR)

- TXID: `721ca1f8979ab1467633fe223e14646888e884fe9c75734b9b87971026ca9b8b`
- Explorer: https://explorer.bitcoinquantum.com/tx/721ca1f8...
- Type: Dilithium 5
- Output: witness_v2_p2mr (34 B scriptPubKey: OP_2 <32-byte root>)
- Size: 7329 B / 547 vB
- Confirmed

## Spend tx (P2MR → P2MR + change)

- TXID: `3a2a5f396c8aa42eee6ebaabde47a80a8895d2b747f5b01ef548815d330f0354`
- Explorer: https://explorer.bitcoinquantum.com/tx/3a2a5f39...
- Type: Dilithium 5
- Inputs: 1 (P2MR spend)
- Outputs: 2 (P2MR + P2MR change)
- Witness: 3 items [sig, leaf_script, control_block]
- Size: 7372 B / 590 vB
- Fee: 0.00001 BTQ
- Confirmed

## What this proves

- P2MR scriptPubKey construction matches BTQ Core v0.6.0 consensus
- ML-DSA-87 signature (4627 B raw + 1 sighash = 4628 B) accepted by the network
- BIP-342 sighash (epoch 0x00, SIGHASH_ALL) computed correctly
- Single-key P2MR spend path works end-to-end
- P2MR → P2MR value transfer works (including change output)
