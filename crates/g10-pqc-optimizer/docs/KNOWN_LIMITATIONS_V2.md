# Limitaciones conocidas de G10PQC2 / v2

Fecha: 24-12-2026. Decisiones aceptadas; no son bugs ocultos. Cualquier
auditoría debe leerlas antes de evaluar el alcance de `docs/AUDIT_SCOPE.md`.

1. **HD BIP32 real no implementado.** La cartera base
   (`quantum-wallet/src/hd.rs`) usa una derivación no estándar: pseudo-pubkey
   por HMAC-SHA512, suma byte a byte y fingerprint `SHA256(priv)[..4]`. Las
   direcciones BTC/ETH/SOL funcionan dentro de la cartera, pero no son
   interoperables con wallets BIP32/BIP44/BIP84 y el xprv no es estándar.
   G10PQC2 no lo corrige; es prerrequisito mainnet.

2. **Verificación on-chain ML-DSA-87 no disponible en BTC/ETH/SOL.**
   - Bitcoin: BIP-360 (P2MR) sigue en draft sin activación en testnet4/mainnet.
   - Ethereum: EIP-8051/8355 son drafts; no hay precompile activo. La
     verificación con clave expandida de 67 680 B es inviable por calldata.
   - Solana: SIMD-0759 admite solo ML-DSA-44 (0x01); ML-DSA-87 no es firmante
     v2. G10PQC2 es una atestación híbrida con digest on-chain y firma
     ML-DSA-87 off-chain; no sustituye una firma PQ nativa.

3. **Política de fees de Ethereum no implementada en la cartera base.**
   `src/tx/ethereum.rs` tiene la lógica de fee con defaults globales y sin
   consultar `baseFeePerGas`; `g10_pqc_tx_v2` usa su propia estimación
   (`baseFee × mult + priority`) solo para testnet. No se implementa fee
   bumping/RBF en Ethereum.

4. **RBF solo en Bitcoin.** `sequence=0xfffffffd` está habilitado en
   `g10_btc_batch_v2` (y v1), validado end-to-end en testnet4. Ethereum y
   Solana no implementan reemplazo/aceleración.

5. **Permisos de wallet no enforced en el código.** `Keystore::save_to_file`
   usa `fs::write` sin `0600` y `cmd_init` escribe la seed antes de
   `chmod`; es responsabilidad del usuario/OS hasta que se corrija. No está
   en el alcance de G10PQC2.

6. **Bloqueo de mainnet en la librería.** El guard de mainnet está solo en el
   CLI v1; `dispatch_send` de la librería no lo impone. La feature `mainnet`
   de este crate excluye los binarios v1, pero los emisores v2 incluidos
   apuntan a endpoints de testnet y no se ha cableado mainnet.

7. **`display` parcial.** `AttestationV2.display` valida `chain`, `network`
   y `fee_unit` contra los IDs; `display.from`/`display.to` (renderizado de
   direcciones) no está implementado ni verificado en v2; la representación
   autoritativa son los bytes `from_bytes_hex`/`to_bytes_hex`.

8. **Recibos v1 no se migran.** `evidence/g10_live_*_20261224.json` quedan
   como históricos inmutables; `g10_verify_binding_v2` rechaza recibos v1
   (`WrongSchema("G10PQC1")`, código 1), y `g10_verify_binding` v1 (congelado,
   D1) rechaza `G10PQC2` como payload sin etiqueta G10PQC1; no se modificó v1
   para devolver un `WrongVersion` explícito, prevalece la congelación D1.

9. **Emisión v2 solo testnet.** `g10_pqc_tx_v2` usa endpoints BTC testnet4,
   ETH Sepolia y SOL devnet/edgenet; `g10_btc_batch_v2` usa testnet4. No hay
   emisión mainnet en v2.

10. **Auditoría externa pendiente.** Este commit es un candidato a auditoría;
    no ha sido revisado aún por un tercero independiente. La auditoría se
    hará sobre el tag `v2-audit-candidate` y un `Cargo.lock` fijo.

11. **RutticeQCD / capa de identidad T.** Fuera de alcance; no ejecutada.

12. **`g10_pqc_tx_v2` y `g10_btc_batch_v2` reutilizan la derivación HD de
    `quantum-wallet`.** No introducen una derivación nueva; heredan el punto 1.
