# Changelog

Todos los cambios notables de este proyecto se documentan aquí.
Formato basado en [Keep a Changelog](https://keepachangelog.com/);
versionado [SemVer](https://semver.org/).

## [Sin publicar] — 2026-12-24 (v16: migración auditable G10PQC2)

- Congelación v1: tag `v1-audit-frozen` en `c172533`; v1 (`attest.rs`,
  `g10_pqc_tx.rs`, `g10_btc_batch.rs`, `g10_verify_binding.rs`,
  `g10_btc_rbf_replace.rs`) sin cambios.
- `docs/AUDIT_SCOPE.md`, `docs/KNOWN_LIMITATIONS_V2.md`,
  `tests/vectors/g10pqc2_btc_vector.json` (sha256 `34238344…774c`),
  `tests/g10pqc2_vector.rs`; `scripts/audit_v2_checks.sh`.
- `attest_v2.rs`: `VerificationError` con 17 variantes/códigos estables,
  `VerifiedV2`, rangos por cadena, rechazo explícito de G10PQC1
  (`WrongSchema`, código 1), verificación dual directa `ml-dsa =0.1.3` +
  `fips204 =0.5.2` con `SignatureDisagreement`, lints deny unwrap/expect.
- Features `default=["testnet"]`, `mainnet=[]` mutuamente excluyentes;
  `autobins=false` con binarios v1 `required-features=["testnet"]`;
  `g10_pqc_tx_v2` y `g10_btc_batch_v2` nuevos (testnet), `g10_verify_binding_v2`
  actualizado a error estructurado.
- Emisiones testnet G10PQC2 confirmadas:
  - BTC `a9e0937a…` bloque 168191, batch2 192 sat (96 sat/firma), 192 vB,
    766 WU, OP_RETURN 71 B (script 73 B), sequence `0xfffffffd`.
  - ETH `0x46c4b137…` bloque 12405040, 14 496 gas, fee
    0,000000007002539232 ETH, payload 39 B.
  - SOL `4U4VkC5b…` finalizada, 5 000 lamports, 287 CU, memo ASCII 72 B.
- `g10_verify_binding_v2`: vector_ok=true, all_ok=true, 21 casos,
  `error_code` por caso; evidencia `evidence/g10_verify_binding_v2.json` y
  `evidence/g10_v2_testnet_txs_20261224.json`.
- `cargo clippy --lib --bins -- -D warnings`: 0 avisos; `cargo fmt --check`
  OK; `cargo test --lib attest_v2::tests`: 6/6 OK.
- Tag de auditoría: `v2-audit-candidate`.

## [Sin publicar] — 2026-12-24 (v15: implementación attest_v2)

- `src/attest_v2.rs`: mensaje binario canónico G10PQC2, registro
  chain/network/fee_unit, direcciones nativas, nonce 32 B crudos, importes
  u128, digest con longitudes, payload 39/72 B, recibo JSON v2,
  `build_attestation_v2` y `verify_attestation_v2` con verificación dual
  ML-DSA-87 (`ml-dsa 0.1.3` + `fips204 0.5.2`, dependencia nueva).
- Vector normativo §7 (`7e58bb7c…eb05`) verificado byte a byte en test
  `normative_vector_7e58bb7c_matches_byte_for_byte`: mensaje 132 B, digest,
  payload 39 B y roundtrip; 5/5 tests de `attest_v2`; 82 tests de lib OK.
- Bin `g10_verify_binding_v2`: 21 casos de manipulación (schema, versión,
  chain, network, fee_unit, from, to, amount, fee, ts, nonce, message,
  payload, digest, pk, firma, display, uppercase, tag G10PQC1) → todos
  rechazados; `vector_ok=true`, `all_ok=true`; evidencia
  `evidence/g10_verify_binding_v2.json`.
- `clippy --lib --bins -D warnings`: 0 avisos; `cargo fmt --check` OK.
- `docs/G10PQC2.md` y README actualizados con el estado implementado.

## [Sin publicar] — 2026-12-24 (v14: diseño G10PQC2)

- Confirmación verificada del reemplazo RBF `b5858565…`: bloque **168165**,
  `confirmed=true`, 384 sat, 765 WU; original `2073239a…` sigue 404.
- Documento `docs/G10PQC2.md` (solo diseño, sin implementar):
  - Mensaje binario canónico con `magic G10PQC2`, versión 1, `chain_id`,
    `network_id` u16, `fee_unit_code`, `amount`/`fee` u128 BE, timestamp u64,
    `from`/`to` como bytes nativos con longitud u16, nonce fijo de 32 bytes
    crudos (sin hex), offsets y reglas de canonicalización.
  - Registro de redes BTC/ETH/SOL y unidades (sat/wei/lamports), rechazo de
    combinaciones no listadas.
  - Digest `SHA-256("G10PQC2-attestation-v1" || u16 len pk || pk || u16 len
    sig || sig || u32 len msg || msg)`; payload on-chain 39 B o 72 B ASCII
    `G10PQC2:<64hex>` (mismo fee mínimo).
  - Esquema de recibo v2 sin campos derivados de confianza, algoritmo de
    verificación en 8 pasos, vector de serialización normativo y criterios de
    aceptación para la implementación futura.
- Evidencia actualizada `evidence/g10_btc_rbf_replace_verification.json`.

## [Sin publicar] — 2026-12-24 (v13: RBF end-to-end real)

- `4e58ce2c…` ya estaba confirmada en bloque 168156 cuando se fue a
  reemplazar; no se pudo reemplazar (RBF solo aplica a tx en mempool).
- Nuevo bin `g10_btc_rbf_replace`: emite una batch2 RBF (1 sat/vB,
  sequence 0xfffffffd) y acto seguido su reemplazo (2 sat/vB) con el mismo
  UTXO. Par live: original
  `2073239a8e6c264f3552d636298110bb995871156adf450494dae58f1ba24d11` (192 sat)
  y reemplazo
  `b5858565672ff58d3da6d73888a00be932a4c5bd802a3891a1614ff1eb7babd1`
  (384 sat, 765 WU); mempool.space devuelve 404 para el original y 200 para
  el reemplazo; `respeto BIP125: fee_new 384 == fee_old 192 + 192`.
- `cargo fmt`/`clippy -D warnings` limpios en el bin nuevo; evidencia
  `evidence/g10_btc_rbf_replace.json`.

## [Sin publicar] — 2026-12-24 (v12: RBF en emisión BTC)

- `BitcoinTx::set_sequence(u32)` nuevo en `src/chains/bitcoin.rs`; test
  `test_set_sequence_rbf` verifica el byte de sequence en la serialización.
- `g10_btc_batch` usa `RBF_SEQUENCE = 0xffff_fffd` (BIP125 opt-in RBF) en
  `split20`, `consolidate20` y `batch2`.
- Tx live RBF en testnet4:
  `4e58ce2c3f830b44a10a0b0c2515cd583d2b26718693d9f6a8b264824d34b0df`,
  sequence `0xfffffffd` en mempool, 192 sat / 2 firmas (96 sat/firma), 766 WU.
- Confirmación verificada de la batch2 v11 `d9793c1e…`: bloque **168152**,
  confirmed=true, 192 sat, 765 WU.
- `g10_btc_no_change` descartado: 294 sat / 2 = 147 sat/firma > 96;
  evidencia `evidence/g10_btc_no_change.json`.
- Test root `test_set_sequence_rbf` OK; g10 fmt y clippy `-D warnings` OK.

## [Sin publicar] — 2026-12-24 (v11: vinculación de metadatos)

- `verify_attestation` ahora ata el mensaje firmado a los metadatos
  declarados: parsea el mensaje canónico (`chain/from/to/amount/fee/ts/nonce`),
  exige que coincida exactamente con los campos del recibo, valida
  `digest_hex`, `fee_unit` y la correspondencia `chain`/`network`, y solo
  entonces verifica pk+firma+digest. Cualquier alteración de metadatos se
  rechaza.
- Nuevo bin `g10_verify_binding`: 15 casos de manipulación (chain, from, to,
  amount, fee, timestamp, network, fee_unit, digest_hex, payload_hex, nonce
  en mensaje, mensaje, flag, firma, pubkey) → `all_ok=true`; evidencia
  `evidence/g10_verify_binding.json`.
- Test unitario `attestation_binds_metadata_to_message`; test del módulo:
  6/6; clippy `-D warnings` limpio en `g10_verify_binding`, `g10_btc_batch`
  y `g10_pqc_tx`. `README.md` documenta la verificación en dos pasos.

## [Sin publicar] — 2026-12-24 (v10 testnets)

- **BTC testnet4**: batch2 `3b829e7d…` confirmada bloque 168135 (192 sat,
  192 vB, OP_RETURN 71 B con 2 digests, 96 sat/firma, −40 %); split20
  `f5557c1c…` 730 sat + consolidate20 `da9e66bd…` 1 399 sat + batch2 192
  sat → 795,5 sat/firma > 200, consolidación no rentable.
- **ETH Sepolia**: ZKNOX_dilithium87 (mldsa87 d46aa70) desplegado
  (`0xb7317bf2…`, helper `0x45bac211…`); verify real `eth_call` true; tx
  `0xed7abb1e…` status 1, 4 672 408 gas, fee 0,0002019 ETH; falsador
  >27 000 gas falla (on-chain no competitivo).
- **SOL edgenet**: tx v2 solo ML-DSA-44 `7e9cd803…` confirmada (3 898 B,
  5 000 lamports, 150 CU, 1 firma); mezcla `3d5bc453…` confirmada.
- Bitcoin2x eliminado; Dovetail 16 núcleos pendiente (sin host).
- Evidencia: `g10_btc_batch{,2}.json`, `g10_btc_consolidate.json`,
  `g10_eth_verify_onchain.json`, `g10_eth_{helper,verifier}_deploy.json`,
  `g10_sol_v2_mldsa44.json`, logs; `src/bin/g10_btc_batch.rs`.

## [Sin publicar] — 2026-12-24 (v9 testnets)

- **Pruebas reales de fee mínimo en testnet**:
  - BTC testnet4 tx `1bee8980…` confirmada bloque 168 127 (242 B, 638 WU,
    160 sat); witness ML-DSA-87 5-in 37 164 WU / 20-in 148 014 WU (witness
    144,5 kB), no supera 1 MB ni 4M WU.
  - ETH Sepolia tx `0x39a6470e…` status 1, 14 496 gas (12 000 + 39×64),
    fee 0,000000164 ETH; falsador ≤5 % falla con 64 gas/B real (11,9 % de
    21k).
  - SOL devnet tx `5wsD5DMF…` 241 B, 5 000 lamports, 287 CU; edgenet tx
    `J7vSrwTB…` 241 B, 5 000 lamports, 287 CU; ML-DSA-87 no soportado como
    firmante v2 (solo ML-DSA-44); digest on-chain real en ambos.
  - Dovetail 16 núcleos pendiente (sin host); evidencia en
    `g10_testnet_txs_20261224.json`, `g10_btc_multinput.*`,
    `g10_eth_digest.json`, `g10_sol_8k.json`, `g10_sol_edgenet.json`.

## [Sin publicar] — 2026-12-24

- **Plan 22-12-26 v8 (G10-TALUS Tee/Mpc, fases 0–4)**:
  - quickstart oficial talus 0df74b8 ML-DSA-87 3-de-5: keygen 1,1 s,
    preprocess 58,6/58,0 s (2 intentos), dos rondas online 3,1 ms media,
    firma 4 627 B, verify accepted; test-fast 205 passed / 0 failed / 15
    ignored con ACVP (255 casos) y blame.
  - `g10_talus_engine`: BCC 30,70 % (65) / 38,73 % (87); Tee dealer
    2,267 ms pre 19,643 ms online 5,947 ms refresh 5,574 ms cap OK;
    Mpc keygen 813,587 ms pre 55 583 ms online 2,085 ms refresh 2,296 ms;
    verify doble; fixtures externos OK; TEE hardware ausente (sin
    /dev/sgx_enclave, /dev/sev, /dev/nitro_enclaves).
  - integración: BTC witness 7 219 B sin ML-DSA nativa (P2MR draft sin
    firmas PQ); ETH calldata 115 504 gas = 5,5× ECDSA, sin precompile;
    SOL v2 SIMD-0759 8 192 B (SIMD-0742 draft), ML-DSA-87 deja 973 B
    antes de overhead.
  - Evidencia: `g10_talus_engine.{json,rs}`, fixtures Tee/Mpc + verify,
    `g10_talus_quickstart87.txt`, `g10_talus_testfast.txt`.

## [Sin publicar] — 2026-12-24 (v7)

- **Prioridades 0–5 del plan 22-12-26 v7 + verificación talus-pqc.org**:
  - **0**: talus-pqc.org verificado: TALUS v4/v5 dos rondas online, 2T−1,
    cap por clave en nonce ledger, refresh proactivo de s1 y blame que
    fuerza reemplazo; TALUS-TEE ejemplo contrastante; confium talus es
    variante de 1 ronda con enclave software; `g10_talus_site_check.json`.
  - **1**: `g10_qp_threshold_audited`: 2-de-3 mediana 32,115 ms / p95
    54,818; 3-de-5 mediana 237,893 / p95 686,802 (>500); verify ml-dsa
    0.1.3 + fips204 0.5.2; auditoría Neodyme solo Dilithium+HDWallet,
    HashCloak caso de estudio threshold+DKG sin PDF en PR; GPL-3.0.
  - **2**: `g10_threshold_with_refresh`: cap N=3, refresh 2-de-3 3,977 ms /
    3-de-5 9,912 ms (máx 15,129); pk preservada; firmas verificadas;
    mezcla stale+nuevo rechazada; blame identifica desviado en 2-de-3 y
    3-de-5; all_ok=true; enclave software sin auditoría.
  - **3**: Dovetail 16 núcleos pendiente (sin host).
  - **4**: `g10_vultisig_arch.json` (Go sin licencia; R1/R2/R3 + test
    post-reshare; referencia de diseño).
  - **5**: RutticeQCD no ejecutada.
  - Evidencia: `g10_qp_threshold_audited.{json,rs}` + fixtures +
    verify; `g10_threshold_with_refresh.{json,rs,txt}` + verify;
    `g10_vultisig_arch.json`; `g10_talus_site_check.json`.

## [Sin publicar] — 2026-12-23

- **Prioridades 1–5 del plan 22-12-26 v6**:
  - **1**: `g10_threshold_engine` (confium módulo talus, ML-DSA-87):
    2-de-3 mediana 39,205 ms / 3-de-5 50,644 ms total (10 runs, preprocess
    + online); verify ml-dsa 0.1.3 y fips204 0.5.2; ≤100 ms PASA en
    reposo; bajo carga 103/138 ms.
  - **2**: Dovetail ≥8 vCPU sigue pendiente (sin host).
  - **3**: `qstate-layer/g10_qstate_eval` (qstate 0.1.1, MIT): firma
    híbrida ML-DSA-87 + SLH-DSA-SHAKE-256f mediana 759,311 ms (>500 ms,
    falsador falla), verify 21,389 ms; 3-de-5 paralelo 2 069,968 ms;
    adaptadores oficiales no disponibles (404); puertas de digest
    simuladas BTC/ETH/SOL OK (~2,1–2,2 s firma); no viable alta frecuencia.
  - **4**: RutticeQCD no ejecutada.
  - **5**: `g10_confium_threat_model.json`: main 5 rondas filtra
    s1/s2/t0 (no producción); talus sin cap de firmas por clave ni
    rotación, enclave software; falsador → no apto para producción.
  - Evidencia: `g10_threshold_engine.{json,txt,rs}`,
    `g10_threshold_engine_verify.json`, `g10_qstate_eval.{json,rs}`,
    `g10_confium_threat_model.json`.

- **Prioridades 1–4 del plan 22-12-26 v5**:
  - **1**: `confium-layer/g10_confium_threshold` (confium-tc-ml-dsa 0.10.19,
    BSD-2-Clause): main 5 rondas 2-de-3 mediana 12,510 ms / 3-de-5
    26,504 ms, pero SECURITY.md declara fuga total de s1/s2/t0 con una firma
    → no producción. Módulo `talus` one-round: 2-de-3 27,266+11,184 =
    38,45 ms; 3-de-5 41,186+14,483 = 55,67 ms; preprocess attempts 38;
    verificado ml-dsa 0.1.3 y fips204 0.5.2.
  - **2**: qp-rusty-crystals-threshold (PR #74, merge `ff0a8ea`, GPL-3.0,
    no en master): 2-de-3 ML-DSA-87 mediana 94,123 ms / media 104,323 /
    máx 250,200 ms; verificado por ambos; no vendorizado por GPL; se elige
    confium talus para el prototipo.
  - **3**: Dovetail ≥8 vCPU sigue pendiente (sin host; extrapolación
    etiquetada ~10,87 s).
  - **4**: `engine/g10_signing_engine_threshold`: una semilla → 3 cadenas
    (196,3/446,4/242,5 µs medias) + threshold BTC 2-de-3 confium talus:
    dealer 3,918 ms, preprocess 30,542 ms (45 intentos), online 10,918 ms,
    total 41,460 ms ≤500 ms; pk coincide; verificación doble; all_ok=true.
  - Propuesta TALUS-TEE propia y RutticeQCD no ejecutadas.
  - Evidencia: `g10_confium_threshold.{json,txt,rs}`,
    `g10_confium_threshold_verify.json`, `g10_qp_threshold.{json,txt,rs}`,
    `g10_qp_threshold_verify.json`, `g10_signing_engine_threshold.json`.

- **Prioridades 1–4 del plan 22-12-26 v4**:
  - **1**: búsqueda completa en el historial de `talus` (26 commits, 3
    ramas, tag v0.1.0, releases, crates.io): `talus-tee` no está publicado;
    no se puede medir. `g10_talus_tee_search.json`.
  - **2**: Dovetail 8192 ML-DSA-87 con 1/2 hilos: 61,470/43,489 s
    (speedup 1,413×); prueba 113 080 B; extrapolación 8 vCPU ~10,87 s
    (>5 s) marcada como no medida; falta host ≥8 vCPU.
  - **3**: `engine/g10_signing_engine`: una semilla → BTC/ETH/SOL; qp HD +
    fast-ml-dsa sobre la clave expandida FIPS 204; firma 127–205 µs media,
    pk_qp==fast, verificación ml-dsa 0.1.3 y fips204 0.5.2, determinista.
  - **4**: `threshold-layer/g10_threshold_fallback` (bwang729 2-de-3
    ML-DSA-87): 104,7 ms esperados por firma y fiesta → falsador ≤100 ms
    FALLA; descartado alta frecuencia; firma verificada independientemente.
  - **5**: RutticeQCD no ejecutada.
  - Evidencia: `g10_talus_tee_search.json`, `g10_dovetail_8vcpu.json`,
    `g10_aerie_8192_t1.json`, `g10_signing_engine.json`,
    `g10_threshold_fallback.json`.

- **Prioridades A–F del plan 22-12-26 v3**:
  - **A**: `g10_talus_pool` (pool BCC productor/consumidor): 2 entradas
    99,0 s y 101,1 s, intentos [1,1], online 11,3/4,3 ms; amortizado
    100 033 ms/firma en 2 vCPU → extrapolado 25 008 ms/firma en 8 vCPU;
    falsador ≤50 ms FALLA; TALUS-MPC limitado a custodia/baja frecuencia.
  - **B**: TALUS `main` `0df74b8` sin crate `talus-tee` en main ni
    `release/refactor`; tag `v0.1.0` sin assets; ePrint 2026/1386 (Niot)
    ataca v1–v2; README de `0df74b8`: v4 eliminó Feldman y v5 cerró reuso
    cruzado de nonces; persisten hipótesis `s2` y cap de firmas; sin auditar.
  - **C**: Dovetail con claves distintas confirmado (256/512/1024/8192);
    decisión híbrida G10PQC1 vs calldata Ethereum (~6,92–7,24 M gas);
    Bitcoin siempre digest on-chain + prueba off-chain.
  - **D**: `hd-layer` 4/4 tests; garantías de memoria qp verificadas
    (SensitiveBytes/Keypair sin Clone, ZeroizeOnDrop, MAX_DERIVATION_DEPTH
    16, MAX_DERIVATION_PATH_BYTES 256) y rechazo de rutas profundas/largas.
  - **E**: fast-ml-dsa aceptado por `ml-dsa 0.1.3` y `fips204 0.5.2`;
    mensaje alterado rechazado por ambos; 174,6 µs caliente, 639,7 µs fría;
    ≤1 ms PASA.
  - **F**: RutticeQCD no ejecutada (opcional).
  - Evidencia: `g10_talus_pool.json`, `g10_talus_pool.txt`,
    `g10_talus_repo_checks.json`, `g10_qp_memory_guarantees.json`,
    `g10_dovetail_sizes.json`, `g10_sign_individual.json`.

- **Prioridades 1–4 del plan 22-12-26 actualizado**:
  - **TALUS-MPC ML-DSA-87** (vendoreizado `vendor/talus-*` @ `0df74b8`,
    `talus-layer/g10_talus_bench`): 3-de-5 en 2 vCPU; firma online media
    4,382 ms (p50 4,208, p95 5,154; rango 4,067–5,267), preprocesamiento
    100,55 s (1 intento), keygen 1,341 s; pk 2 592 B / firma 4 627 B;
    verificada por RustCrypto `ml-dsa 0.1.3`; falsador MPC ≤50 ms PASA.
    El repo no publica `talus-tee`; TEE no medible.
  - **HD ML-DSA-87 integrada** (`hd-layer/g10_hd_integration`, vendor
    `vendor/qp-*` 4.1.1): una semilla BIP-39 → BTC/ETH/SOL determinista,
    verificación `fips204 0.5.2` e interna, ~18 ms/cadena; 3 tests. Aislada
    en workspace propio porque el crate publicado fija serde/thiserror
    exactos y forzaba recompilar Dovetail; pines relajados solo en
    `Cargo.toml` del vendor.
  - **Dovetail sizes reales** (`evidence/g10_dovetail_sizes.json`):
    108 136 B (256), 109 681 B (512), 109 612 B (1024), 113 080 B (8192);
    corrige el plan: 4 627 B es la firma FIPS individual, no la prueba.
    Prueba ~108–113 KB total; 256 firmas caben en calldata (~6,92 M gas).
  - **fast-ml-dsa 0.1.1** (`sign-layer/g10_sign_individual`): AVX2 local;
    keygen 459,8 µs, firma caliente 181,4 µs, fría 703,1 µs, verify
    422,3 µs; verificada por `ml-dsa 0.1.3`; ≤1 ms PASA.
  - Evidencia: `g10_talus_bench.json`, `g10_talus_mldsa87.txt`,
    `g10_hd_integration.json`, `g10_aerie_{256,512,1024}.json`,
    `g10_dovetail_sizes.json`, `g10_sign_individual.json`.

- **Fase 0 del plan 22-12-26 (verificación de dependencias PQC)**:
  - **qsag** (`emberian/qsag @ 98878d53`, Rust 1.99.1): 3 tests de
    `mldsa_threshold` pasan (18/64 custodios Shamir filtrados por coste).
    Ejemplo 2-de-3 ML-DSA-87 (pk 2 592 B, firma 4 627 B) aceptado por el
    verificador independiente **RustCrypto `ml-dsa` 0.1.3**
    (`verify_with_context=true`, contexto/mensaje alterados falsos).
    Latencia medida de la firma threshold: **57–66 s en 2 vCPU**; el
    falsador funcional PASA, el de rendimiento no.
  - **lattice-hd-wallets** (`p-11/lattice-hd-wallets @ 461a5ed9`): 35 tests
    ML-DSA pasan sin Python; solo implementa **ML-DSA-44** (no 87);
    Raccoon-G requiere puente Python no ejecutado.
  - **qp-rusty-crystals-hdwallet** (`Quantus-Network/qp-rusty-crystals @
    5444a5f`, 4.1.1): 56 tests lib pasan, 2 ignorados; ML-DSA-87 por
    defecto. Una semilla BIP-39 → claves ML-DSA-87 deterministas para BTC,
    ETH y SOL (`verify=true`, `deterministic=true`, pk 2 592 B).
  - Evidencia: `evidence/g10_fase0.json`, `g10_qsag_mldsa87.txt`,
    `g10_verify87.rs`, `g10_qsag_mldsa87.rs`, `g10_qp_hd_chains.rs`,
    `g10_verify87.out.json`.

- **Backend real ML-DSA-87 (Dovetail) + BTQ v0.6**:
  - `src/aerie.rs` + `bin/g10_aerie_round.rs` con Dovetail vendorizado
    (`vendor/dovetail`, commit `fe0def4`, ePrint 2026/3543, MIT OR
    Apache-2.0; `a16z/aerie` solo agrega Falcon y 2026/2936 no tiene código
    público). N=8192 claves ML-DSA-87 distintas del cold wallet, FIPS 204
    contexto vacío, 0 reemplazos por límites acotados: prueba **113 080 B**
    (13,80 B/firma, 335,2×), prove **43,489 s** (2 vCPU; paper 0,726 s en
    18 núcleos), verify 2,775 s, generación+firma 16,331 s, setup 0,188 s,
    verified true. Umbral tamaño ≤700 KB **PASA**; tiempo ≤1,5 s **FALLA**
    en 2 vCPU. Dovetail es release de investigación sin auditar
    (`production_admitted: false`).
  - `bin/g10_btq_probe.rs` contra BTQ Core v0.6.0-testnet (Dilithium5,
    BIP-360 P2MR) con nodo local (`btqd -testnet`, explorer sin broadcast):
    P2MR fondeada vía faucet PoW sin captcha (tx `5b4dc620…`, bloque 37786,
    2 483 333 sat) y gasto P2MR real firmado con el cold wallet (tx
    `c0dae09d…`, bloque 37807, 7 360 B, vsize 578, weight 9 235, fee 5 000
    sat, `is_dilithium: true`, modos [5]). Muestra de 200 bloques: intervalo
    medio 65,73 s, p95 196 s, p99 275 s; 270 tx observadas; peso máximo
    238 569 WU de 8 000 000 WU; router G10: FastPath 65, AggregateBatch
    205, ratio 3,154.
  - Edgenet Solana (SIMD-0759): RPC `edgenet.solana.com` vivo (Agave
    5.0.0-alpha.2, feature-set 1495167912); envío de tx v2 ML-DSA-44 no
    ejecutado. pq-orbit/EIP-8288: Q1 2027 sin testnet pública.
  - Evidencia: `crates/g10-pqc-optimizer/evidence/g10_aerie_round.json`,
    `g10_btq_probe.json`, `g10_btq_explorer.json`, `g10_btq_chain_stats.json`.

- **F3 revisión — Lemur real integrado y medido** (`lemur-rs` vendorizado,
  commit `0a32529`, MIT; `src/lemur_real.rs`, `bin/g10_lemur_real.rs`):
  ronda real N=8192 con perfil `D256_K4` (2 claves reales replicadas,
  equivalencia byte a byte con `lemur_aggregate` verificada en N=16).
  Resultado real: firma agregada **213 108 B** (pred. codec 213 081 B),
  agregación **167,850 s** (intento 2), verificación 0,943 s (verificada,
  roundtrip OK); keygen 4 134,6 s / 3 967,2 s por clave; firma individual
  80 064 B; pk 2 752 B. Frente al modelo Lemur+ (57 344 B / 7,75 s):
  **+271,63 % tamaño / +2065,81 % tiempo → falsador F3 FALLA en ambas**
  con la única implementación real pública de Lemur. Evidencia:
  `crates/g10-pqc-optimizer/evidence/g10_lemur_real.json`.

Verificación en testnets públicas y recalibración del modelo G10
(`crates/g10-pqc-optimizer`).

### Added

- `bin/g10_testnet_probe`: sonda en vivo (sin firmar) contra Bitcoin testnet4
  (mempool.space API), Ethereum Sepolia (RPC pública) y Solana devnet (RPC):
  límites de bloque, suelo de calldata, gas intrínseco, intervalo de bloques,
  frontera de tamaño de tx, presupuesto de CU, escaneo de salidas P2MR y
  validación de la fórmula de peso contra una tx Bitcoin real (`--btc-tx`).
- `pqc::bitcoin`: `MAX_BLOCK_WEIGHT_WU`, `MAX_BLOCK_VSIZE_VB`,
  `base_tx_bytes()`, `serialized_weight()`, `vsize_from_weight()` y
  `SEGWIT_MARKER_FLAG_BYTES`.
- `pqc::ethereum`: constantes medidas en Sepolia (EIP-7976 calldata 64 gas/B;
  EIP-8037/2780 gas de transferencia 12 000 / 15 000 / 21 000 / 204 600) y
  constructor `EthParams::falcon_nist_eip7623()` con el suelo antiguo de
  40 gas/B para comparativas.

### Fixed

- `pqc::bitcoin`: el peso trataba el marker/flag SegWit como 4 WU/B y omitía
  el byte de longitud del scriptSig. Corregido a
  `weight = 4·base + witness + 2` con `base = 8 + compact(in) +
  Σ(36+4+1+scriptSig) + compact(out) + Σ(8+1+scriptPubKey)`. Validado con la
  tx real de testnet4 `824cd93d…`: 222 B, witness 107 B, weight 561 WU,
  vsize 141 vB (el modelo anterior daba 567 WU / 142 vB).

### Changed

- `pqc::ethereum`: suelo de calldata por defecto 40 → 64 gas/B (EIP-7976,
  Glamsterdam, medido en Sepolia: 64,04 gas/B para ceros y no ceros).
- `sim`: `ETH_BLOCK_GAS` 30 M → 200 M (gas limit medido en Sepolia) y
  `SCHEDULER_AGING_SLOTS` 1,0 → 0,25 (con 200 M gas/bloque el aging de 1 slot
  daba +23,2 % de p99 en Ethereum; 0,25 deja +7,2 %).

### Verificado en testnets

- Bitcoin testnet4: tx real P2WPKH `824cd93d…` (222 B, 561 WU, 141 vB)
  confirmada en el bloque 167818; 0 salidas P2MR en el último bloque
  (BIP-360 en draft).
- Solana devnet: 4 tx reales (285 B / 437 CU; 1364 B / 1463 CU; 1444 B /
  1543 CU; 4064 B / 4163 CU), rechazo a 4200 B (máx. 4096 B), frontera legacy
  1232/1233 B verificada por RPC, slot medido 0,237 s.
- Ethereum Sepolia: cadena 11155111, gas limit ~200 M, intervalo 12 s,
  calldata 64,04 gas/B, transferencias 12 000/15 000/21 000/~204 600 gas;
  sin envío firmado (sin fondos: faucets sin registro exigen mainnet o PoW).

### Emisión híbrida ML-DSA-87 (`g10_pqc_tx`, sin tocar `src/` de BTC/ETH/SOL)

- Nuevo módulo `attest`: sobre `G10PQC1`, mensaje canónico, digest SHA-256 de
  `(pk ML-DSA-87, firma ML-DSA-87, mensaje)` y payload de 39 B (72 B ASCII
  `G10PQC1:<hex>` para el memo UTF-8 de Solana).
- Nuevo bin `bin/g10_pqc_tx`: deriva la clave ML-DSA-87 y las claves
  clásicas con el crate `quantum-wallet` como dependencia de librería
  (`DilithiumKeyPair`, `generate_master_keys`, `classical_for`, `BitcoinTx`,
  `EthereumTx`, `rpc::*`, `address::*`); `src/` original queda intacto
  (0 cambios en `git status src/`).
- Bitcoin testnet4: tx híbrida con `OP_RETURN` `G10PQC1` + digest
  `f595df2b…30d043`, 241 B, 637 WU, 160 vB, fee 160 sat (1,0 sat/vB; antes
  1 000 sat / 7,09 sat/vB); confirmada en el bloque 167827.
- Solana devnet: tx con instrucción Memo (payload ASCII de 72 B)
  `3zXH8E2p…DMLez`, 241 B, fee 5 000 lamports (suelo del protocolo), 287 CU,
  slot 536087743, confirmada sin error.
- Ethereum Sepolia: tx EIP-1559 `0x28428d69…0ecffcd` (150 B, nonce 0, gas
  14 496, effectiveGasPrice 0,472 gwei, fee pagada 0,00000685 ETH) con digest
  en calldata; confirmada en el bloque 12 393 885. La primera tx
  (`0xf0055130…`) quedó pendiente al subir la base fee sobre su `maxFee` y se
  reemplazó con el mismo nonce usando las nuevas opciones `--eth-fee-mult` y
  `--eth-priority-wei` (1,6× y 0,01 gwei).
- Tests: 5 unitarios en `attest` (tamaños ML-DSA-87, payload binario/ASCII,
  verificación y manipulación) + 4 en el bin (layout memo, script OP_RETURN,
  vector de peso BTC de 561 WU, script P2WPKH); 61 tests de lib + 4 del bin +
  probe + integración en verde; fmt/clippy/doc con `-D warnings` limpios.

### Fases F2–F4: router sobre tx emitidas, Lemur+ y benchmark tetraédrico

- `router`/`bin/g10_route_receipt`: clasifica las 3 tx híbridas reales del
  recibo (BTC/ETH `AggregateBatch`, SOL `FastPath`); ratios deterministas
  1,062 / 1,114 / 0,435 (Solana ≤ 0,8, no se desacopla).
- Nuevo módulo `lemur` + `bin/g10_lemur_round`: backend de Aggregate Lemur+
  sobre árbol generador de G10 (9 aristas ⊆ 24); ronda de 8 192 firmantes
  con 57 344 B (≤ 56 KiB) y 7,75 s (≤ 7,75 s), verificación 0,29 s,
  multi-hop en 10 vértices / 3 niveles. Modelo paramétrico (ePrint 2026/2054).
- Nuevo módulo `tetra` + `bin/g10_tetra_bench`: implementa `T ≅ A4` como 12
  matrices monomiales 3×3 det +1 que preservan el tetraedro, embedding
  `diag(m,1)` en GL(4,Z), y benchmark de 8 192 claves/firmas ML-DSA-87 reales
  por variante (todas verificadas, 2 592 B / 4 627 B). Resultado: reducción
  de tamaño agregado 0,00 % y de tiempo 0,00 % (< 10 %); falsador FALSADO →
  `T` relegado a identidad geométrica.
- Tests: 71 lib (10 nuevos entre `lemur` y `tetra`) + 4 `g10_pqc_tx` + 3
  probe + 2 integración = 80 en verde; fmt/clippy/doc con `-D warnings`
  limpios.

## [Sin publicar] — 2026-12-22

G10 PQC optimizer: co-procesador de scheduling espectral para agregación PQC
(plan *ACTUALIZACION 22-12-26*, `crates/g10-pqc-optimizer`).

### Added

- `crates/g10-pqc-optimizer` (workspace propio, independiente del crate raíz):
  - `topology`: G10 planar maximal de 10 vértices y 24 aristas con
    `planarity_check()` (16 caras, sistema de rotación, Euler = 2).
  - `laplacian`: Laplaciano ponderado, Fiedler, λ2 y resistencia efectiva
    (nalgebra); λ2 uniforme = 1,873710 verificado en tests.
  - `control_loop`: bucle 0,1 Hz con `tokio::time::interval(10 s)`, relajación
    a φ⁻¹, doble buffer (`SharedState` + generación atómica) y despertar
    anticipado por caída de λ2 o nivel de agua de la cola.
  - `router`: `FastPath` / `AggregateBatch` / `AggregateAsync` según R_ij y
    cadena; clave de scheduling con resistencia y distancia de Fiedler.
  - `pqc::bitcoin`: peso P2MR (BIP-360) calibrado contra el ejemplo publicado
    103 + 32·m; P-521, SHRINCS stateful/stateless; falsador económico de
    agregación de UTXOs (≥ 30 %).
  - `pqc::ethereum`: coste amortizado de lote SNARK hash-based; break-even
    N = 3, objetivo 20 % en N = 4, desactivación si amortizado > 2× FastPath
    (N = 1); Lemur+ para multifirma lattice.
  - `pqc::solana`: ventanas vectorizadas con límite 4 096 → 8 192 B
    (SIMD-0742), costes CU (Falcon-512 183 k → 21 394 con SIMD-0714),
    Lemur+ asíncrono fuera del slot (19,4 slots), ratio Aggregate/FastPath.
  - `sim` + `bin/g10_sim`: simulador determinista de 10 000 tx con las tres
    configuraciones (sin G10 / solo scheduling / G10 + agregación), matriz de
    falsadores y exportación JSON.
- CI de `.github/workflows/ci.yml`: job `g10` (fmt, clippy -D warnings, test,
  doc -D warnings y smoke de `g10_sim`).

### Notas

- Falsadores que fallan y se documentan como hallazgos: agregación de entradas
  en Bitcoin con SHRINCS (< 30 % de ahorro de vbytes) y agregación asíncrona
  de Solana (no reduce CU de la ruta crítica ni el ledger).
- El scheduler usa envejecimiento de 1 slot: con prioridad estricta el falsador
  de p99 de Ethereum falló (+108,8 % a ρ = 0,70).

## [Sin publicar] — 2026-12-11

GUI (Tauri 2 + Yew): modelo de custodia y firma en modo air-gap manual.

### Added

- `GUI/src-tauri`: comandos `prepare_signature` y `verify_signature`. La GUI
  escribe `intents/pending_signature.json` (mensaje + wallet, sin seed) y
  verifica con el sidecar `qwallet-testnet verify`; las firmas válidas se
  archivan en `intents/signed_<ts>.json`.
- `GUI/ui`: página «Firma» (air-gap manual). La GUI no recibe ni guarda la seed
  en ningún punto del flujo.
- `AUDIT_SCOPE.md` §10: modelo de custodia (D vigente, B como objetivo), dónde
  vive la seed y qué garantiza el flujo.
- `.github/workflows/gui-release.yml`: CI de la GUI en la raíz del monorepo
  (lint + tests + paquetes deb/rpm/AppImage, dmg y msi/nsis) con binarios
  precompilados de trunk y tauri-cli.

### Changed

- `qwallet-testnet init --seed-stdin`: importa una seed existente por stdin
  (96 hex chars), nunca por argv. Lee una línea, no hasta EOF (evita el bloqueo
  cuando el emisor mantiene el pipe abierto).

## [Sin publicar] — 2026-12-10

Revisión de código previa a la auditoría. Sin cambios en derivación de claves,
direcciones P2MR ni firmas.

### Fixed

- `src/chains/bitcoin.rs`: los varints de serialización usaban `len as u8` y
  truncaban scripts o elementos witness de ≥253 B (tx corrupta en silencio).
  Ahora usan `compact_size()`; dos tests nuevos cubren script de 253 B y
  sighash con output de 253 B.
- `src/wallet/keystore.rs`: los parámetros Argon2 se leían del fichero sin
  límites (un keystore manipulado podía pedir 4 GiB o millones de iteraciones).
  Se validan al cargar (≤1 GiB, ≤64 iteraciones, ≤16 hilos).

### Security

- Keystore: clave derivada y plaintext descifrado en `Zeroizing`.
- Shamir: `Debug` de `Share` redactado (x y longitud, nunca los bytes);
  `combine` sin `expect` en el bucle; `verify_shares` zeroiza el secreto.
- Android JNI: los 8 `unwrap()` sobre `JNIEnv` sustituidos por `match`/`let-else`
  que devuelven `null`; seed < 48 B rechazado. Compila con
  `cargo check --target aarch64-linux-android --lib -D warnings`.

### Changed

- Eliminada la dependencia opcional `jni` sin uso (el target android la aporta).
- `sign_with_classical` documentado como tag HMAC, no firma de cadena.

### Docs

- `AUDIT_SCOPE.md` §9: limitaciones conocidas (HD no BIP32, CompactSize,
  Android, pedantic, unwrap en rutas constantes) y versión 0.7.0.
- `README.md`: aviso de derivación no BIP32 y estado de la característica HD.

## [0.7.0] — 2026-12-09

CLI: firma con la clave BTQ para las compras del programa de puntos.

### Added

- `qwallet-testnet sign --btq`: firma un mensaje con la clave BTQ ML-DSA-87
  (`QuantumWallet BTQ ML-DSA-87 keygen`), la dueña de la dirección P2MR, y
  emite `Public key (2592 bytes)` + `Signature (4627 bytes)`. Sin el flag, el
  comando sigue firmando con la clave maestra (comportamiento sin cambios).
- Artefacto de release 0.7.0 (linux-x86_64) con `SHA256SUMS` y firmas GPG.

### Notes

- Cambio aditivo: no altera derivación de claves, direcciones P2MR ni PSBT.
  Suite de la cartera: 187/187.
- El programa de puntos (sidecar `points/`) usa este flag para el flujo
  challenge → firma → authorize → compra.

## [0.6.0] — 2026-12-02

Migración de consenso a **BTQ Core v0.6.0-testnet (Dilithium5-only, fresh
genesis)**. ⚠️ BREAKING: las firmas P2MR pasan de ML-DSA-44 (Dilithium2) a
**ML-DSA-87 (Dilithium5)** — pubkey 2 592 B, firma cruda 4 627 B (+1 de
sighash). Claves y direcciones derivadas con 0.5.0 no son válidas en la nueva
testnet de BTQ.

### Changed

- `BtqDilithiumKeyPair` y todas las rutas P2MR (`src/btq.rs`, multisig, PSBT,
  `src/tx/btq.rs`, CLI `sign-raw-p2mr`) usan ML-DSA-87.
- Domain tag de derivación BTQ: `QuantumWallet BTQ ML-DSA-87 keygen`; las
  claves derivadas de un mismo seed cambian respecto a 0.5.0.
- WIF BTQ: SK expandida 4 896 B + PK 2 592 B; witness single-key 2 596 B.
- `doc-btq/DILITHIUM_PSBT_DESIGN.md` v1.1 y documentación de auditoría
  (`AUDIT_SCOPE.md`, `SECURITY.md`, `THREAT_MODEL.md`) alineadas a v0.6.0.

### Added

- Evidencia on-chain ML-DSA-87 P2MR (receive + spend confirmados en BTQ
  v0.6.0-testnet): `docs/evidence/btq-dilithium5-p2mr-validated.md`.

## [0.5.0] — 2026-11-20

Release de cierre de fases testnet: **"listo para auditoría"**, NO
mainnet-ready. Mainnet sigue bloqueado en el CLI hasta auditoría externa.

### Added

- **Fase 1.1 — Aislamiento de claves clásicas por red**: `classical_for(network)`
  con paths BIP-44/84 (BTC m/84'/coin'/0'/0/0, ETH m/44'/60'/0'/0/0,
  SOL m/44'/501'/0'/0/0, BTQ m/44'/coin'/1'/0/0). ⚠️ BREAKING: todas las
  addresses P2WPKH/ECDSA cambian respecto a versiones anteriores; P2MR no cambia.
- **Fase 1.2 — HD Dilithium**: derivación determinista ML-DSA desde seed con
  vectores de test (`src/hd_dilithium.rs`, feature `hd-dilithium`).
- **Fase 1.3 — CI**: GitHub Actions (build + test + clippy `-D warnings` +
  fmt + `cargo audit`).
- **Fase 2 — BTQ multisig + PSBT**: hoja acumuladora m-of-n Dilithium,
  addresses P2MR (witness v2, bech32m), sighash BIP-342 epoch 0x00, control
  block 0xc1, witness en orden reverso; PSBT con typed fields BTQ
  (0x19/0x1A/0x1B); cliente RPC de nodo (`btq_node.rs`) con las formas de
  respuesta reales de btq-core v0.5.0. Validado end-to-end en testnet con
  tx 2-of-3 financiada y confirmada on-chain; interop byte-match contra nodo
  real (`tests/btq_interop_tests.rs`).
- **Fase 3 — Monitoreo PQ**: evaluación de exposición cuántica por cadena
  (BTC script types, ETH nonce, SOL pubkey expuesta) con reportes y alertas
  de migración (`src/monitoring.rs`).
- **Fase 3 live — Monitoreo en vivo**: `monitoring::live` con clientes
  read-only Esplora (BTC), JSON-RPC (ETH/SOL) y UTXOs BTQ; `Reporter` que
  persiste `~/.qwallet/reports/YYYY-MM-DD.{json,txt}` y alerta si hay fondos
  en direcciones PQ-vulnerables. Nuevo subcomando CLI `qwallet-testnet monitor`
  (pensado para cron cada 6 h). 10 tests nuevos + test live env-gated
  (`MONITOR_LIVE=1`).
- Documentación de seguridad: `SECURITY.md`, `THREAT_MODEL.md`,
  `AUDIT_SCOPE.md`, `docs/ROADMAP.md`, `docs/FASES_IMPLEMENTADAS.md`.

### Changed

- `refactor(gf256)`: Add/Sub en GF(2^n) implementados como BitXor
  (semántica correcta de característica 2; elimina falso positivo clippy).
- CLI `send`: `BtqSource` explícito (`--from auto|p2mr|p2wpkh`) con fallback
  P2WPKH→P2MR; validación temprana de address destino; mainnet rechazado.
- Dependencias revertidas a versiones estables (lockfile).

### Security

- **Purga de historial de seeds**: los `pq_seed.hex` (seeds reales de prueba,
  48 B) y backups que estuvieron publicados en el historial fueron
  eliminados por reescritura completa (filter-branch). Verificado: ningún
  commit contiene `pq_seed*`, `wallets/` ni `backups/`.
- `.gitignore` endurecido: `/wallets/`, `/backups/`, `*.hex`, `pq_seed*`,
  `*.tar.gz.gpg` — el material de wallet no puede re-commitearse.
- **Rotación + barrido**: wallet `qw-rotated` con seed fresco (2026-11-19);
  fondos de addresses comprometidas barridos el 2026-11-20 (BTQ testnet tx
  `e6f51634…`, BTC testnet4 tx `dafc36d4…`). Los seeds antiguos se consideran
  comprometidos permanentemente. Detalles en `SECURITY.md`.

### Known limitations

- Mainnet no soportado operativamente (requiere auditoría + nodo mainnet).
- Android JNI es stub con StrongBox **simulado** (keypair en software).
- Sin iOS, sin GUI desktop, sin recovery flow de usuario final.
- PSBT: solo una hoja TapTree; sin annex; account=0 en la mayoría de paths.
- ~~`doc-btq/DILITHIUM_PSBT_DESIGN.md` pendiente~~ → redactado (normativo v1,
  ver `AUDIT_SCOPE.md` §8).

## [0.4.0] — 2026-10-29

- CLI testnet público, artefactos firmados en `dist/`.
- Derivación clásica previa al aislamiento por red (addresses distintas a
  v0.5.0; el binario 0.4.0/0.5.0-pre-1.1 en `dist/` permite barrer fondos
  antiguos si hiciera falta).