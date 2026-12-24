# Resultados G10 — plan 22-12-26 v8 (G10-TALUS: Tee/Mpc, fases 0–4)

Fecha: 24-12-2026. Base: `7f1f331` (plan v7). Plan ejecutado:
`ACTUALIZACION 22-12-26.md` (15 264 B). Máquina: 2 vCPU, sin hardware TEE.
Evidencias reales en `evidence/`.

## 1. Repositorio de referencia y quickstart

- Clon `codebat-research/talus` en `0df74b8` (v0.1.0; crates talus-core,
  talus-mpc, talus-bench; sin talus-tee).
- `cargo run --release -p talus-mpc --example quickstart -- --t 3 --n 5
  --level 87 --iter 2` (ML-DSA-87, 3-de-5, 2 vCPU):
  - keygen dealer-free: 1,1 s, pk 2 592 B.
  - firma 1: preprocess 58,6 s (2 intentos brutos, el fallido es
    instantáneo en el atajo de un proceso), online ronda 1 + ronda 2: 0,0 s
    en el log (resumen: 3,1 ms de media en proceso), firma 4 627 B,
    verify accepted, tampered rejected.
  - firma 2: preprocess 58,0 s (2 intentos), online 3,1 ms media global;
    total 117,7 s para 2 firmas.
  - Esto confirma el diseño actual: **dos rondas online** y preprocesamiento
    offline dominante (~58 s por firma en 2 vCPU).
- `cargo test --release -p talus-core -p talus-mpc`: **205 passed, 0 failed,
  15 ignored** (test-fast). Incluye `acvp.rs`:
  `test_acvp_keygen`, `test_acvp_siggen_internal`, `test_acvp_sigver_internal`
  OK (subconjunto de 255 casos NIST ACVP de los 615 del repo), y tests de
  blame/corrupción: `cef_adder::a_corrupt_carry_and_is_detected`,
  `cef_and::corrupt_opening_share_is_detected_and_blamed`,
  `dkg::open_checked_detects_corrupt_share`,
  `open_b::corrupt_share_is_detected_and_blamed`,
  `blame::*` (firmas ligadas a sesión, identidad, escape imposible).
  Evidencias: `g10_talus_quickstart87.txt`, `g10_talus_testfast.txt`.

## 2. Capa de integración G10-TALUS (`g10_talus_engine`)

Binario nuevo en `confium-layer/src/bin/g10_talus_engine.rs` con dos perfiles
y las comprobaciones de las fases 0, 1 y 4:

### Fase 0 — BCC (falsador: ~31,7 % ML-DSA-65)
Medido con `preprocess_batch` de confium (lote de 256 candidatos):
- ML-DSA-65: 834 intentos → **30,70 %** (esperado 31,7 %).
- ML-DSA-87: 661 intentos → **38,73 %** (esperado 39,1 %).
Dentro de rango; `phase0_bcc.ok=true`.

### Fase 1 — reparto/DKG y pk
- Tee: `dealer_keygen` con clave expandida reproduce pk original byte a byte.
- Mpc: `dealer_free_keygen` 3-de-5; la firma se verifica con `coord.pk`
  (ml-dsa 0.1.3 y fips204 0.5.2) → `phase1_dkg_pk_match {tee:true, mpc:true}`.

### Fase 2 — perfil TEE (confium talus one-round, enclave modelado)
- dealer 2,267 ms; preprocess_batch(16) 19,643 ms (48 intentos BCC); online
  **5,947 ms**; pk 2 592 B, firma 4 627 B; verify ml-dsa 0.1.3=true,
  fips204 0.5.2=true.
- Cap N=3 consumido y 4.ª firma bloqueada (`blocked_after_cap=true`).
- Refresh proactivo confium (`refresh.rs`): 5,574 ms; share cambia; pk
  preservada; `tee_profile.ok=true`.
- **TEE real no disponible**: no existen `/dev/sgx_enclave`, `/dev/sev` ni
  `/dev/nitro_enclaves`; no se simula atestación ni se presenta el perfil
  como TEE hardware. `tee_hardware={sgx:false, sev:false, nitro:false}`.

### Fase 3 — perfil MPC real (talus-mpc v0.1.0, dos rondas online)
- keygen dealer-free: 813,587 ms.
- preprocess: **55 583 ms** (1 intento BCC); online (dos rondas agregadas):
  **2,085 ms**; pk 2 592 B, firma 4 627 B.
- verify interno=true, ml-dsa 0.1.3=true, fips204 0.5.2=true, mensaje
  alterado rechazado=true.
- Refresh proactivo `talus_mpc::refresh_shares` (HJKY95 zero-reshare de
  s1/s2): 2,296 ms; pk preservada; `mpc_profile.ok=true`.
- La tolerancia a T−1 corruptas se apoya en la suite del crate (205 tests
  con blame/corrupción, ver arriba); no se ha ejecutado un experimento de
  corrupción end-to-end con red, solo tests de referencia.

Fixtures externos: `verify87_both` acepta ambas firmas (Tee y Mpc) con
ml-dsa 0.1.3 y fips204 0.5.2 y rechaza mensaje alterado. `all_ok=true`.

## 3. Fase 4 — gestión de claves

- En esta capa: cap N=3 (prueba de bloqueo), refresh proactivo que preserva
  pk en ambos perfiles y firmas verificadas tras refresh (v7: 2-de-3
  3,977 ms; 3-de-5 9,912 ms; y aquí Tee 5,574 ms / Mpc 2,296 ms).
- Blame: `g10_threshold_with_refresh` (v7) identifica al firmante desviado
  por subconjuntos; en talus-mpc existe `blame.rs` con tests que pasan;
  `nonce_ledger.rs` impone `q_s_cap` en `TalusSession::sign`.
- Pendiente de producción: cap/refresh/blame del perfil Tee confium siguen
  siendo capa G10; la rotación de Tee preserva pk (share refresh), no es
  reemplazo completo de clave; falta test determinista post-rotación tipo
  vultisig y auditoría.

## 4. Integración BTC/ETH/SOL: tamaños y correcciones de hechos

Medido solo aritmética de tamaños; no se enviaron transacciones nuevas:

- **Bitcoin**: firma 4 627 B + pk 2 592 B = **7 219 B** de witness; cabe de
  sobra en el límite de peso de bloque (4 000 000 WU). Pero **no hay
  verificación nativa de ML-DSA en mainnet**. El plan mezcla "Taproot
  witness v2": witness v2 es **BIP-360 P2MR** (draft, no activado), que
  elimina el key-path y **no añade firmas PQ**; las hojas tapscript con byte
  de algoritmo 0xc2 (SHRINCS/BIP-340) son prototipos en regtest, no ML-DSA
  estándar. El patrón operativo sigue siendo digest G10PQC1 on-chain (39 B)
  + prueba/firma off-chain, o un futuro soft fork.
- **Ethereum**: calldata de pk+firma = 7 219 B × 16 gas/B (EIP-2028,
  byte no nulo) = **115 504 gas**, ya **5,5×** una transferencia ECDSA
  (21 000 gas). La verificación ML-DSA on-chain no está desplegada
  (EIP-8051 y EIP-8355 son drafts) y no se ha medido en EVM; el falsador
  ">10× ECDSA" no se puede cerrar aquí, pero solo el calldata ya se acerca
  al umbral y la verificación en bytecode sería mucho mayor. La cifra del
  plan "~7 M gas para 4 627 B a 64 gas/B" no corresponde al modelo actual
  de calldata de Ethereum (16 gas/B no nulo; 7 M gas/64 ≈ 109 KB, tamaño de
  una prueba Dovetail, no de una firma).
- **Solana**: la corrección al plan es de nombres: **v2 = SIMD-0759**
  (mergeado 17-dic-2026, byte de versión 0x82, ML-DSA; una firma ML-DSA-44
  ocupa 3 734 B con pk); **8 192 B = SIMD-0742** (draft que sube v1 de
  4 096 a 8 192; legacy/v0 siguen en 1 232 B; Agave 5.0.0-alpha.2 en
  edgenet ya soporta ambos). Con ML-DSA-87, firma+pk = 7 219 B deja solo
  **973 B antes de overhead** de cabeceras/mensaje; cabe ajustado en v2 de
  8 192 B pero no se probó una tx real ML-DSA-87 (sí ML-DSA-44 en edgenet
  según la documentación). Alternativa robusta: digest de 32 B on-chain +
  firma off-chain.

`integration_size_check.ok=true`; ningún dato se presenta como tx enviada.

## 5. Correcciones y límites respecto al plan v8

- "Implementar TALUS-TEE real (SGX/SEV/Nitro)": **no ejecutable aquí** por
  ausencia de hardware/dispositivos; el perfil implementado es el modelo
  software de confium, etiquetado como tal.
- "TALUS v4/v5 dos rondas": confirmado en el quickstart y en talus-pqc.org;
  el módulo talus de confium es una variante de **una** ronda con enclave
  software, no el perfil MPC de la especificación.
- El BCC del plan cita ~31,7 % para ML-DSA-65: medido 30,70 %; ML-DSA-87
  38,73 % (esperado 39,1 %).
- `acvp-vectors` verifica 255 de 615 casos (keyGen/sigGen interno
  determinista/sigVer interno) y pasa; no son los 615 completos ni una
  auditoría.
- No se usa TALUS con claves reales; sin auditoría; ataque ePrint 2026/1386
  y correcciones v4/v5 son la referencia de riesgos.

## Matriz BIQF actualizada

| pieza | estado | evidencia / límite |
|---|---|---|
| G10-TALUS Tee (confium software) | [E] 5,9 ms online, 19,6 ms pre16; refresh 5,6 ms; cap OK | enclave software; no TEE real; no producción |
| G10-TALUS Mpc (talus-mpc) | [E] 55,6 s preproceso, 2,1 ms online 2 rondas, verify doble | preproceso offline muy caro en 2 vCPU; 205 tests; no auditoría |
| BCC | [E] 30,70 % (65), 38,73 % (87) | falsador fase 0 PASA |
| DKG/Shamir | [E] pk coincide / firmas verifican | Tee y Mpc |
| cap/refresh/blame | [E] cap bloquea, refresh preserva pk, blame identifica | cap/blame Tee en capa G10; Mpc trae nonce ledger/blame/refresh |
| ACVP | [E] 255 casos OK dentro de 205 tests | subconjunto, no 615 |
| integración BTC/ETH/SOL | [E] tamaños; [X] nativa | BTC sin ML-DSA nativa; ETH calldata 5,5× ECDSA y sin precompile; SOL v2 8 192 ajustado (973 B antes de overhead) |
| Dovetail 16 núcleos | [C] pendiente | sin host de 16 núcleos |
| TALUS-TEE real | [C] sin hardware | no hay SGX/SEV/Nitro aquí |

## Calidad y evidencia

- confium-layer: nuevo bin `g10_talus_engine`; fmt y clippy `-D warnings`
  limpios (dependencia `sha2` no usada eliminada).
- talus quickstart y test-fast en release: exit 0; 205 tests OK.
- Crate G10 principal: `src/` y `Cargo.lock` sin cambios.
- `src/` del crate raíz: 0 cambios.
- Evidencia nueva: `g10_talus_engine.{json,rs}`,
  `g10_talus_engine_tee.txt`, `_mpc.txt`, `_tee_verify.json`,
  `_mpc_verify.json`, `g10_talus_quickstart87.txt`,
  `g10_talus_testfast.txt`.

## Pendientes

- Hardware TEE real (SGX/SEV-SNP/Nitro) y atestación remota: no disponible.
- Host de 16 núcleos para Dovetail (≤5 s) y para medir TALUS-MPC con red
  real (hoy 55,6 s de preproceso en 2 vCPU, offline).
- Threshold de producción: qp 2-de-3 es candidato (GPL-3.0, fuera de
  master, auditoría HashCloak declarada); confium/TALUS siguen prototipo;
  añadir test determinista post-rotación y reemplazo de clave tras blame.
- Verificación ML-DSA nativa en Bitcoin/Ethereum/Solana depende de cambios
  de consenso/precompiles no desplegados.
