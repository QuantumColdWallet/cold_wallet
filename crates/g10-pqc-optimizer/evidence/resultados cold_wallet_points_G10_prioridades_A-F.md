# Resultados G10 — plan 22-12-26 v3 (prioridades A–F)

Fecha: 23-12-2026. Base: `716d052` (prioridades 1–4). Plan ejecutado:
`ACTUALIZACION 22-12-26.md` (10 245 B). Máquina: 2 vCPU, sin AVX-512.
Salidas reales en `crates/g10-pqc-optimizer/evidence/` (copias JSON en el
Escritorio). `src/` del crate raíz `quantum-wallet`: 0 cambios.

## Prioridad A — pipeline de preprocesamiento TALUS y coste amortizado

Implementado `talus-layer/src/bin/g10_talus_pool.rs` (`g10_talus_pool`):
hilo productor que ejecuta `preprocess_one` (intentos BCC) y encola entradas
en un `sync_channel` acotado; consumidor que firma cada mensaje con
`mpc_online_sign` y verifica. Ejecución real `--sign 2 --pool 1`
(`evidence/g10_talus_pool.json`, fixture `g10_talus_pool.txt`):

| magnitud | valor real (2 vCPU) |
|---|---:|
| keygen 3-de-5 ML-DSA-87 | 1 209,416 ms |
| preprocesamiento entrada 1 / 2 | 99 006,009 ms / 101 060,433 ms |
| intentos BCC por entrada | [1, 1] |
| tiempo hasta la 1.ª firma | 99 008,798 ms |
| firma online (2 firmas) | 11,295 ms / 4,270 ms (media 7,782; máx 11,295) |
| tiempo total de pared (2 firmas) | 200 076,305 ms |
| espera del consumidor (pool vacío) | 200 048,594 ms |
| **coste amortizado por firma (2 vCPU)** | **100 033,221 ms** |
| **extrapolado a 8 vCPU (escalado lineal 4×)** | **25 008,305 ms** |
| falsador 8 vCPU ≤ 50 ms | **false (FALLA)** |
| firmas verificadas interna + `ml-dsa 0.1.3` | true (2/2) |

Lectura:
- El pipeline funciona (pool en segundo plano, consumo online, firmas FIPS
  204 verificadas), pero **cada entrada BCC se consume una sola vez**: el
  coste amortizado por firma es el coste de preprocesar una entrada. En
  2 vCPU es ~100 s/firma; aun suponiendo escalado lineal perfecto a 8 vCPU
  (4×) sería ~25 s/firma, **500× por encima del umbral de 50 ms**. Para
  cumplir 50 ms haría falta un factor ~2 000× sobre el coste medido en
  2 vCPU.
- No hay 8 vCPU en esta máquina; el valor de 8 vCPU es una extrapolación
  optimista, no una medición. Aun así, el margen es tan grande que la
  conclusión es robusta: **TALUS-MPC no es viable para firmas de alta
  frecuencia** con el preprocesamiento actual; queda limitado a custodia u
  operaciones umbral esporádicas con un pool preaprobado.
- BCC: el README del repo da tasa modelo 0,3912 para ML-DSA-87 (0,4321
  ML-DSA-44; 0,3166 ML-DSA-65), no ~32 % como decía el plan; con ~39 %
  se esperan ~2,6 intentos por entrada. En estas dos entradas salió 1
  intento en ambas (suerte; el quickstart con semilla 12345 necesitó 5).
  Los intentos fallidos de la simulación son baratos por el atajo en
  claro; el coste dominante es la entrada válida.
- El falsador de la prioridad A ("si el coste amortizado por firma supera
  50 ms en 8 vCPU, TALUS-MPC no es viable para alta frecuencia") **se
  cumple en el sentido negativo**: el coste estimado está muy por encima;
  TALUS-MPC queda para custodia, no para alta frecuencia.

## Prioridad B — TALUS-TEE y seguridad de TALUS

- Comprobación del repo (`evidence/g10_talus_repo_checks.json`):
  - `main` = `0df74b8` (2026-12-07); ramas remotas: `gh-pages`, `main`,
    `release/refactor`; tag `v0.1.0` sin assets de release.
  - Crates en `main` y `release/refactor`: solo `talus-core`, `talus-mpc`,
    `talus-bench`. **No hay crate `talus-tee`** en ninguna rama ni release;
    no se puede medir TALUS-TEE (0,41 ms online del paper) con el código
    publicado. TALUS-MPC es la única ruta operativa disponible.
- Ataque de recuperación de clave: **ePrint 2026/1386** (Guilhem Niot,
  PQShield, 7-jul-2026). Ataca las versiones arXiv **v1–v2**: (1) los
  Feldman commitments `A·s1,i` son invertibles porque `A` es
  izquierda-invertible (Gaussian elimination), recuperando `s1` de la
  difusión de DKG; (2) al eliminar el rejection sampling que protege `s2`,
  cada firma filtra una ecuación lineal ruidosa en `s2` (recuperación
  tras cientos de millones de firmas).
- Respuesta en el commit usado `0df74b8`: README (Acknowledgements) dice
  que **v4 eliminó los Feldman commitments** (`talus-mpc/src/dkg.rs`:
  Dealer-free DKG sin Feldman VSS) y que **v5 cierra el ataque de reuso
  cruzado de nonces** de Jo ligando cada entrada preprocesada a un grupo
  de firma. El código conserva la hipótesis adicional sobre fuga de `s2`
  y un límite de firmas por clave con ledger de nonces (rotación). Aun así
  TALUS es un prototipo de investigación **sin auditoría independiente**;
  no debe usarse en producción sin revisión criptográfica propia.

## Prioridad C — Dovetail on-chain con la cifra corregida

- (a) Tamaños con **claves distintas** confirmados: `distinct_keys` =
  `signers` en los cuatro lotes (256/512/1024/8192), `verified=true`;
  `evidence/g10_dovetail_sizes.json` marca `distinct_keys_verified=true`.
  Pruebas: 108 136 B (256), 109 681 B (512), 109 612 B (1024), 113 080 B
  (8192). La prueba no escala linealmente; 4 627 B es la firma ML-DSA-87
  individual.
- (b) Patrón operativo recomendado (actualizado en
  `g10_dovetail_sizes.json`): **híbrido**:
  - por defecto **G10PQC1 (39 B) on-chain + prueba completa off-chain** en
    recibo/capa de datos (coste mínimo, verificable por cualquiera);
  - **prueba completa en calldata de Ethereum** para lotes pequeños/
    medianos (≤8 192): ~6,92–7,24 M gas a 64 gas/B (estimación; no incluye
    costes reales de calldata tras EIP-7623 ni verificación on-chain);
    viable si el pagador lo asume y el lote justifica el ahorro de firmas
    individuales.
- (c) En Bitcoin el patrón es **siempre digest on-chain + prueba
  off-chain**: 108 KB en witness superaría con holgura el peso económico de
  una tx estándar (límite de bloque 4 MW; no es viable publicar la prueba
  completa por coste).
- Falsador de tiempo (prove de 8 192 firmas ≤ 5 s en 8 vCPU): en 2 vCPU el
  prove real es 43,489 s; no hay 8 vCPU para medirlo. El falsador de
  tamaño de la prioridad C ("256 > 2 MB ⇒ solo off-chain") **no se
  cumple**: 108 KB << 2 MB.

## Prioridad D — HD con garantías de memoria

- Backend ya integrado en `hd-layer/` (`vendor/qp-*` 4.1.1) con las
  garantías activas:
  - `SensitiveBytes32`/`SensitiveBytes64` derivan `ZeroizeOnDrop` y **no**
    implementan `Clone`; `Keypair` y `SecretKey` no implementan `Clone`
    (el material secreto solo se mueve; duplicarlo exige `to_bytes()`/
    `from_bytes()` explícito).
  - `SecretKey` deriva `ZeroizeOnDrop`; las rutas se validan antes de
    PBKDF2/HMAC con `MAX_DERIVATION_DEPTH=16` y
    `MAX_DERIVATION_PATH_BYTES=256`.
  - Tests nuevos en hd-layer: rechazo de ruta de 17 segmentos y de ruta
    >256 bytes, además de derivación determinista/verificación
    independiente; **4/4 tests pasan**.
  - Auditorías en el repo upstream: `audits/hashcloak-audit.pdf` y
    `audits/Neodyme-Audit.pdf`; evidenciado en
    `evidence/g10_qp_memory_guarantees.json`.
- Sigue siendo **solo derivación endurecida** (no watch-only). El wrapper
  G10 no guarda ni clona la semilla; la mnemónica de prueba es el vector
  público BIP-39.

## Prioridad E — verificación independiente de fast-ml-dsa

Añadida la verificación con **fips204 0.5.2** además de **ml-dsa 0.1.3** en
`sign-layer` (`g10_sign_individual --json`; evidencia
`g10_sign_individual.json`):

| magnitud | valor (AVX2, 2 vCPU) |
|---|---:|
| keygen | 411,366 µs |
| firma caliente | **174,637 µs** |
| firma fría desde semilla | **639,663 µs** |
| verify | 406,473 µs |
| pk / firma | 2 592 B / 4 627 B |
| verificación `fast-ml-dsa` | true |
| verificación independiente `ml-dsa 0.1.3` | **true** |
| verificación independiente `fips204 0.5.2` | **true** |
| mensaje alterado rechazado (ambos verificadores) | true |
| fixture releído y verificado | true |
| umbral firma ≤ 1 ms | **PASA** |

Falsador de prioridad E: las firmas de fast-ml-dsa son aceptadas por dos
verificadores FIPS 204 independientes; **PASA**. Test 1/1.

## Prioridad F — RutticeQCD / observables (opcional)

No ejecutada en esta ronda. Queda pendiente como falsador de consistencia
de la capa de identidad `T`; no bloquea firma, agregación ni HD.

## Matriz BIQF actualizada

| pieza | estado | evidencia / puente faltante |
|---|---|---|
| TALUS-MPC ML-DSA-87 | [E] online 4,38 ms; [E] offline 99–101 s/entrada; [X] amortizado ≤50 ms en 8 vCPU (extrapolado 25 s) | pool g10_talus_pool; limitado a custodia/alta latencia |
| TALUS-TEE | [E] solo paper (0,41 ms) | sin crate en main/release/refactor; no medible |
| TALUS seguridad | [C] ataque ePrint 2026/1386 a v1–v2; v4/v5 responden; sin auditar | revisar antes de producción; hipótesis s2 y cap por clave |
| Dovetail ML-DSA-87 | [E] real, claves distintas | 108–113 KB; híbrido G10PQC1 / calldata; Bitcoin solo digest |
| qp-rusty-crystals-hdwallet | [E] integrado, garantías de memoria | 4 tests; SensitiveBytes no Clone/ZeroizeOnDrop; solo endurecida |
| fast-ml-dsa ML-DSA-87 | [E] verificado por `ml-dsa 0.1.3` y `fips204 0.5.2` | 174,6 µs caliente; ≤1 ms PASA |
| RutticeQCD / GEM+CSM | [E] literatura | prioridad F opcional no ejecutada |
| T como optimizador | [X] falsado 0,00 % | se mantiene como identidad [C] |

## Verificación de calidad

- `hd-layer`: 4/4 tests; `sign-layer`: 1/1 test; `talus-layer`: 1/1 test
  (más los binarios de benchmark/pool compilados y ejecutados).
- `cargo fmt --check` y `cargo clippy --all-targets -- -D warnings` en las
  tres capas (se re-verifica al cierre).
- Crate G10 principal: `src/` y `Cargo.lock` sin cambios; solo exclusiones
  de workspace para vendorizados/capas. Los 85 tests de la ronda anterior
  siguen vigentes sin recompilar Dovetail.
- Evidencia nueva: `g10_talus_pool.json`, `g10_talus_pool.txt`,
  `g10_talus_repo_checks.json`, `g10_qp_memory_guarantees.json`,
  `g10_dovetail_sizes.json` actualizado, `g10_sign_individual.json`/`.txt`
  actualizados.

## Pendientes / recomendaciones

- TALUS-MPC: usar solo como custodia umbral de baja frecuencia; para alta
  frecuencia no es viable con el preprocesamiento actual (25 s/firma
  extrapolado en 8 vCPU). Si aparece `talus-tee`, medirlo; revisar la
  seguridad (ePrint 2026/1386) antes de cualquier uso real.
- Dovetail: decidir por lotes si se publica prueba completa en calldata
  (Ethereum pequeños/medianos) o solo G10PQC1; Bitcoin siempre digest.
- RutticeQCD (prioridad F) queda pendiente si se quiere el observable de
  simetría S4.
