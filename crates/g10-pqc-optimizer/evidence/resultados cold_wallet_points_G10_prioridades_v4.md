# Resultados G10 — plan 22-12-26 v4

Fecha: 23-12-2026. Base: `07c7da7` (prioridades A–F). Plan ejecutado:
`ACTUALIZACION 22-12-26.md` (6 268 B, prioridades 1–5).
Máquina: 2 vCPU, sin AVX-512. Salidas reales en `evidence/`.

## 1. Prioridad 1 — rastreo de talus-tee

- Clon completo del repo `codebat-research/talus` (26 commits, ramas
  `gh-pages`, `main`, `release/refactor`, tag `v0.1.0` sin assets).
- Búsqueda en todo el historial:
  - crates en `main` y `release/refactor`: solo `talus-core`, `talus-mpc`,
    `talus-bench`; **no hay `talus-tee`**.
  - 0 commits con la cadena `talus-tee`; 0 rutas de crate TEE (la única
    coincidencia de "tee" es `crates/talus-mpc/src/protocol/committee.rs`,
    subcadena de "committee").
  - crates.io: `talus-tee does not exist`.
  - issues/PRs: ninguno menciona TEE (el PR #5 solo habla de comités
    ML-DSA-65).
- Conclusión: el paper y el writeup NIST describen cuatro crates, pero el
  repositorio público no contiene `talus-tee` en ninguna rama, tag, release
  ni commit. **No se puede compilar ni medir TALUS-TEE**; no se contactó al
  equipo (sin canal proporcionado). Evidencia: `g10_talus_tee_search.json`.
  Queda pendiente si Codebat lo publica o responde.

## 2. Prioridad 2 — Dovetail en hardware multi-núcleo

No hay acceso a un host de ≥8 vCPU (la máquina tiene 2 vCPU); se midió el
escalado real 1→2 hilos y se etiqueta la extrapolación como tal:

| hilos | prove 8192 (s) | verify (s) | keygen+firma (s) | prueba (B) | verified |
|---:|---:|---:|---:|---:|---|
| 1 | 61,470 | 2,603 | 29,966 | 113 080 | true |
| 2 | 43,489 | 2,775 | 16,331 | 113 080 | true |

- Speedup 2 vs 1 hilo: 1,413×; eficiencia paralela por hilo: 70,7 %.
- Extrapolación optimista a 8 vCPU de *esta* máquina:
  `61,47 / (8 × 0,707) ≈ 10,87 s` (> 5 s). Incluso el escalado lineal
  perfecto desde 2 vCPU daría 10,87 s.
- Falsador "prove 8192 ≤ 5 s en 8 vCPU": **no se cumple en la extrapolación
  de este hardware** (medición real en 8 vCPU sigue pendiente; el paper
  reporta 0,726 s en 18 núcleos de un M5 Max, hardware mucho más rápido).
- `g10_dovetail_8vcpu.json` marca explícitamente
  `medido_en_8vcpu=false`; no se presenta la extrapolación como medición.
  Evidencia adicional: `g10_aerie_8192_t1.json`.

## 3. Prioridad 3 — motor de firma único

Creado `engine/` → `g10_signing_engine`: una semilla BIP-39 → BTC/ETH/SOL;
qp-rusty-crystals-hdwallet deriva el keypair ML-DSA-87 (BIP-44 endurecida)
y su clave expandida FIPS 204 se importa en fast-ml-dsa, que firma; cada
firma se verifica con `ml-dsa 0.1.3` y `fips204 0.5.2` independientes.

| cadena | ruta | derive | import | firma caliente media / p95 | firma fría | pk_qp==fast | verify ml-dsa / fips204 | determinista |
|---|---|---:|---:|---:|---:|---|---|---|
| BTC | `m/44'/0'/0'/0'/0'` | 7,52 ms | 0,261 ms | **130,96 µs** / 182,44 µs | 0,117 ms | true | true / true | true |
| ETH | `m/44'/60'/0'/0'/0'` | 5,53 ms | 0,249 ms | **205,00 µs** / 264,34 µs | 0,189 ms | true | true / true | true |
| SOL | `m/44'/501'/0'/0'/0'` | 6,12 ms | 0,264 ms | **127,25 µs** / 172,31 µs | 0,128 ms | true | true / true | true |

- pk 2 592 B, firma 4 627 B; prefijos pk idénticos a la capa HD:
  BTC `4b77be99…`, ETH `900c1204…`, SOL `5ae090d1…`; `all_ok=true`.
- La importación de la clave secreta de qp en fast-ml-dsa funciona: el
  pack FIPS 204 de qp (4 896 B) produce la misma clave pública y firmas
  estándar aceptadas por ambos verificadores. Hay algún outlier puntual de
  planificación (máx 3,6 ms en BTC); media y p95 quedan muy por debajo de
  1 ms (umbral PASA).
- Tests: 2/2 (derivación+firma+verificación de 3 cadenas; rechazo de cadena
  desconocida). En debug la firma es ~6–12 ms (perfil sin optimizar); el
  umbral se mide en release. Evidencia: `g10_signing_engine.json`.

## 4. Prioridad 4 — respaldo threshold bwang729/ml-dsa-threshold

Repositorio `bwang729/ml-dsa-threshold`, commit
`222f52464afed2e9aa6ad6b79504a8bc2eb8cc81`, MIT OR Apache-2.0, 2-de-3
ML-DSA-44/65/87 no_std; vendoreizado en `vendor/mldsa-threshold` +
`vendor/fips204`; bin `threshold-layer/g10_threshold_fallback` (100 intentos,
2-de-3 ML-DSA-87, una fiesta):

| magnitud | valor local (2 vCPU) |
|---|---:|
| intentos / éxitos | 100 / 62 (tasa 0,62) |
| round 1 (mediana) | 32,468 ms |
| round 2 (mediana) | 0,005 ms |
| round 3 (mediana) | 31,308 ms |
| combine (mediana) | 1,562 ms |
| intento completo por fiesta (mediana) | 64,913 ms |
| **coste esperado por firma y fiesta** | **104,698 ms** |
| falsador ≤100 ms | **FALLA** (104,70 ms) |
| pk / firma | 2 592 B / 4 627 B |
| bytes por fiesta e intento | 44 193 B (≈71 KB con reintentos) |
| verify base / ml-dsa 0.1.3 / fips204 0.5.2 | true / true / true |
| mensaje alterado rechazado (3 verificadores) | true |

- Comparación: el benchmark del repo en un M3 da ~32,34 ms por intento y
  63,41 ms esperados por firma a 51 % de éxito; en esta máquina el intento
  es ~65 ms y la tasa 62 %, resultado 104,7 ms esperados. La latencia total
  además suma dos rondas de red y combine (≈1 ms local; más en WAN).
- Veredicto: con el falsador del plan (≤100 ms en servidor), **se descarta
  para alta frecuencia** en este hardware (falla por ~5 % y sin contar red).
  Podría quedar como respaldo de custodia 2-de-3 no_std si se necesita
  portabilidad, pero no como motor de firma rápida. Es software de
  investigación sin auditar (el README declara que no hay cota formal del
  sampler en punto fijo ni evaluación de canales laterales).
- Tests: 1/1; fixtures `g10_threshold_fallback.txt`; evidencia
  `g10_threshold_fallback.json`.

## 5. Prioridad 5 — RutticeQCD (opcional)

No ejecutada; queda pendiente el observable de simetría S4 de la capa de
identidad. No bloquea firma, HD, agregación ni threshold.

## Matriz BIQF actualizada

| pieza | estado | evidencia / puente |
|---|---|---|
| TALUS-TEE | [C] no publicado | no existe en 26 commits/ramas/tags/releases ni crates.io; no medible |
| TALUS-MPC | [E] online 4,38 ms; [X] alta frecuencia (25 s/firma 8 vCPU) | g10_talus_pool; custodia/baja frecuencia |
| Dovetail ML-DSA-87 | [E] prueba 108–113 KB; [E] escalado 1→2 hilos 1,41× | 8 vCPU no medido; extrapolado 10,87 s >5 s en este hardware |
| Motor de firma G10 | [E] una semilla → BTC/ETH/SOL; fast-ml-dsa 131–205 µs | `g10_signing_engine`; verificado ml-dsa y fips204 |
| ml-dsa-threshold (bwang729) | [E] 2-de-3 ML-DSA-87; 104,7 ms/firma esperados | falsador ≤100 ms FALLA; descartado alta frecuencia |
| qp-rusty-crystals-hdwallet | [E] HD ML-DSA-87 endurecida | 4 tests memoria/rutas; integrado en engine |
| fast-ml-dsa ML-DSA-87 | [E] 131–205 µs en engine; verificado doble | AVX2 local; ≤1 ms PASA |
| RutticeQCD | [E] literatura | prioridad 5 opcional pendiente |
| T como optimizador | [X] falsado 0,00 % | identidad [C] |

## Verificación de calidad

- `engine`: 2/2 tests, fmt y clippy `-D warnings` limpios.
- `threshold-layer`: 1/1 test, fmt y clippy `-D warnings` limpios.
- Crate G10 principal: `src/` y `Cargo.lock` sin cambios; solo nuevas
  exclusiones en `[workspace].exclude`; los 85 tests de la ronda anterior no
  se re-ejecutaron porque el crate no cambió.
- `src/` del crate raíz: 0 cambios.

## Pendientes

- Medir Dovetail y TALUS en un host real de ≥8 vCPU (el falsador de 5 s de
  Dovetail no se puede cerrar en 2 vCPU; el paper usa 18 núcleos).
- TALUS-TEE: esperar publicación de Codebat o contactar; sin crate no hay
  ruta de baja latencia; TALUS-MPC sigue limitado a custodia.
- Threshold de alta frecuencia: descartado TALUS-MPC y bwang729 en este
  hardware; solo quedaría TALUS-TEE si aparece.
- RutticeQCD (prioridad 5) opcional.

## Evidencia nueva

`evidence/g10_talus_tee_search.json`, `g10_dovetail_8vcpu.json`,
`g10_aerie_8192_t1.json`, `g10_signing_engine.json`,
`g10_threshold_fallback.json`, `g10_threshold_fallback.txt`; código
`engine/`, `threshold-layer/`, `vendor/mldsa-threshold/`, `vendor/fips204/`.
