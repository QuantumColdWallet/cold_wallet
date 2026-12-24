# Resultados G10 — plan 22-12-26 v5

Fecha: 23-12-2026. Base: `ccc8a42` (plan v4). Plan ejecutado:
`ACTUALIZACION 22-12-26.md` (12 343 B; prioridades 1–5 + propuesta TEE).
Máquina: 2 vCPU, sin AVX-512, sin hardware TEE. Salidas reales en `evidence/`.

## 1. Prioridad 1 — confium-tc-ml-dsa (2-de-3 y 3-de-5 ML-DSA-87)

- Crate `confium-tc-ml-dsa 0.10.19` (crates.io; repo `confium/confium`
  commit `640fb9b`, PR #393 mergeado 2026-12-07; BSD-2-Clause; research,
  no auditado). Compilado en release y medido en `confium-layer/` →
  `g10_confium_threshold` (40 ejecuciones por configuración). Todas las
  firmas verificadas con `ml-dsa 0.1.3` y `fips204 0.5.2`; el fixture
  externo también pasa ambos verificadores.

### 1a. Esquema principal de 5 rondas (dealer + threshold_sign)

| configuración | dealer (ms) | firma mediana (ms) | media (ms) | máx (ms) | pk / firma (B) | verify ml-dsa + fips204 |
|---|---:|---:|---:|---:|---|---|
| 2-de-3 | 3,805 | **12,510** | 17,464 | 61,868 | 2 592 / 4 627 | true |
| 3-de-5 | 5,485 | **26,504** | 28,016 | 75,071 | 2 592 / 4 627 | true |

Falsador ≤500 ms en 2 vCPU: **PASA** (mediana 12,5 / 26,5 ms).

**Alerta de seguridad (SECURITY.md del propio crate)**: este esquema revela
`c·s1`, `c·s2` y `c·t0` a los participantes; el documento afirma que **una
sola firma permite a un participante recuperar `s1`, `s2` y `t0`** (el
agregador ve los agregados y puede invertir `c`). Por tanto el esquema
principal **no es apto para producción** aunque cumpla latencia y FIPS 204.

### 1b. Módulo `talus` one-round-online (preprocesamiento en software)

| configuración | preprocess_batch(16) (ms) | intentos BCC | firma online (ms) | total aprox. (ms) | verify ml-dsa + fips204 |
|---|---:|---:|---:|---:|---|
| 2-de-3 | 27,266 | 38 | **11,184** | **38,45** | true |
| 3-de-5 | 41,186 | 38 | **14,483** | **55,67** | true |

- `preprocess_batch(16)` genera 16 presignaturas BCC; `sign_one_round`
  consume el lote como candidatos de rechazo hasta una firma válida. El
  coste total por firma es preprocesamiento + online (~38–56 ms), muy por
  debajo de 500 ms.
- El módulo modela el preprocesador tipo TALUS como enclave **en software**
  (transitoriamente tiene `y` y `w`); no es un TEE real ni MPC distribuido.
  `SECURITY.md` lo declara research sin prueba formal ni auditoría; el
  `combine` inspecciona candidatos `z` antes del rechazo y los abortados no
  deben difundirse. Es la mejor base pública para el prototipo threshold,
  pero no es producción.

Evidencia: `g10_confium_threshold.json`, `g10_confium_threshold.txt`,
`g10_confium_threshold_verify.json`, `g10_confium_threshold.rs`.

## 2. Prioridad 2 — qp-rusty-crystals-threshold (2-de-3 ML-DSA-87)

- PR #74 de Quantus (`Threshold Signatures - 2`), mergeado 2026-06-08,
  merge commit `ff0a8ead501fe8b758232790adc5dcb79d21494f`; **no está en
  master** (master `5444a5f` solo tiene dilithium/hdwallet/sphincs). Crate
  `qp-rusty-crystals-threshold 1.0.0`, **GPL-3.0** (no se vendoriza en
  este repo Apache/MIT; se midió desde el archivo del PR en scratch). Usa
  la pila antigua del PR (dilithium 2.5.0, hdwallet 2.4.0; no la 4.1.1).
- Compilado con Rust 1.99.1 (el repo fija 1.93.0) en 2m49s; test
  `test_2_of_3_deterministic` pasa (79,59 ms, firma 4 627 B).
- 20 firmas completas 2-de-3 con `generate_with_dealer` + `run_local_signing`
  y reintentos hasta éxito (`attempts`: [3,3,1,1,1,5,2,1,1,1,1,2,1,2,1,2,2,1,1,2]):
  - keygen 4,297 ms; firma total mediana **94,123 ms**, media 104,323 ms,
    máx 250,200 ms; pk 2 592 B, firma 4 627 B.
  - verificación interna + `ml-dsa 0.1.3` + `fips204 0.5.2`: las tres true;
    mensaje alterado rechazado; fixture externo verificado.
  - Falsador ≤500 ms: **PASA** (mediana 94,1 ms), aunque con más latencia y
    variabilidad que confium talus (38–56 ms total) y 4 rondas de protocolo.
- El README del PR declara threshold signing y DKG auditados y resharing no
  auditado; no hay detalle de auditoría en el material revisado.
- Elección: **confium `talus` one-round como motor del prototipo**
  (1 ronda online, total ~41 ms en la integración, BSD-2-Clause, en
  crates.io); qp threshold queda como alternativa 4-rondas con DKG y
  auditoría declarada, pendiente de resolver GPL-3.0 y su ausencia en
  master.

Evidencia: `g10_qp_threshold.json`, `g10_qp_threshold.txt`,
`g10_qp_threshold_verify.json`, `g10_qp_threshold.rs`.

## 3. Prioridad 3 — Dovetail en ≥8 vCPU

Sin cambios respecto a v4: la máquina sigue teniendo 2 vCPU y no hay acceso
a un host de 8+ vCPU. Mediciones reales locales: 8192 firmas ML-DSA-87,
prove 61,470 s con 1 hilo y 43,489 s con 2 hilos; prueba 113 080 B;
verify 2,603/2,775 s. Extrapolación optimista a 8 vCPU de esta máquina
~10,87 s (>5 s), etiquetada como no medida (`g10_dovetail_8vcpu.json`,
`medido_en_8vcpu=false`). El paper reporta 2,216 s para 32 768 firmas en
18 hilos (0,55 s extrapolado para 8 192), pero no se ha reproducido en un
host multi-núcleo real; sigue pendiente.

## 4. Prioridad 4 — motor de firma + threshold

Creado `engine/g10_signing_engine_threshold` (misma semilla BIP-39):
- **Individual** (qp HD + fast-ml-dsa): BTC 196,3 µs media / p95 254,6 µs;
  ETH 446,4 µs / p95 702,1 µs; SOL 242,5 µs / p95 310,1 µs (firma fría
  0,207–0,325 ms); pk_qp==fast=true; verify `ml-dsa 0.1.3` y `fips204
  0.5.2` true; determinista; `all_ok=true`. Umbral ≤1 ms: PASA.
- **Threshold** (misma clave BTC compartida con confium 2-de-3, módulo
  `talus`): derive 9,157 ms; dealer 3,918 ms; `preprocess_batch(16)`
  30,542 ms (45 intentos BCC); firma online **10,918 ms**; **total
  41,460 ms**; pk de confium == pk de qp (true); verify `ml-dsa 0.1.3` y
  `fips204 0.5.2` true; mensaje alterado rechazado; umbral ≤500 ms: PASA.
- `all_ok=true`. La firma threshold es estándar FIPS 204 verificable por
  cualquier verificador sin modificar; el coste dominante es el
  preprocesamiento (30 ms de 41 ms).
- Caveat: `talus` en confium modela el enclave de preprocesamiento en
  software y no es un TEE real; no usar en producción sin auditoría.
- Tests: `engine` 2/2 (release); `confium-layer` sin tests propios (se
  apoya en los tests del crate y en la verificación externa); fmt y clippy
  `-D warnings` limpios en engine y confium-layer.

Evidencia: `g10_signing_engine_threshold.json`.

## 5. Prioridad 5 — RutticeQCD

No ejecutada (opcional); sigue pendiente el observable de simetría S4.

## 6. Propuesta de TALUS-TEE propia (texto adjunto)

No ejecutada. Motivos concretos:
- No hay hardware TEE (SGX/TDX/SEV-SNP/Nitro) ni toolchain de enclave en
  esta máquina; no se puede medir una capa TEE real.
- El crate `confium-tc-ml-dsa` **no implementa TALUS-TEE**: implementa su
  propio esquema dealer 5-rondas (con la fuga de clave completa descrita)
  y un módulo `talus` one-round que **modela el preprocesador como enclave
  en software**, sin atestación ni aislamiento hardware.
- TALUS-TEE fue retirado de la propuesta NIST (según el plan v5) y el
  ataque ePrint 2026/1386 afectó a v1–v2; construir una capa TEE propia
  sería un protocolo nuevo, sin análisis de seguridad ni auditoría, con
  confianza en hardware y en el firmware. No se recomienda antes de una
  revisión criptográfica; el módulo `talus` en software ya cubre la parte
  funcional para el prototipo.

## Matriz BIQF actualizada

| pieza | estado | evidencia / puente |
|---|---|---|
| confium main 5 rondas | [E] 12,5/26,5 ms median; [X] seguridad | filtra c·s1/c·s2/c·t0; una firma recupera el secreto; no producción |
| confium `talus` one-round | [E] 38–56 ms total; [C] seguridad | preprocesador software (no TEE), sin auditar; elegido para el prototipo |
| qp threshold PR #74 | [E] 94,1 ms mediana 2-de-3; [C] GPL/ausencia en master | GPL-3.0; no vendorizado; alternativa 4 rondas |
| motor G10 + threshold | [E] una semilla → 3 cadenas + 2-de-3; 41,5 ms threshold | `g10_signing_engine_threshold`; individual 196–446 µs |
| Dovetail ≥8 vCPU | [C] pendiente | sin host ≥8 vCPU; extrapolación 10,87 s etiquetada |
| TALUS-TEE | [C] retirado/no público | no existe crate; propuesta propia no ejecutada |
| RutticeQCD | [E] literatura | prioridad 5 opcional pendiente |
| T como optimizador | [X] falsado 0,00 % | identidad [C] |

## Calidad y evidencia

- Capas: engine 2/2 tests, fmt/clippy limpios; confium-layer fmt/clippy
  limpios; threshold-layer y hd-layer/sign-layer/talus-layer sin cambios.
- Crate G10 principal: `src/` y `Cargo.lock` sin cambios; solo nuevas
  exclusiones de workspace.
- `src/` del crate raíz: 0 cambios.
- Evidencia nueva: `g10_confium_threshold.{json,txt,rs}`,
  `g10_confium_threshold_verify.json`, `g10_qp_threshold.{json,txt,rs}`,
  `g10_qp_threshold_verify.json`, `g10_signing_engine_threshold.json`.

## Pendientes

- Auditoría/rediseño de privacidad del threshold: confium main no vale
  (fuga total); confium talus es prototipo con enclave software; qp
  threshold tiene GPL-3.0 y no está en master. Ninguno listo para producción.
- Host real ≥8 vCPU para Dovetail (y para TALUS si se retoma).
- TEE real solo si se consigue hardware y se decide asumir el riesgo de un
  protocolo nuevo; no antes de revisión criptográfica.
- RutticeQCD opcional.
