# Resultados G10 — plan 22-12-26 v7

Fecha: 24-12-2026. Base: `b2a58ea` (plan v6). Plan ejecutado:
`ACTUALIZACION 22-12-26.md` (6 352 B; prioridades 1–5) + verificación
solicitada de https://talus-pqc.org/. Máquina: 2 vCPU, sin TEE hardware.
Salidas reales en `evidence/`.

## 0. Verificación de https://talus-pqc.org/

HTTP 200, `last-modified: Mon, 07 Dec 2026 15:05:58 GMT`. Contenido
verificado (evidencia `g10_talus_site_check.json`):

- TALUS actual (v4/v5) es **dos rondas online** por firma, con comité de
  **2T−1** en preprocesamiento (no una ronda). Firma FIPS 204 estándar.
- Estado: **prototipo de investigación no auditado**; su seguridad depende
  de una suposición adicional a ML-DSA y de un **límite de firmas por
  clave**; el README de limits dice que las claves deben rotarse antes del
  cap y que el código lo impone en su **nonce ledger**.
- La especificación v4/v5 describe **re-sharing proactivo de s1** en una
  ronda Shamir zero-share (preserva la clave pública) y **blame**
  interactivo optimista que dispara **reemplazo obligatorio de clave**;
  el repo tiene `talus-mpc` con blame de ingeniería y nonce ledger.
- **TALUS-TEE** se describe como **ejemplo contrastante**, no propuesto
  para threshold; no hay crate `talus-tee` (solo `talus-core`, `talus-mpc`,
  `talus-bench`).
- Cronología: v1 23-mar-2026; ePrint 2026/1386 jul-2026; v4 23-jul-2026
  rediseño a dos rondas; v5 9-ago-2026 corrige ataque de Sunghyeon Jo;
  preview NIST 8-jul-2026; código dic-2026 (v0.1.0, Apache-2.0).
- Benchmark publicado (Ryzen 7 7800X3D, localhost, ML-DSA-65 3-de-5):
  preprocesamiento 3,3 s (49 MB), ronda online 1 12 ms, ronda online 2
  1,3 ms; ~3 preprocesamientos por firma.

Consecuencia: el módulo `talus` de confium es una variante de **una ronda
online con enclave modelado en software**, no el TALUS v5 completo; le
faltan cap, nonce ledger, rotación obligatoria y blame. Nuestra capa
`g10_threshold_with_refresh` añade cap/refresh/blame sobre él. Además,
`SECURITY.md` de confium dice "No proactive refresh" pero el crate incluye
`src/refresh.rs` (zero-shares de s1/s2/t0, preserva pk): contradicción
documental a corregir.

## 1. Prioridad 1 — qp-threshold con auditoría (g10_qp_threshold_audited)

- PR #74 de Quantus (`ff0a8ead501fe8b758232790adc5dcb79d21494f`), crate
  `qp-rusty-crystals-threshold 1.0.0`, **GPL-3.0** (no vendorizado), no
  está en master; compilado con Rust 1.99.1. 20 firmas completas por
  configuración con `generate_with_dealer` + `run_local_signing` y
  reintentos:

| config | keygen | mediana | p95 | media | máx | intentos | ≤500 ms mediana | verify ml-dsa 0.1.3 + fips204 0.5.2 |
|---|---:|---:|---:|---:|---:|---|---|---|
| 2-de-3 | 5,593 ms | **32,115 ms** | 54,818 ms | 32,895 ms | 81,638 ms | 1–4 | **PASA** | true |
| 3-de-5 | 3,089 ms | **237,893 ms** | **686,802 ms** | 341,288 ms | 754,251 ms | 1–3 | **PASA** (mediana) | true |

  - pk 2 592 B, firma 4 627 B; fixture externo de cada configuración
    verificado por `ml-dsa 0.1.3` y `fips204 0.5.2` (true/true), mensaje
    alterado rechazado por ambos; firmas FIPS 204 estándar.
  - Falsador: 2-de-3 cumple con margen; 3-de-5 cumple por mediana pero su
    **p95 686,8 ms supera 500 ms** (variabilidad por reintentos y 4 rondas
    del protocolo). 2-de-3 es candidato operativo; 3-de-5 no es consistente
    para baja latencia.
  - **Auditoría**: el PDF del PR `audits/Neodyme-Audit.pdf` es de Neodyme
    AG (15-dic-2025) y su alcance son **Dilithium + HDWallet**, no threshold.
    HashCloak publicó un caso de estudio (30-oct-2026) de auditoría de
    threshold ML-DSA-87 + DKG (feb–may-2026; halló un crítico: las fiestas
    enviaban sus shares de secreto y todos podían reconstruir la clave;
    corregido con DKG Mithril del Apéndice D). El PDF de HashCloak no está
    en el PR #74; `threshold/README.md` afirma signing/DKG auditados y
    resharing **no auditado**; docs.quantus.com lista Hashcloak threshold
    (near-mpc) como "in progress". Conclusión: hay auditoría declarada y
    un caso de estudio público, pero no se pudo verificar un informe PDF de
    HashCloak dentro del código evaluado; el reseñado resizing no está
    auditado.

Evidencia: `g10_qp_threshold_audited.{json,rs}`, fixtures
`g10_qp_threshold_audited_2_3.txt` y `_3_5.txt`,
`g10_qp_threshold_audited_verify.txt`.

## 2. Prioridad 2 — cap, refresh proactivo y blame (g10_threshold_with_refresh)

Creado `confium-layer/src/bin/g10_threshold_with_refresh.rs`: capa G10
sobre confium `talus` one-round (ML-DSA-87):

- `KeyManager`: cap de **3 firmas por clave** en la demo; la 4.ª firma se
  rechaza hasta rotar; contador y epoch en la capa G10 (confium no los
  impone).
- Rotación: `refresh::generate_refresh_contributions` +
  `refresh::refresh_share_blobs` (zero-shares Herzberg de s1/s2/t0;
  preserva la clave pública y cambia los blobs). 9 rondas medidas:
  - 2-de-3: refresh mediana **3,977 ms**, máx 4,913 ms → ≤10 ms PASA.
  - 3-de-5: refresh mediana **9,912 ms**, máx 15,129 ms → ≤10 ms PASA por
    mediana, pero el máximo la rebasa (margen mínimo).
- Tras cada refresh: firmas verificadas con `ml-dsa 0.1.3` y `fips204
  0.5.2`; pk preservada byte a byte; mezcla de share viejo + share nuevo
  **rechazada**; fixture externo verificado.
- Blame: se simula el firmante desviado `n−1` firmando otro mensaje; se
  prueban subconjuntos de tamaño T con `combine` sobre lotes de
  presignaturas hasta cubrir a los honestos. Resultado: 2-de-3 identifica
  al desviado (1 subconjunto válido de 3; 1 culpable); 3-de-5 también
  (4 subconjuntos válidos de 10; 1 culpable). El blame dispara por política
  rotación/reemplazo obligatorio.
- `all_ok=true`. Falsador "refresh ≤10 ms y cap se respeta": **PASA** en
  2-de-3 y por mediana en 3-de-5 (máximo 15,1 ms en 3-de-5). Esto cubre la
  gestión que faltaba en confium, pero **no lo convierte en producción**:
  el preprocesador sigue siendo un enclave modelado en software, no hay
  auditoría, y el cap/rotación/blame son de esta capa G10; tras blame haría
  falta reemplazo de clave nueva (no solo refresh de shares) y un test
  determinista post-rotación como el de vultisig.

Evidencia: `g10_threshold_with_refresh.{json,rs,txt}` y
`g10_threshold_with_refresh_verify.json`.

## 3. Prioridad 3 — Dovetail en hardware de 16 núcleos

Sigue bloqueado: no hay acceso a un host de 16 núcleos (la máquina tiene 2
vCPU). No se genera medición nueva; se mantiene la evidencia real local
(8192 firmas: prove 61,470 s con 1 hilo / 43,489 s con 2 hilos; prueba
113 080 B; verify 2,603/2,775 s) y `g10_dovetail_8vcpu.json` con
`medido_en_8vcpu=false`. La cifra del paper/sitio (EPYC 9355P, 18 hilos,
32 768 firmas en 2,216 s) no se presenta como medición propia; sigue
pendiente el host de 16+ núcleos para `g10_dovetail_16cores`.

## 4. Prioridad 4 — arquitectura de vultisig/ml-dsa-tss

Informe en `g10_vultisig_arch.json`: repo Go, commit
`502f0e8661174118fabe42495b886ba208fc8313`, 92 tests, 0 stars, último push
2025-12-21; **sin archivo LICENSE y GitHub API license=null** → solo
referencia arquitectónica, no se puede reutilizar código. Diseño:
- `keygen.InitKeyRotation(oldshare)` con `ModeResharePreservePK`; misma API
  de sesión que keygen; genera polinomios VSS por coeficiente desde el
  share viejo.
- Tres protocolos de resharing: **R1** 2-de-2 aditivo → t-de-n Shamir;
  **R2** t-de-n Shamir → 2-de-2 aditivo; **R3** t-de-n Shamir → t'-de-n'
  Shamir; selección con `DetermineType`.
- `RequiresPostReshareTest()` + `TestMessage()`/`GenerateTestMessage` con
  dominio `THMLDSA-TEST`: el cliente DEBE firmar el mensaje de prueba y
  verificar la firma con las nuevas shares antes de confiar.
- `InitKeyRecovery(oldshare, lostParties)` con subconjunto de dealers
  ≥ threshold; CBOR; ML-DSA-44/65/87; 2 ≤ t ≤ n ≤ 6.
Portabilidad a Rust: el patrón es portable y confirma lo implementado en
`g10_threshold_with_refresh` (refresh preserva pk + firmas post-refresh
verificadas). Faltaría añadir: mensaje de prueba determinista post-rotación
y reemplazo completo de clave tras blame (no solo refresh), y el resharing
R1/R2/R3 si se cambia de comité; qp-threshold ya trae resharing R3 pero su
README lo declara no auditado.

## 5. Prioridad 5 — RutticeQCD (opcional)

No ejecutada; observable S4 de T pendiente. No bloquea.

## Matriz BIQF actualizada

| pieza | estado | evidencia / límite |
|---|---|---|
| qp-threshold 2-de-3 | [E] mediana 32,1 ms, p95 54,8 ms; FIPS 204 verificado | candidato operativo; GPL-3.0, no en master; auditoría HashCloak declarada pero PDF no verificado en PR; Neodyme solo Dilithium+HDWallet |
| qp-threshold 3-de-5 | [E] mediana 237,9 ms, p95 686,8 ms (>500) | no consistente para baja latencia; resharing no auditado |
| confium talus + cap/refresh/blame | [E] refresh 4,0/9,9 ms; cap y blame OK | cap/refresh/blame en capa G10; enclave software, sin auditoría; no producción |
| TALUS v5 (sitio) | [E] dos rondas online, 2T−1, cap en nonce ledger, refresh+blame | confium talus es variante de 1 ronda; no es TALUS completo; TALUS-TEE es ejemplo contrastante |
| Dovetail 16 núcleos | [C] pendiente | sin host; evidencia local 1/2 hilos y extrapolación etiquetada |
| vultisig/ml-dsa-tss | [E] arquitectura R1/R2/R3 + test post-reshare | Go sin licencia; solo referencia de diseño |
| TALUS-TEE | [X] cerrado | no propuesto en v5; sin crate |
| T como optimizador | [X] falsado 0,00 % | identidad [C] |

## Calidad y evidencia

- `confium-layer`: nuevo bin `g10_threshold_with_refresh`; fmt y clippy
  `-D warnings` limpios; `g10_threshold_engine` sigue pasando.
- `qstate-layer`, `engine`, `threshold-layer` sin cambios en esta ronda.
- Crate G10 principal: `src/` y `Cargo.lock` sin cambios.
- `src/` del crate raíz: 0 cambios.
- Evidencia nueva: `g10_qp_threshold_audited.{json,rs}` + fixtures +
  `g10_qp_threshold_audited_verify.txt`;
  `g10_threshold_with_refresh.{json,rs,txt}` +
  `g10_threshold_with_refresh_verify.json`; `g10_vultisig_arch.json`;
  `g10_talus_site_check.json`.

## Pendientes

- Host real de 16+ núcleos para Dovetail (cierra ≤5 s).
- Threshold de producción: qp 2-de-3 es el candidato más sólido pero GPL-3.0
  y fuera de master; falta verificar el PDF de auditoría HashCloak y cubrir
  resharing; confium sigue siendo prototipo aunque ya tenga cap/refresh/
  blame en nuestra capa; implementar mensaje de prueba post-rotación y
  reemplazo completo de clave tras blame.
- RutticeQCD (opcional).
