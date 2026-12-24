# Resultados G10 — plan 22-12-26 v6

Fecha: 23-12-2026. Base: `4e81f8c` (plan v5). Plan ejecutado:
`ACTUALIZACION 22-12-26.md` (8 627 B; prioridades 1–5). Máquina: 2 vCPU,
sin TEE hardware. Salidas reales en `evidence/`.

## 1. Prioridad 1 — motor threshold consolidado (confium talus)

Creado `confium-layer/src/bin/g10_threshold_engine.rs` →
`g10_threshold_engine`: módulo `talus` one-round de confium-tc-ml-dsa
0.10.19, 2-de-3 y 3-de-5 ML-DSA-87, 10 firmas por configuración, cada una
con `preprocess_batch(16)` fresco + `sign_one_round`; verificación por
`ml-dsa 0.1.3` y `fips204 0.5.2`. Falsador: firma total ≤100 ms en 2 vCPU.

| config | dealer | preprocess(16) medio | online medio | **total mediana** | total p95 | total máx | intentos BCC | verify doble | ≤100 ms |
|---|---:|---:|---:|---:|---:|---:|---|---|---|
| 2-de-3 | 8,564 ms | 28,373 ms | 13,480 ms | **39,205 ms** | 53,696 ms | 53,696 ms | 26–49 | true | **PASA** |
| 3-de-5 | 6,654 ms | 34,640 ms | 14,509 ms | **50,644 ms** | 55,782 ms | 55,782 ms | 27–55 | true | **PASA** |

- pk 2 592 B == pk original, firma 4 627 B; mensaje alterado rechazado en
  ambos verificadores; fixture externo `verify87_both` también true/true;
  `all_ok=true`; FAIL de ejecución: ninguno.
- **Sensibilidad a carga**: en una pasada concurrente con la compilación de
  qstate (2 vCPU saturadas) los totales subieron a mediana 103,0 ms
  (2-de-3) y 138,5 ms (3-de-5), incumpliendo el ≤100 ms. En reposo pasa
  con margen; es CPU-bound y el margen desaparece con contención. El JSON
  oficial es la pasada en reposo.
- Caveats heredados: el preprocesador es un enclave modelado en software
  (no TEE real); sin auditoría; sin límite de firmas por clave.

Evidencia: `g10_threshold_engine.{json,txt,rs}`,
`g10_threshold_engine_verify.json`.

## 2. Prioridad 2 — Dovetail en hardware ≥8 vCPU

Sigue bloqueado: no hay host de ≥8 vCPU; la máquina tiene 2 vCPU. Se
mantienen las mediciones reales de v4/v5 (8192 firmas ML-DSA-87: prove
61,470 s con 1 hilo, 43,489 s con 2 hilos; prueba 113 080 B; verify
2,603/2,775 s) y `g10_dovetail_8vcpu.json` con `medido_en_8vcpu=false`.
No se presenta la cifra del paper (2,216 s a 32 768 firmas en 18 hilos)
como medición propia. Pendiente un servidor de 16+ núcleos.

## 3. Prioridad 3 — qstate (híbrido ML-DSA-87 + SLH-DSA-SHAKE-256f)

- Crate `qstate 0.1.1` (MIT, crates.io, 286 734 B, rust 1.88). El repo
  `github.com/Mattbusel/qstate` devuelve 404/Repository not found y
  `qstate-adapters` no existe en crates.io; **los adaptadores oficiales no
  están disponibles**. Se evaluó el núcleo qstate y puertas de digest
  application-level equivalentes (etiquetadas como simulación, no como
  adaptador oficial).
- Creado `qstate-layer/g10_qstate_eval` (build release 8m03s en 2 vCPU;
  fmt y clippy -D warnings limpios). Suite por defecto ML-DSA-87 +
  SLH-DSA-SHAKE-256f, 5 claves → 3-de-5, 5 ejecuciones:

| magnitud | mediana | media | máx |
|---|---:|---:|---:|
| firma híbrida individual | **759,311 ms** | 756,692 ms | 834,091 ms |
| verify híbrido individual | 21,389 ms | 23,186 ms | 31,709 ms |

- keygen de 5 claves híbridas: 267,983 ms; pk 2 658 B; key set 13 301 B;
  firma híbrida 54 485 B; autorización 54 486 B; 3 autorizaciones =
  163 458 B. `verify_report` ML-DSA=true, SLH-DSA=true, valid=true;
  mensaje alterado rechazado.
- 3-de-5 (t firmas híbridas independientes, **no** es firma threshold):
  firma serial 2 108,730 ms; firma en paralelo con rayon a 2 vCPU
  2 069,968 ms; verificación secuencial 59,541 ms, paralela 39,425 ms;
  ambos OK; t−1 rechazado; mensaje alterado rechazado.
- Puertas de digest BTC/ETH/SOL (simuladas con SHA-256 de muestras y
  contexto de cadena; 3-de-5): BTC firma 2 117,97 ms / verify 62,26 ms;
  ETH 2 151,79 / 57,85 ms; SOL 2 207,37 / 58,07 ms; las tres OK; 163 458 B
  de autorizaciones. Integración application-level: el gasto on-chain
  sigue siendo ECDSA/Schnorr/Ed25519; verificación PQ nativa requiere
  cambio de consenso.
- **Falsador**: la firma híbrida mediana 759,3 ms **supera los 500 ms** →
  **no viable para alta frecuencia en esta máquina 2 vCPU** (el README
  reporta 95,41 ms de firma en su hardware; aquí SLH-DSA-SHAKE-256f domina
  y es ~8× más lento). El 3-de-5 paralelo (2,07 s) también supera 500 ms.
  Además t-de-n multiplica por t el tamaño (163 KB) y el cómputo, y no hay
  firma threshold.
- Veredicto: no se adopta para el motor de alta frecuencia; sirve como
  comparativa híbrida (hedge lattice+hash) y para autorización de baja
  frecuencia si se aceptase el coste (~0,76 s por firma; 2,1 s por quorum
  3-de-5). Evidencia: `g10_qstate_eval.json`, `g10_qstate_eval.rs`.

## 4. Prioridad 4 — RutticeQCD (opcional)

No ejecutada; el observable S4 de la capa T sigue pendiente. No bloquea.

## 5. Prioridad 5 — modelo de amenazas de confium y ePrint 2026/1386

Revisados `SECURITY.md` y `src/talus.rs` de confium-tc-ml-dsa 0.10.19
(commit 640fb9b; crate 0.10.19); informe en
`g10_confium_threat_model.json`.

- **Esquema principal de 5 rondas**: el propio SECURITY.md documenta que
  un participante ve `c·s1`, `c·s2`, `c·t0` y que **una sola firma permite
  recuperar `s1`, `s2` y `t0`**; no hay mitigación en ese esquema (la
  privacidad requeriría MPC para challenge/r0/hint/rechazo, fuera de
  alcance). No apto para producción.
- **Módulo `talus` one-round**:
  - `TalusKeyShare` solo guarda share de `s1` y la clave pública; `s2` y
    `t0` no se retienen en la firma online.
  - Mitigación de s2 **parcial/documentada como frontera de confianza**:
    el preprocesador mantiene transitoriamente `(y, w)`, aplica el filtro
    BCC `||LowBits(w)||_inf < γ2−β` y publica solo `w1` (ocultar
    `LowBits(w)` evita exponer `c·(s2−t0)` con `z`); el `combine`
    inspecciona las `z` candidatas antes del rechazo y las abortadas no
    deben difundirse. El preprocesador es un **enclave modelado en
    software**, no un TEE; producción exige TEE atestiguado o MPC
    distribuido de nonces.
  - **No hay límite de firmas por clave**: no aparece cap, cuota, rotación
    obligatoria ni refresh proactivo en SECURITY.md; solo
    `MAX_SIGN_ATTEMPTS=256` por llamada; el documento dice que las shares
    son estáticas durante toda la vida de la clave.
  - Sin prueba formal ni auditoría independiente.
- **Falsador del plan**: "si confium no documenta la mitigación de s2 y el
  límite de firmas por clave, no es apto para producción". Resultado:
  mitigación de s2 parcial (enclave software + regla de z abortadas), y
  **límite de firmas por clave ausente** → **NO APTO PARA PRODUCCIÓN**
  (solo prototipo). El ataque ePrint 2026/1386 y la ausencia de cap
  refuerzan la decisión; no se usa confium para firmar material real.

## Conclusión operativa (BIQF actualizada)

| pieza | estado | evidencia / límite |
|---|---|---|
| motor threshold confium talus | [E] 2-de-3 39,2 ms / 3-de-5 50,6 ms total (en reposo, 2 vCPU); [X] producción | ≤100 ms PASA en reposo; 103/139 ms bajo carga; enclave software; sin cap de firmas; no auditoría |
| confium main 5 rondas | [X] seguridad | una firma recupera s1/s2/t0 (SECURITY.md); descartado |
| qstate híbrido | [E] firma 759 ms / verify 21 ms; [X] alta frecuencia | falsador >500 ms FALLA; 3-de-5 2,07 s; 163 KB; adaptadores oficiales no publicados (repo 404); t-de-n ≠ threshold |
| motor firma G10 + threshold | [E] una semilla → 3 cadenas + BTC 2-de-3 41,5 ms | ronda v5; vigente |
| Dovetail ≥8 vCPU | [C] pendiente | sin host; extrapolación etiquetada ~10,87 s |
| TALUS-TEE | [X] cerrado | ataque estructural; no hay crate |
| RutticeQCD | [E] literatura | prioridad opcional pendiente |
| T como optimizador | [X] falsado 0,00 % | identidad [C] |

## Calidad y evidencia

- `qstate-layer`: bin `g10_qstate_eval`; fmt y clippy `-D warnings` limpios.
- `confium-layer`: añadido bin `g10_threshold_engine`; fmt y clippy
  `-D warnings` limpios; `g10_confium_threshold` se mantiene.
- `engine`: 2/2 tests (release); sin cambios en esta ronda.
- Crate G10 principal: `src/` y `Cargo.lock` sin cambios; solo exclusión de
  `qstate-layer` en workspace.
- `src/` del crate raíz: 0 cambios.
- Evidencia nueva: `g10_threshold_engine.{json,txt,rs}`,
  `g10_threshold_engine_verify.json`, `g10_qstate_eval.{json,rs}`,
  `g10_confium_threat_model.json`.

## Pendientes

- Dovetail en host real ≥8 vCPU (cierra el falsador ≤5 s; no se puede en
  2 vCPU).
- Threshold de producción: ninguno de los evaluados cumple; confium talus
  es prototipo con enclave software y sin límite de firmas; qp threshold es
  GPL-3.0 y no está en master; qstate falla latencia y no es threshold.
- RutticeQCD (opcional) y observable S4 de T.
