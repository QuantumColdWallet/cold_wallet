# Resultados G10 — plan 22-12-26 actualizado (prioridades 1–4)

Fecha: 23-12-2026. Base: `d99fa8e` (Fase 0). Plan ejecutado:
`ACTUALIZACION 22-12-26.md` (versión de 8 467 B, prioridades 1–6).
Máquina: 2 vCPU, sin AVX-512 (AVX2 disponible). Salidas reales; evidencia en
`crates/g10-pqc-optimizer/evidence/` y copias JSON en el Escritorio.

## 1. Prioridad 1 — TALUS ML-DSA-87 (TEE y MPC)

- Repositorio: `codebat-research/talus` (Apache-2.0), commit
  `0df74b837465c16ae25c5a63f62dc60bc0c255fb`, paper arXiv:2603.22109.
- El workspace publicado tiene `talus-core`, `talus-mpc` y `talus-bench`;
  **no incluye el crate `talus-tee`**, así que TALUS-TEE no se puede medir
  con el código publicado. Se midió TALUS-MPC 3-de-5.
- Vendoreizado en `vendor/talus-core` y `vendor/talus-mpc` (solo `src/` y
  `LICENSE`, `Cargo.toml` adaptados de `workspace = true` a versiones
  concretas; código criptográfico intacto). Bin reproducible:
  `crates/g10-pqc-optimizer/talus-layer` → `g10_talus_bench`.
- Ejecución real (`g10_talus_bench --iters 100`, salida en
  `evidence/g10_talus_bench.json`):

| medida | valor |
|---|---:|
| nivel / umbral | ML-DSA-87, 3-de-5 |
| keygen dealer-free | 1 340,965 ms |
| preprocesamiento (1 intento BCC) | 100 551,122 ms |
| firma online, n=100: media | **4,381988 ms** |
| p50 / p95 | 4,207578 ms / 5,154264 ms |
| mín / máx | 4,067045 ms / 5,266705 ms |
| pk / firma | 2 592 B / 4 627 B |
| verificación interna | true |
| verificación independiente RustCrypto `ml-dsa 0.1.3` | **true** |
| mensaje alterado | rechazado |
| falsador MPC > 50 ms | **false (PASA)** |
| falsador TEE > 10 ms | **no evaluable** (crate TEE ausente) |

- Repetición previa en el clon scratch (misma máquina, perfil LTO del repo):
  media 2,732 ms, p50 2,672 ms, p95 3,134 ms, preprocesamiento 53 745 ms,
  keygen 788,9 ms. Variación esperable en 2 vCPU; en ambas el falsador de
  50 ms pasa.
- Lectura: la firma online de TALUS-MPC cumple los milisegundos declarados
  (2,7–5,3 ms) y la firma es FIPS 204 estándar verificada por un verificador
  independiente. El coste real es el **preprocesamiento offline** (54–101 s
  por entrada BCC en 2 vCPU, un intento en estas ejecuciones; el quickstart
  con semilla 12345 necesitó 5 intentos y 54,8 s). El benchmark reutiliza una
  única entrada preprocesada para medir la parte online (101 mensajes
  distintos); en producción cada firma consume una entrada y hay que
  aprovisionarlas. Es un prototipo de investigación sin auditar.

## 2. Prioridad 2 — integración HD ML-DSA-87 en G10

- Backend: `qp-rusty-crystals-hdwallet 4.1.1` (Quantus; crates.io), con
  `qp-rusty-crystals-dilithium 4.1.1` y `qp-poseidon-core 3.1.0`.
- Integración reproducida en `crates/g10-pqc-optimizer/hd-layer/`
  (workspace propio; bin `g10_hd_integration`), con `vendor/qp-*`
  vendorizado (solo se relajaron pines exactos de `Cargo.toml`:
  `serde=1.0.228`, `thiserror=2.0.18`, `zeroize=1.8.2`, etc.; el código
  criptográfico no cambia). Motivo del workspace separado: añadir el crate
  publicado al `Cargo.toml` principal fuerza un downgrade global de
  `serde`/`thiserror` y recompila `dovetail-proof-prover` (~35 min en 2
  vCPU). El workspace principal G10 queda con `Cargo.lock` intacto y sin
  recompilar Dovetail.
- Resultado real (`g10_hd_integration --json`; salida en
  `evidence/g10_hd_integration.json`): semilla pública BIP-39 de prueba
  ("abandon ... about"), una semilla → BTC/ETH/SOL, todas las rutas
  endurecidas:

| cadena | ruta | pk | prefijo pk (16 B) | sha256(pk) | firma | ms | verificación qp / fips204 0.5.2 | determinista |
|---|---|---|---:|---|---:|---:|---|---|
| BTC | `m/44'/0'/0'/0'/0'` | 2 592 B | `4b77be99018676763123cc121fac84ee` | `25706ab2869e7da6f188d0a44614ecde8e33254993aab1f7c0fc1f06af977a97` | 4 627 B | 18,0 | true / true | true |
| ETH | `m/44'/60'/0'/0'/0'` | 2 592 B | `900c1204c1331b289ce2b7421353ac3a` | `b36e03254a15fc755478e1cf8b89cdb7014b82456211ee4e6506171cefd7f97b` | 4 627 B | 18,9 | true / true | true |
| SOL | `m/44'/501'/0'/0'/0'` | 2 592 B | `5ae090d1dea985883025a69a8a46fca1` | `d4243667e7e9f31a24c6a409f27ca7aac1003ce999c1a457b502775ddca1fe6e` | 4 627 B | 18,7 | true / true | true |

- Observable de Fase 1 ("semilla maestra → claves ML-DSA-87 para BTC, ETH y
  SOL; derivación determinista y reproducible"): **cumplido** con salida real
  (`all_ok=true`; mensaje alterado rechazado; verificación independiente con
  `fips204 0.5.2`). Tests: 3/3 ok; fmt y clippy `-D warnings` limpios.
- Límite: el backend solo hace derivación **endurecida** (no watch-only;
  Raccoon-G de lattice-hd-wallets no está aquí y solo existe como puente
  Python).

## 3. Prioridad 3 — tamaños reales de Dovetail ML-DSA-87 (256/512/1024)

Ejecutado con `target/release/g10_aerie_round` (Dovetail real, claves
ML-DSA-87 distintas, 2 hilos, `--n 256|512|1024`; JSON en
`evidence/g10_aerie_{256,512,1024}.json` y resumen en
`evidence/g10_dovetail_sizes.json`):

| firmantes | prueba (B) | B/firma | prove (s) | verify (s) | keygen+firma (s) | gas calldata 64 gas/B | verified |
|---:|---:|---:|---:|---:|---:|---:|---|
| 256 | 108 136 | 422,41 | 5,114 | 0,139 | 0,536 | 6 920 704 | true |
| 512 | 109 681 | 214,22 | 8,095 | 0,189 | 1,020 | 7 019 584 | true |
| 1 024 | 109 612 | 107,04 | 7,862 | 0,325 | 1,994 | 7 015 168 | true |
| 8 192 | 113 080 | 13,80 | 43,489 | 2,775 | 16,331 | 7 237 120 | true |

**Corrección importante al plan**: la cifra de "4.627 B por firma" no es el
tamaño de la prueba Dovetail; 4 627 B es el tamaño de **una firma ML-DSA-87
FIPS 204 individual**. La prueba Dovetail real es de **~108–113 KB en total**
para 256–8 192 firmas (no crece linealmente; 256 firmas ocupan 108 136 B, no
~1,2 MB, y 8 192 ocupan 113 080 B, no decenas de MB). Por tanto:
- el umbral "lote de 256 > 2 MB ⇒ solo off-chain" **no se cumple**: 108 KB
  cabe en calldata de Ethereum (~6,92 M gas a 64 gas/B) y en un recibo;
- el patrón operativo correcto sigue siendo digest G10PQC1 de 39 B on-chain
  + prueba completa off-chain en recibo/capa de datos; también es viable
  publicar la prueba completa en calldata para lotes pequeños/medianos
  (hasta 8 192 firmas, ~7,24 M gas), aunque Dovetail sigue sin auditar y
  el prove en 2 vCPU supera el umbral de 1,5 s (dependiente de hardware).

## 4. Prioridad 4 — firma individual con fast-ml-dsa

- `fast-ml-dsa 0.1.1` (repo `rioblocks/fast-ml-dsa`, commit
  `d39b757cf137f5baad4843bf58f5a60e86a6d044`, Apache-2.0/MIT).
- Integración aislada en `crates/g10-pqc-optimizer/sign-layer/` → bin
  `g10_sign_individual`; salida real en `evidence/g10_sign_individual.json`
  (fixture `g10_sign_individual.txt`):

| magnitud | valor local (AVX2, sin AVX-512) | umbral |
|---|---:|---|
| keygen desde semilla | 459,759 µs | — |
| firma en caliente (determinista, ctx) | **181,448 µs** | ≤ 1 000 µs: **PASA** |
| firma fría desde semilla (keygen+firma) | 703,101 µs | ≤ 1 000 µs: **PASA** |
| verificación | 422,297 µs | — |
| pk / firma | 2 592 B / 4 627 B | — |
| verificación `fast-ml-dsa` / independiente `ml-dsa 0.1.3` | true / true | — |
| mensaje/contexto alterados | rechazados | — |
| fixture releído y verificado | true | — |

Una ejecución previa en scratch dio 136,4 µs (caliente), 540,4 µs (fría) y
305,6 µs (verify); la variación es de carga de CPU. En ambos casos la firma
individual ML-DSA-87 queda por debajo de 1 ms en esta máquina. El README del
crate reporta ~45 µs en Zen 5 con AVX-512; aquí no hay AVX-512. Tests: 1/1;
fmt y clippy `-D warnings` limpios.

## 5. Prioridades 5 y 6

- **5 (T como identidad [C])**: se mantiene la documentación de falsación
  F4 (0,00 % de mejora en tamaño/tiempo; [C] para identidad geométrica). No
  se añade benchmark nuevo de T como optimizador.
- **6 (RutticeQCD / observables GEM+CSM)**: no ejecutada en esta ronda
  (opcional; requiere integración lattice QCD y no bloquea las capas de
  firma/agregación). Queda pendiente si se quiere el falsador de
  consistencia geométrica.

## 6. Matriz BIQF actualizada

| pieza | estado | evidencia |
|---|---|---|
| TALUS-MPC ML-DSA-87 | [E] rendimiento online 2,7–5,3 ms; [E] offline 54–101 s/entrada; sin auditar | `g10_talus_bench`; firma FIPS 204 verificada por `ml-dsa 0.1.3` |
| TALUS-TEE | [E] declarado en paper | no hay crate en el repositorio publicado; no medido |
| qp-rusty-crystals-hdwallet | [E] integrado (capa aislada) | `g10_hd_integration`; 3 cadenas, determinista, verificación fips204 |
| qp vía crates.io en workspace principal | [X] evitar pin exacto | forzaría downgrade serde/thiserror y recompilar Dovetail; vendorizado con pines relajados |
| Dovetail ML-DSA-87 | [E] real | prueba 108–113 KB para 256–8 192 firmas; corrige la cifra de 4,6 KB/firma del plan |
| fast-ml-dsa ML-DSA-87 | [E] real | firma 181 µs caliente / 703 µs fría; ≤1 ms PASA |
| lattice-hd-wallets | [E] parcial | solo ML-DSA-44; Raccoon-G Python no usado |
| RutticeQCD / GEM+CSM | [E] literatura | prioridad 6 no ejecutada |

## 7. Verificación de calidad

- Capas nuevas (workspaces propios): `hd-layer` tests 3/3, `sign-layer`
  tests 1/1, `talus-layer` tests 1/1; `cargo fmt --check` y
  `cargo clippy --all-targets -- -D warnings` limpios en las tres.
- Crate G10 principal: `src/` sin cambios (0 diff); `Cargo.lock` intacto;
  solo se añadieron directorios vendorizados y capas a `[workspace].exclude`.
  Los 85 tests de la ronda anterior no se re-ejecutaron porque el código del
  crate no cambió (evitar recompilar Dovetail); siguen siendo la referencia.
- `src/` del crate raíz (`quantum-wallet`): 0 cambios.

## 8. Evidencia y archivos

- `evidence/g10_talus_bench.json`, `g10_talus_mldsa87.txt`,
  `g10_talus_quickstart87.log`.
- `evidence/g10_hd_integration.json`; código `hd-layer/`, `vendor/qp-*/`.
- `evidence/g10_aerie_256.json`, `g10_aerie_512.json`,
  `g10_aerie_1024.json`, `g10_aerie_round.json`, `g10_dovetail_sizes.json`.
- `evidence/g10_sign_individual.json`, `g10_sign_individual.txt`; código
  `sign-layer/`.
- Código y README de vendorizados: `vendor/talus-{core,mpc}`,
  `vendor/qp-{hdwallet,dilithium,poseidon-core}`.

## 9. Pendientes / riesgos

- TALUS: falta el crate TEE; el preprocesamiento offline es pesado
  (decenas de segundos por entrada en 2 vCPU) y el código es prototipo sin
  auditar. Decidir si se adopta como motor MPC con aprovisionamiento offline
  o se mantiene como referencia.
- fast-ml-dsa y qp-rusty-crystals no tienen auditoría externa; el fixture de
  HD usa el vector público de BIP-39, no una semilla real.
- Dovetail: sigue sin auditar; en 2 vCPU el prove de 8 192 firmas supera
  1,5 s; el tamaño real (~113 KB) es favorable frente a la corrección del
  plan (4,6 KB/firma), pero la prueba completa es preferible off-chain.
- Prioridad 6 (RutticeQCD/GEM+CSM) pendiente si se quiere el falsador
  geométrico.
