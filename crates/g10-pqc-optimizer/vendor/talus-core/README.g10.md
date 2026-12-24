# TALUS vendorizado (g10)

Procedencia: https://github.com/codebat-research/talus, commit
`0df74b837465c16ae25c5a63f62dc60bc0c255fb` (Apache-2.0), paper
arXiv:2603.22109 (Leo Kao, Raymond Chang). Se copiaron únicamente
`crates/talus-core/src`, `crates/talus-mpc/src` y `LICENSE`.

Cambios de G10: solo los `Cargo.toml`; los campos `workspace = true` se
sustituyeron por las versiones concretas que usa el workspace original
(rand 0.8, rand_chacha 0.3, sha3 0.10, zeroize 1.7, rayon 1.11, ring 0.17)
para poder compilarlo como dependencia de ruta fuera de su workspace. El
código criptográfico no se modifica. El repositorio publicado **no incluye**
el crate `talus-tee`; solo `talus-core`, `talus-mpc` y `talus-bench`.
