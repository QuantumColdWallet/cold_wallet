# ml-dsa-threshold vendorizado (g10)

Procedencia: https://github.com/bwang729/ml-dsa-threshold, commit
`222f52464afed2e9aa6ad6b79504a8bc2eb8cc81` (MIT OR Apache-2.0). Se copiaron
`crates/threshold` → `vendor/mldsa-threshold`, `crates/fips204` →
`vendor/fips204` y las licencias. El `Cargo.toml` de `mldsa-threshold`
conserva la ruta relativa `../fips204`, que ahora resuelve a
`vendor/fips204`. No se modifica el código criptográfico. Es software de
investigación sin auditar (2-de-3 threshold ML-DSA-44/65/87, no_std).
