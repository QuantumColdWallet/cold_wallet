# qp-rusty-crystals vendorizado (g10)

Procedencia: crates.io `qp-rusty-crystals-hdwallet 4.1.1`,
`qp-rusty-crystals-dilithium 4.1.1`, `qp-poseidon-core 3.1.0`
(Quantus Network; Apache-2.0/MIT-0 según cada crate; repo
https://github.com/Quantus-Network/qp-rusty-crystals). La API de la versión
4.1.1 publicada devuelve `Keypair` por valor; el commit de GitHub probado en
Fase 0 (`5444a5f`) usa la variante más nueva con `Keypair::zeroed()`/`&mut`,
pero las claves derivadas son idénticas en las tres cadenas.

Cambios de G10: solo los `Cargo.toml` de los tres crates vendorizados; los
pines exactos (`serde = "=1.0.228"`, `thiserror = "=2.0.18"`,
`zeroize = "=1.8.2"`, etc.) se relajaron a rangos compatibles y las
dependencias internas pasaron a `path` relativo. Motivo: el crate publicado
fija versiones exactas que forzaban un downgrade global de `serde` y
`thiserror` en el workspace G10 y recompilaban `dovetail-proof-prover`
(~35 min en 2 vCPU). El código criptográfico no se modifica.
