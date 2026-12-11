### Documentation rules
- Every fenced code block in doc comments MUST have a language tag.
- `rust` (or empty) = compiled as a doctest (use only for real Rust examples).
- `text` = literal text, not compiled (use for pseudocode, C++, output, etc.).
- `bash`, `json`, `toml`, `c++`, `yaml` = highlighted, not compiled.
- Run `cargo test --doc` before committing doc changes.
