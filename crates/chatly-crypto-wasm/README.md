# chatly-crypto-wasm

WebAssembly bindings to [`vodozemac`](https://github.com/matrix-org/vodozemac), covering only what Chatly uses. No cryptography is implemented here. The reasons are in [ADR 0001](../../docs/adr/0001-crypto-foundation.md).

The compiled output is committed in `src/crypto/vodozemac/generated/`, so you only need Rust to change this crate:

```bash
cargo install wasm-bindgen-cli@0.2.130 --locked
npm run build:wasm
```

`rustup` installs the pinned compiler and WebAssembly target from `rust-toolchain.toml`. To use another toolchain, set `CARGO` and `RUSTC`.

The build does not depend on where the repository is checked out, so rebuilding with the same compiler reproduces the committed files. The committed binary was built with Ubuntu's `rustc-1.97` package (1.97.1); a compiler from another source can produce a different binary. CI [rebuilds the files](../../.github/workflows/webassembly.yml) in the same way, and fails if they differ.

When updating `vodozemac`, read its changelog for security fixes and run `cargo audit`.
