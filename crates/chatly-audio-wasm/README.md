# chatly-audio-wasm

Removes noise from a microphone, for [`NoiseRemoval`](../../docs/calls.md#effects). It wraps [nnnoiseless](https://github.com/jneem/nnnoiseless), a port of [RNNoise](https://jmvalin.ca/demo/rnnoise/) to Rust, with its trained model.

```bash
cargo test --release                  # In this directory
node scripts/build-wasm.mjs audio     # In the root: writes src/calls/effects/generated/
```

The result is checked in, so that nobody needs Rust to work on the rest. Rebuild it after every change here, with the compiler that the [README of chatly-crypto-wasm](../chatly-crypto-wasm/README.md) names. CI checks that it is the same.
