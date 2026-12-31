# chatly-crypto-native

iOS and Android bindings to [`vodozemac`](https://github.com/matrix-org/vodozemac), covering only what Chatly uses. No cryptography is implemented here.

It does the same as [`chatly-crypto-wasm`](../chatly-crypto-wasm/), for apps that cannot run WebAssembly. Both must use the same version of `vodozemac` and of the protocol, or phones and browsers cannot talk to each other. The tests in [`packages/react-native`](../../packages/react-native/) check that they can.

After a change, run `npm run generate` in `packages/react-native`.
