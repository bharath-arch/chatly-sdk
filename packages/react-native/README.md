# chatly-sdk-react-native

Lets [`chatly-sdk`](../../README.md) run in React Native. **Experimental, not on npm yet, and not independently audited** ([#22](https://github.com/bharath-arch/chatly-sdk/issues/22)).

| Part | Status |
|---|---|
| Encryption of messages | Works on an Android emulator and an iOS simulator |
| Storing keys, chat, files | Not yet ([#11](https://github.com/bharath-arch/chatly-sdk/issues/11)) |
| Calls | Not yet |

The encryption is the same Rust code ([`vodozemac`](https://github.com/matrix-org/vodozemac)) as in browsers, compiled for phones instead of to WebAssembly. Phones and browsers can write to each other, and read each other's saved state.

## Use

Import it before anything else, at the top of the app's entry file:

```typescript
import 'chatly-sdk-react-native';
```

- The app must have `@ubjs/react-native` in its own `package.json`, because React Native finds native code only there.
- It needs React Native 0.76 or newer with the new architecture, on 64-bit phones (`arm64-v8a`, and `x86_64` for emulators).
- Expo Go cannot run it, because it contains native code. Use a [development build](https://docs.expo.dev/develop/development-builds/introduction/).

## Develop

Needs Rust. From this folder:

| Command | Purpose |
|---|---|
| `npm run generate` | Rewrites `src/generated` after a change in [`crates/chatly-crypto-native`](../../crates/chatly-crypto-native/) |
| `npm run build:node` | Builds the Rust code for this computer, so that Node.js can run it |
| `npm test` | Tests it with the WebAssembly version. Run `build:node` first |
| `npx jest --setupFiles ./packages/react-native/test/use-native.cjs` | From the root: all tests of the SDK, on the native code |

CI also builds [`example/`](example/) for both platforms, runs it on an emulator and a simulator, and lets the web version read what it wrote. See [`react-native.yml`](../../.github/workflows/react-native.yml).

The bindings come from [uniffi-bindgen-react-native](https://github.com/jhugman/uniffi-bindgen-react-native) in its `jsi2` mode, which is new. The generated API is the same in its older `jsi` mode, so changing to that would not affect the SDK.
