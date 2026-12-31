// For the tests of the SDK: jest --setupFiles ./packages/react-native/test/use-native.cjs
// eslint-disable-next-line @typescript-eslint/no-require-imports
const { crypto } = require('../build/node/native.cjs');
Object.defineProperty(globalThis, Symbol.for('chatly-sdk.native-crypto'), { value: crypto, configurable: true });
