/** For packages that bring the SDK to platforms without WebAssembly, such as React Native. */
export { setNativeCrypto } from "./crypto/vodozemac/nativeCrypto.js";
export type {
  NativeAccount,
  NativeCrypto,
  NativeInboundGroupSession,
  NativeInboundSession,
  NativeOutboundGroupSession,
  NativeSession,
} from "./crypto/vodozemac/nativeCrypto.js";
