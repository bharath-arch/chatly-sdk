/** For packages that bring the SDK to platforms without WebAssembly, such as React Native. */
export { setNativeCrypto } from "./crypto/vodozemac/nativeCrypto.js";
export { ConfigError, EncryptionError, StorageError } from "./utils/errors.js";
export type { KeyStore } from "./keystore/adapters.js";
export type { LocalIdentity } from "./models/user.js";
export type {
  NativeAccount,
  NativeCrypto,
  NativeInboundGroupSession,
  NativeInboundSession,
  NativeOutboundGroupSession,
  NativeSession,
} from "./crypto/vodozemac/nativeCrypto.js";
