import { ConfigError } from "../../utils/errors.js";

interface Stateful {
  exportSecretState(): Uint8Array;
  /** Wipes the object from memory. It cannot be used afterwards. */
  free(): void;
}

export interface NativeAccount extends Stateful {
  readonly identityKey: string;
  readonly signingKey: string;
  readonly maxOneTimeKeys: number;
  sign(message: Uint8Array): string;
  generateOneTimeKeys(count: number): void;
  unpublishedOneTimeKeys(): string[];
  generateFallbackKey(): string | undefined;
  markKeysAsPublished(): void;
  createOutboundSession(identityKey: string, oneTimeKey: string): NativeSession;
  createInboundSession(identityKey: string, messageType: number, ciphertext: Uint8Array): NativeInboundSession;
}

export interface NativeInboundSession {
  readonly plaintext: Uint8Array;
  /** Moves the session out. Returns `undefined` the second time. */
  takeSession(): NativeSession | undefined;
  free(): void;
}

export interface NativeSession extends Stateful {
  readonly id: string;
  encrypt(plaintext: Uint8Array): { readonly messageType: number; readonly ciphertext: Uint8Array; free(): void };
  decrypt(messageType: number, ciphertext: Uint8Array): Uint8Array;
}

export interface NativeOutboundGroupSession extends Stateful {
  readonly id: string;
  readonly messageIndex: number;
  sessionKey(): string;
  encrypt(plaintext: Uint8Array): Uint8Array;
}

export interface NativeInboundGroupSession extends Stateful {
  readonly id: string;
  readonly firstKnownIndex: number;
  decrypt(ciphertext: Uint8Array): { readonly plaintext: Uint8Array; readonly messageIndex: number; free(): void };
}

/**
 * vodozemac (Olm and Megolm) as native code. The format of messages and of saved state is
 * the same as in the WebAssembly module, so apps with either can talk to each other.
 */
export interface NativeCrypto {
  /** Changes when this interface does, so that packages that do not match fail at once */
  readonly version: 1;
  /** Throws unless `signature` is a valid Ed25519 signature of `message`. */
  verifySignature(signingKey: string, message: Uint8Array, signature: string): void;
  readonly Account: { new (): NativeAccount; fromSecretState(state: Uint8Array): NativeAccount };
  readonly Session: { fromSecretState(state: Uint8Array): NativeSession };
  readonly OutboundGroupSession: {
    new (): NativeOutboundGroupSession;
    fromSecretState(state: Uint8Array): NativeOutboundGroupSession;
  };
  readonly InboundGroupSession: {
    new (sessionKey: string): NativeInboundGroupSession;
    fromSecretState(state: Uint8Array): NativeInboundGroupSession;
  };
}

// Not a variable of this module: an app can end up with the ES module and the CommonJS
// version of the SDK, and both must find it
const KEY = Symbol.for("chatly-sdk.native-crypto");
const shared = globalThis as { [KEY]?: NativeCrypto };

/**
 * Use native code for the encryption of messages instead of WebAssembly, on platforms that
 * cannot run WebAssembly. Call it before anything else in the SDK. In React Native, importing
 * `chatly-sdk-react-native` does this.
 *
 * `crypto` sees every key and message, so only pass code you trust as much as the SDK.
 */
export function setNativeCrypto(crypto: NativeCrypto): void {
  if (crypto?.version !== 1) {
    throw new ConfigError("The native encryption does not match this version of chatly-sdk", {
      expected: 1,
      actual: crypto?.version,
    });
  }
  // Two copies would each work. Replacing one that is in use is a mistake.
  if (shared[KEY] && shared[KEY] !== crypto) throw new ConfigError("The native encryption is already set");
  Object.defineProperty(shared, KEY, { value: crypto, configurable: true });
}

/** @internal */
export function nativeCrypto(): NativeCrypto | undefined {
  return Object.hasOwn(shared, KEY) ? shared[KEY] : undefined;
}
