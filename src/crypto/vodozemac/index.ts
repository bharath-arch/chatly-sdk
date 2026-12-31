/**
 * Chatly's internal boundary around vodozemac (Olm and Megolm), see ADR 0001.
 *
 * Internal: not exported from the package. Call `await loadVodozemac()` once
 * before using anything else here.
 *
 * - Ratchets change on every encrypt and decrypt. Save the new state before
 *   sending a message or showing a decrypted one; restoring an old state would
 *   reuse message keys.
 * - These classes authenticate the message, not its envelope. Callers must put the
 *   sender, recipient or group, and message ID inside the plaintext and check them.
 * - Where an app has set native code with `setNativeCrypto()`, that is used instead of
 *   WebAssembly. Both have the same formats.
 * - Objects live outside JavaScript's memory. Call `free()` to wipe one as soon as it is no
 *   longer needed; otherwise that happens at some point after garbage collection.
 */
import { ConfigError, EncryptionError } from "../../utils/errors.js";
import init, * as wasm from "./generated/bindings.js";
import { WASM_BASE64 } from "./generated/wasm.js";
import { nativeCrypto } from "./nativeCrypto.js";
import type {
  NativeAccount,
  NativeCrypto,
  NativeInboundGroupSession,
  NativeOutboundGroupSession,
  NativeSession,
} from "./nativeCrypto.js";

type Bytes = Uint8Array;

/**
 * Serialized private state, unencrypted. Only ever hand this to something that
 * encrypts it on the device, such as a key store.
 */
export type SecretState = Uint8Array;

export interface OlmMessage {
  /** 0 = pre-key message, which can start a session; 1 = normal message */
  type: 0 | 1;
  ciphertext: Bytes;
}

let loading: Promise<void> | undefined;
let backend: NativeCrypto | undefined;

const webAssembly: NativeCrypto = {
  version: 1,
  verifySignature: (key, message, signature) => wasm.verifySignature(key, message, signature),
  Account: wasm.WasmAccount,
  Session: wasm.WasmSession,
  OutboundGroupSession: wasm.WasmOutboundGroupSession,
  InboundGroupSession: wasm.WasmInboundGroupSession,
};

/**
 * Compile the WebAssembly module, unless there is native code. Safe to call repeatedly.
 * In browsers, a Content Security Policy must allow 'wasm-unsafe-eval'.
 */
export function loadVodozemac(): Promise<void> {
  loading ??= (async () => {
    backend = nativeCrypto();
    if (backend) return;
    const bytes = Uint8Array.from(atob(WASM_BASE64), (char) => char.charCodeAt(0));
    await init({ module_or_path: bytes });
    backend = webAssembly;
  })().catch((error: unknown) => {
    loading = undefined; // Allow a retry
    throw new ConfigError("Could not load the vodozemac WebAssembly module", {
      reason: error instanceof Error ? error.message : String(error),
    });
  });
  return loading;
}

/** Run a call into WebAssembly or native code, turning any failure into a typed error. */
function call<T>(action: string, run: (crypto: NativeCrypto) => T): T {
  if (!backend) {
    throw new ConfigError("Call loadVodozemac() before using vodozemac");
  }
  try {
    return run(backend);
  } catch (error) {
    throw new EncryptionError(`Could not ${action}`, {
      reason: error instanceof Error ? error.message : String(error),
    });
  }
}

/** Throws unless `signature` is a valid Ed25519 signature of `message`. */
export function verifySignature(signingKey: string, message: Bytes, signature: string): void {
  call("verify signature", (crypto) => crypto.verifySignature(signingKey, message, signature));
}

/** A user's identity keys and one-time keys. */
export class OlmAccount {
  private constructor(private readonly inner: NativeAccount) {}

  static create(): OlmAccount {
    return call("create account", (crypto) => new OlmAccount(new crypto.Account()));
  }

  static fromSecretState(state: SecretState): OlmAccount {
    return call("restore account", (crypto) => new OlmAccount(crypto.Account.fromSecretState(state)));
  }

  /** Public Curve25519 key, used to start sessions */
  get identityKey(): string {
    return call("read identity key", () => this.inner.identityKey);
  }

  /** Public Ed25519 key, used to verify signatures */
  get signingKey(): string {
    return call("read signing key", () => this.inner.signingKey);
  }

  /** How many one-time keys to keep on the server at most */
  get maxOneTimeKeys(): number {
    return call("read one-time key limit", () => this.inner.maxOneTimeKeys);
  }

  sign(message: Bytes): string {
    return call("sign message", () => this.inner.sign(message));
  }

  /**
   * Generate one-time keys and return every key not yet marked as published. Call
   * `markKeysAsPublished()` and save the account before uploading them: if an upload
   * fails halfway, uploading the same keys again could hand one out twice.
   */
  generateOneTimeKeys(count: number): string[] {
    return call("generate one-time keys", () => {
      if (!Number.isInteger(count) || count < 0 || count > this.inner.maxOneTimeKeys) {
        throw new Error("invalid one-time key count");
      }
      this.inner.generateOneTimeKeys(count);
      return this.inner.unpublishedOneTimeKeys();
    });
  }

  /**
   * Replace the key that is handed out when no one-time keys are left. Messages to
   * the previous fallback key stay readable until the next replacement.
   */
  generateFallbackKey(): string {
    return call("generate fallback key", () => {
      const key = this.inner.generateFallbackKey();
      if (!key) throw new Error("no fallback key was created");
      return key;
    });
  }

  markKeysAsPublished(): void {
    call("mark keys as published", () => this.inner.markKeysAsPublished());
  }

  /** Start a session with someone, using a one-time key they published. */
  createOutboundSession(identityKey: string, oneTimeKey: string): OlmSession {
    return call("create session", () =>
      OlmSession.wrap(this.inner.createOutboundSession(identityKey, oneTimeKey))
    );
  }

  /**
   * Accept a session from its first message. This uses up the one-time key, so save
   * the account as well as the new session.
   *
   * `identityKey` must be the sender's key as you already know it, not a value
   * taken from the message's envelope.
   */
  createInboundSession(
    identityKey: string,
    message: OlmMessage
  ): { session: OlmSession; plaintext: Bytes } {
    return call("accept session", () => {
      const created = this.inner.createInboundSession(identityKey, message.type, message.ciphertext);
      try {
        const plaintext = created.plaintext;
        return { session: OlmSession.wrap(created.takeSession()!), plaintext };
      } finally {
        created.free();
      }
    });
  }

  exportSecretState(): SecretState {
    return call("export account", () => this.inner.exportSecretState());
  }

  free(): void {
    this.inner.free();
  }
}

/** A 1:1 session. Every message has its own key. */
export class OlmSession {
  private constructor(private readonly inner: NativeSession) {}

  /** @internal */
  static wrap(inner: NativeSession): OlmSession {
    return new OlmSession(inner);
  }

  static fromSecretState(state: SecretState): OlmSession {
    return call("restore session", (crypto) => new OlmSession(crypto.Session.fromSecretState(state)));
  }

  get id(): string {
    return call("read session ID", () => this.inner.id);
  }

  encrypt(plaintext: Bytes): OlmMessage {
    return call("encrypt message", () => {
      const message = this.inner.encrypt(plaintext);
      try {
        return { type: message.messageType as 0 | 1, ciphertext: message.ciphertext };
      } finally {
        message.free();
      }
    });
  }

  /** Each message can be decrypted once; a replay throws. */
  decrypt(message: OlmMessage): Bytes {
    return call("decrypt message", () => this.inner.decrypt(message.type, message.ciphertext));
  }

  exportSecretState(): SecretState {
    return call("export session", () => this.inner.exportSecretState());
  }

  free(): void {
    this.inner.free();
  }
}

/**
 * The sending side of a group session. Each sender has their own. Megolm does not
 * recover from a leaked key, so replace the session when membership changes and
 * after a limited number of messages or time.
 */
export class MegolmOutboundSession {
  private constructor(private readonly inner: NativeOutboundGroupSession) {}

  static create(): MegolmOutboundSession {
    return call(
      "create group session",
      (crypto) => new MegolmOutboundSession(new crypto.OutboundGroupSession())
    );
  }

  static fromSecretState(state: SecretState): MegolmOutboundSession {
    return call(
      "restore group session",
      (crypto) => new MegolmOutboundSession(crypto.OutboundGroupSession.fromSecretState(state))
    );
  }

  get id(): string {
    return call("read group session ID", () => this.inner.id);
  }

  /** Index of the next message, starting at 0 */
  get messageIndex(): number {
    return call("read message index", () => this.inner.messageIndex);
  }

  /**
   * The key members need to read messages from the current index on. Secret: send it
   * only inside an Olm session.
   */
  exportSessionKey(): string {
    return call("export group session key", () => this.inner.sessionKey());
  }

  encrypt(plaintext: Bytes): Bytes {
    return call("encrypt group message", () => this.inner.encrypt(plaintext));
  }

  exportSecretState(): SecretState {
    return call("export group session", () => this.inner.exportSecretState());
  }

  free(): void {
    this.inner.free();
  }
}

/** The receiving side of one sender's group session. */
export class MegolmInboundSession {
  private constructor(private readonly inner: NativeInboundGroupSession) {}

  /** `sessionKey` must have arrived over an Olm session with the sender. */
  static fromSessionKey(sessionKey: string): MegolmInboundSession {
    return call(
      "import group session key",
      (crypto) => new MegolmInboundSession(new crypto.InboundGroupSession(sessionKey))
    );
  }

  static fromSecretState(state: SecretState): MegolmInboundSession {
    return call(
      "restore group session",
      (crypto) => new MegolmInboundSession(crypto.InboundGroupSession.fromSecretState(state))
    );
  }

  get id(): string {
    return call("read group session ID", () => this.inner.id);
  }

  /** Messages before this index cannot be decrypted */
  get firstKnownIndex(): number {
    return call("read first known index", () => this.inner.firstKnownIndex);
  }

  /**
   * Megolm does not detect replays: the same message decrypts again. Callers must
   * bind something unique, such as the message ID, inside the plaintext and check it.
   */
  decrypt(ciphertext: Bytes): { plaintext: Bytes; messageIndex: number } {
    return call("decrypt group message", () => {
      const decrypted = this.inner.decrypt(ciphertext);
      try {
        return { plaintext: decrypted.plaintext, messageIndex: decrypted.messageIndex };
      } finally {
        decrypted.free();
      }
    });
  }

  exportSecretState(): SecretState {
    return call("export group session", () => this.inner.exportSecretState());
  }

  free(): void {
    this.inner.free();
  }
}
