import type { NativeAccount, NativeCrypto, NativeInboundGroupSession, NativeOutboundGroupSession, NativeSession } from 'chatly-sdk/native';
import type * as Bindings from './generated/chatly_crypto';

/** Fits the generated bindings to what the SDK expects. */
export function createNativeCrypto(bindings: typeof Bindings): NativeCrypto {
  const nothing = () => {};
  /** The bindings put the name of the Rust error before its text */
  const plain = <T>(run: () => T): T => {
    try {
      return run();
    } catch (error) {
      throw new Error((error instanceof Error ? error.message : String(error)).replace(/^\w+\.\w+: /, ''), { cause: error });
    }
  };

  class Session implements NativeSession {
    constructor(private readonly inner: Bindings.NativeSession) {}
    static fromSecretState(state: Uint8Array) {
      return new Session(plain(() => bindings.NativeSession.fromSecretState(state)));
    }
    get id() {
      return this.inner.id();
    }
    encrypt(plaintext: Uint8Array) {
      const { messageType, ciphertext } = plain(() => this.inner.encrypt(plaintext));
      return { messageType, ciphertext, free: nothing };
    }
    decrypt(messageType: number, ciphertext: Uint8Array) {
      return plain(() => this.inner.decrypt(messageType, ciphertext));
    }
    exportSecretState() {
      return this.inner.exportSecretState();
    }
    free() {
      this.inner.uniffiDestroy();
    }
  }

  class Account implements NativeAccount {
    constructor(private readonly inner = new bindings.NativeAccount()) {}
    static fromSecretState(state: Uint8Array) {
      return new Account(plain(() => bindings.NativeAccount.fromSecretState(state)));
    }
    get identityKey() {
      return this.inner.identityKey();
    }
    get signingKey() {
      return this.inner.signingKey();
    }
    get maxOneTimeKeys() {
      return this.inner.maxOneTimeKeys();
    }
    sign(message: Uint8Array) {
      return this.inner.sign(message);
    }
    generateOneTimeKeys(count: number) {
      this.inner.generateOneTimeKeys(count);
    }
    unpublishedOneTimeKeys() {
      return this.inner.unpublishedOneTimeKeys();
    }
    generateFallbackKey() {
      return this.inner.generateFallbackKey();
    }
    markKeysAsPublished() {
      this.inner.markKeysAsPublished();
    }
    createOutboundSession(identityKey: string, oneTimeKey: string) {
      return new Session(plain(() => this.inner.createOutboundSession(identityKey, oneTimeKey)));
    }
    createInboundSession(identityKey: string, messageType: number, ciphertext: Uint8Array) {
      const { session, plaintext } = plain(() => this.inner.createInboundSession(identityKey, messageType, ciphertext));
      let created: Session | undefined = new Session(session);
      return {
        plaintext,
        takeSession() {
          const taken = created;
          created = undefined;
          return taken;
        },
        free() {
          created?.free();
        },
      };
    }
    exportSecretState() {
      return this.inner.exportSecretState();
    }
    free() {
      this.inner.uniffiDestroy();
    }
  }

  class OutboundGroupSession implements NativeOutboundGroupSession {
    constructor(private readonly inner = new bindings.NativeOutboundGroupSession()) {}
    static fromSecretState(state: Uint8Array) {
      return new OutboundGroupSession(plain(() => bindings.NativeOutboundGroupSession.fromSecretState(state)));
    }
    get id() {
      return this.inner.id();
    }
    get messageIndex() {
      return this.inner.messageIndex();
    }
    sessionKey() {
      return this.inner.sessionKey();
    }
    encrypt(plaintext: Uint8Array) {
      return this.inner.encrypt(plaintext);
    }
    exportSecretState() {
      return this.inner.exportSecretState();
    }
    free() {
      this.inner.uniffiDestroy();
    }
  }

  class InboundGroupSession implements NativeInboundGroupSession {
    private readonly inner: Bindings.NativeInboundGroupSession;
    constructor(source: string | Bindings.NativeInboundGroupSession) {
      this.inner = typeof source === 'string' ? plain(() => new bindings.NativeInboundGroupSession(source)) : source;
    }
    static fromSecretState(state: Uint8Array) {
      return new InboundGroupSession(plain(() => bindings.NativeInboundGroupSession.fromSecretState(state)));
    }
    get id() {
      return this.inner.id();
    }
    get firstKnownIndex() {
      return this.inner.firstKnownIndex();
    }
    decrypt(ciphertext: Uint8Array) {
      return { ...plain(() => this.inner.decrypt(ciphertext)), free: nothing };
    }
    exportSecretState() {
      return this.inner.exportSecretState();
    }
    free() {
      this.inner.uniffiDestroy();
    }
  }

  return {
    version: 1,
    verifySignature: (key, message, signature) => plain(() => bindings.verifySignature(key, message, signature)),
    Account,
    Session,
    OutboundGroupSession,
    InboundGroupSession,
  };
}
