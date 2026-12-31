import { ConfigError, EncryptionError, StorageError } from 'chatly-sdk/native';
import type { KeyStore, LocalIdentity } from 'chatly-sdk/native';
import type * as Bindings from './generated/chatly_crypto';

/** What the key store needs from the platform, see NativeChatlyKeys.ts */
export interface PlatformKeys {
  directory(name: string): Promise<string>;
  loadKey(name: string, create: boolean): Promise<string | null>;
}

type Records = Bindings.NativeRecordStore;

const KEY_BYTES = 32;
const IDENTITY = 'identity';
const secretName = (name: string) => `secret:${name}`;

const fromBinary = (text: string) => Uint8Array.from(text, (char) => char.charCodeAt(0));
/** JSON in ASCII, because not every version of Hermes has TextDecoder */
const encode = (value: unknown) =>
  fromBinary(JSON.stringify(value).replace(/[^\x20-\x7e]/g, (char) => `\\u${char.charCodeAt(0).toString(16).padStart(4, '0')}`));
const decode = (bytes: Uint8Array): unknown => JSON.parse(Array.from(bytes, (byte) => String.fromCharCode(byte)).join(''));

export function createKeyStoreClass(bindings: typeof Bindings, keys: PlatformKeys) {
  // One for each name, because they use the same files
  const opened = new Map<string, Promise<Records>>();

  async function open(name: string): Promise<Records> {
    let directory: string;
    let key: string | null;
    try {
      directory = await keys.directory(name);
      key = await keys.loadKey(name, false);
      if (key === null && !bindings.hasRecords(directory)) key = await keys.loadKey(name, true);
    } catch (error) {
      // Such as before the phone was unlocked for the first time after it started
      throw new StorageError('Could not get the key of the key store', true, { reason: reason(error) });
    }
    if (key === null) {
      throw new EncryptionError('The key protecting the stored records is missing. Delete every user to start again', { name });
    }
    const bytes = fromBinary(atob(key));
    if (bytes.length !== KEY_BYTES) throw new EncryptionError('The key protecting the stored records is damaged', { name });
    return run(async () => bindings.NativeRecordStore.open(directory, bytes));
  }

  function records(name: string): Promise<Records> {
    let store = opened.get(name);
    if (!store) {
      store = open(name);
      opened.set(name, store);
      store.catch(() => opened.delete(name)); // Allow a retry
    }
    return store;
  }

  async function run<T>(work: () => Promise<T>, userId?: string): Promise<T> {
    try {
      return await work();
    } catch (error) {
      const details = userId === undefined ? undefined : { userId };
      if (bindings.StoreError.instanceOf(error) && error.tag === bindings.StoreError_Tags.Unreadable) {
        throw new EncryptionError('Could not decrypt the stored record', details);
      }
      throw new StorageError('Could not use the key store', true, { ...details, reason: reason(error) });
    }
  }

  /**
   * Key store for phones. Identities and secrets are encrypted in files with AES-256-GCM. The
   * key is in the iOS Keychain, or protected by Android Keystore, so a copy of the files alone
   * does not reveal them.
   *
   * It stays on the phone: backups leave out both the files and the key, because restoring an
   * old state could reuse message keys. After a restore, or on a new phone, users start with
   * new keys. The records can be read once the phone was unlocked after it started, also while
   * it is locked again, so that messages can arrive.
   *
   * Whoever controls the unlocked phone, or code inside the app, can still use the key.
   */
  return class ReactNativeKeyStore implements KeyStore {
    /** `name` separates key stores in one app. Letters, digits, `.`, `_` and `-`. */
    constructor(private readonly name: string = 'default') {
      if (!/^[A-Za-z0-9_-][A-Za-z0-9._-]{0,63}$/.test(name)) throw new ConfigError('The name of a key store is not valid');
    }

    async save(identity: LocalIdentity): Promise<void> {
      const { userId, publicKey, privateKey } = identity;
      await this.write(userId, IDENTITY, encode({ userId, publicKey, privateKey }));
    }

    async load(userId: string): Promise<LocalIdentity | undefined> {
      const bytes = await this.read(userId, IDENTITY);
      if (!bytes) return undefined;
      const value = decode(bytes) as Partial<LocalIdentity>;
      if (value.userId !== userId || typeof value.publicKey !== 'string' || typeof value.privateKey !== 'string') {
        throw new EncryptionError('Stored identity is malformed', { userId });
      }
      return { userId, publicKey: value.publicKey, privateKey: value.privateKey };
    }

    /** Also works if the key was lost. */
    async delete(userId: string): Promise<void> {
      let store: Records;
      try {
        store = await records(this.name);
      } catch (error) {
        if (!(error instanceof EncryptionError)) throw error;
        const directory = await keys.directory(this.name);
        return run(async () => bindings.removeOwnerWithoutKey(directory, userId), userId);
      }
      await run(() => store.removeOwner(userId), userId);
    }

    async saveSecret(userId: string, name: string, secret: Uint8Array): Promise<void> {
      // Copied now: the caller may change it while the store opens
      await this.write(userId, secretName(name), new Uint8Array(secret));
    }

    async loadSecret(userId: string, name: string): Promise<Uint8Array | undefined> {
      return this.read(userId, secretName(name));
    }

    async deleteSecret(userId: string, name: string): Promise<void> {
      const store = await records(this.name);
      await run(() => store.remove(userId, secretName(name)), userId);
    }

    private async write(userId: string, record: string, bytes: Uint8Array): Promise<void> {
      const store = await records(this.name);
      await run(() => store.write(userId, record, bytes), userId);
    }

    private async read(userId: string, record: string): Promise<Uint8Array | undefined> {
      const store = await records(this.name);
      return run(() => store.read(userId, record), userId);
    }
  };
}

function reason(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}
