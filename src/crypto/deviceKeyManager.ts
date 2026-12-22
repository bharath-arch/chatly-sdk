import type { KeyStore } from "../keystore/adapters.js";
import type { ClaimedKeys, DeviceKeys, SignedKey } from "../models/deviceKeys.js";
import type { KeyDirectoryAdapter } from "../stores/adapters.js";
import { EncryptionError, SDKError, SessionError } from "../utils/errors.js";
import { loadVodozemac, OlmAccount, verifySignature } from "./vodozemac/index.js";

const ACCOUNT_SECRET = "olm-account";
const RECORD_VERSION = 1;
/** The previous fallback key stays usable until the next rotation. */
const FALLBACK_KEY_MAX_AGE = 7 * 24 * 60 * 60 * 1000;

/** What the key store holds. `account` is private: vodozemac's state, which is JSON text. */
interface AccountRecord {
  version: number;
  account: string;
  deviceKeys: DeviceKeys;
  fallbackCreatedAt: number;
}

export interface PublishKeysOptions {
  /**
   * Replace an identity that another installation published. Contacts will see a new
   * key, and messages already sent to the old one cannot be read here.
   */
  replaceIdentity?: boolean;
}

export interface PublicIdentity {
  identityKey: string;
  signingKey: string;
}

/** Verified keys for starting a session with a user. */
export interface SessionKeys extends PublicIdentity {
  oneTimeKey: string;
  /** True if the user had no one-time keys left */
  usedFallbackKey: boolean;
}

// What each signature covers. The label keeps one kind of key from being passed off as
// another, and the user ID and identity key keep it from being moved to someone else.
type KeyKind = "identity" | "one-time" | "fallback";

function signedContent(kind: KeyKind, userId: string, identityKey: string, key: string): Uint8Array {
  return new TextEncoder().encode(
    JSON.stringify([`chatly-${kind}-key`, 1, userId, identityKey, key])
  );
}

// Global, because an app can load this package twice, as an ES module and as CommonJS. Two
// sets of locks would let two tasks use the same keys at once.
const LOCKS = Symbol.for("chatly-sdk.locks");
const shared = globalThis as { [LOCKS]?: WeakMap<KeyStore, Map<string, Promise<unknown>>> };
const locks = (shared[LOCKS] ??= new WeakMap());

/**
 * Run one task at a time per user, because each loads, changes and saves the same
 * account. Covers other browser tabs if the key store has a `lockName`, but not other
 * processes.
 */
export function exclusively<T>(keyStore: KeyStore, userId: string, task: () => Promise<T>): Promise<T> {
  const users = locks.get(keyStore) ?? new Map<string, Promise<unknown>>();
  locks.set(keyStore, users);
  const result = (users.get(userId) ?? Promise.resolve()).then(() => acrossTabs(keyStore, userId, task));
  const settled = result.catch(() => {}).then(() => {
    if (users.get(userId) === settled) users.delete(userId);
  });
  users.set(userId, settled);
  return result;
}

async function acrossTabs<T>(keyStore: KeyStore, userId: string, task: () => Promise<T>): Promise<T> {
  const manager = (globalThis as { navigator?: { locks?: LockManager } }).navigator?.locks;
  if (keyStore.lockName === undefined || !manager) return task();
  // The task must not reject inside the lock: Firefox then reports it as unhandled, too
  let finish!: () => Promise<T>;
  await manager.request(JSON.stringify([keyStore.lockName, userId]), async () => {
    try {
      const result = await task();
      finish = async () => result;
    } catch (error) {
      finish = () => Promise.reject(error);
    }
  });
  return finish();
}

function sameDeviceKeys(a: DeviceKeys, b: DeviceKeys): boolean {
  return (
    a.identityKey === b.identityKey &&
    a.signingKey === b.signingKey &&
    a.signature === b.signature &&
    a.fallbackKey?.key === b.fallbackKey.key &&
    a.fallbackKey.signature === b.fallbackKey.signature
  );
}

/**
 * Publishes a user's public encryption keys, and fetches and checks other users'.
 */
export class DeviceKeyManager {
  constructor(
    private readonly keyStore: KeyStore,
    private readonly directory: KeyDirectoryAdapter
  ) {}

  /**
   * Create this device's encryption identity if needed, then upload whatever the
   * directory is missing. Safe to repeat, for example on every start.
   *
   * Returns the number of one-time keys uploaded.
   */
  async publish(userId: string, options: PublishKeysOptions = {}): Promise<number> {
    await loadVodozemac();
    return exclusively(this.keyStore, userId, async () => {
      const published = await this.directory.getDeviceKeys(userId);
      const saved = await this.loadRecord(userId);
      const isCurrent =
        published !== undefined && published.identityKey === saved?.deviceKeys.identityKey;
      if (published && !isCurrent && !options.replaceIdentity) {
        throw new SessionError(
          "Another installation already published encryption keys for this user. " +
            "Pass replaceIdentity to replace them.",
          { userId }
        );
      }

      const account = saved
        ? restoreAccount(saved)
        : OlmAccount.create();
      try {
        const remaining = isCurrent ? await this.directory.countOneTimeKeys(userId) : 0;
        const missing = Math.max(0, account.maxOneTimeKeys - remaining);
        const oneTimeKeys = account
          .generateOneTimeKeys(missing)
          .map((key) => this.sign(account, "one-time", userId, key));

        const rotate = !saved || Date.now() - saved.fallbackCreatedAt >= FALLBACK_KEY_MAX_AGE;
        const deviceKeys = rotate ? this.createDeviceKeys(account, userId) : saved.deviceKeys;

        if (missing > 0 || rotate) {
          // Before uploading: a key must never be public without its private half being
          // saved, nor be uploaded twice after a failure.
          account.markKeysAsPublished();
          await this.saveRecord(userId, {
            version: RECORD_VERSION,
            account: accountState(account),
            deviceKeys,
            fallbackCreatedAt: rotate ? Date.now() : saved.fallbackCreatedAt,
          });
        }

        if (!published || !sameDeviceKeys(published, deviceKeys)) {
          await this.directory.putDeviceKeys(deviceKeys);
        }
        if (oneTimeKeys.length > 0) {
          await this.directory.addOneTimeKeys(userId, deviceKeys.identityKey, oneTimeKeys);
        }
        return oneTimeKeys.length;
      } finally {
        account.free();
      }
    });
  }

  /**
   * Claim keys for starting a session with a user, and check every signature. This
   * uses up one of their one-time keys.
   */
  async claim(userId: string): Promise<SessionKeys> {
    await loadVodozemac();
    const claimed = await this.directory.claimKeys(userId);
    if (!claimed) {
      throw new SessionError("This user has not published encryption keys", { userId });
    }
    try {
      return verifyClaimedKeys(userId, claimed);
    } catch (error) {
      if (error instanceof SDKError) throw error;
      throw new EncryptionError("The key directory returned malformed keys", { userId });
    }
  }

  /** A user's published identity, checked, or `undefined` if they have none. */
  async identityOf(userId: string): Promise<PublicIdentity | undefined> {
    await loadVodozemac();
    const deviceKeys = await this.directory.getDeviceKeys(userId);
    if (!deviceKeys) return undefined;
    verifyIdentity(userId, deviceKeys);
    return { identityKey: deviceKeys.identityKey, signingKey: deviceKeys.signingKey };
  }

  /** A local user's own public identity. */
  async ownIdentity(userId: string): Promise<PublicIdentity> {
    const { identityKey, signingKey } = (await this.requireRecord(userId)).deviceKeys;
    return { identityKey, signingKey };
  }

  /**
   * Load a local user's private account. The caller must hold the user's lock (see
   * `exclusively`), call `save()` after changing it, and free it.
   */
  async loadAccount(userId: string): Promise<{ current: OlmAccount; save: () => Promise<void> }> {
    const record = await this.requireRecord(userId);
    const current = restoreAccount(record);
    return {
      current,
      save: () => this.saveRecord(userId, { ...record, account: accountState(current) }),
    };
  }

  private createDeviceKeys(account: OlmAccount, userId: string): DeviceKeys {
    const { identityKey, signingKey } = account;
    return {
      userId,
      identityKey,
      signingKey,
      signature: account.sign(signedContent("identity", userId, identityKey, signingKey)),
      fallbackKey: this.sign(account, "fallback", userId, account.generateFallbackKey()),
    };
  }

  private sign(account: OlmAccount, kind: KeyKind, userId: string, key: string): SignedKey {
    return { key, signature: account.sign(signedContent(kind, userId, account.identityKey, key)) };
  }

  private async saveRecord(userId: string, record: AccountRecord): Promise<void> {
    const bytes = new TextEncoder().encode(JSON.stringify(record));
    await this.keyStore.saveSecret(userId, ACCOUNT_SECRET, bytes);
  }

  private async requireRecord(userId: string): Promise<AccountRecord> {
    const record = await this.loadRecord(userId);
    if (!record) {
      throw new SessionError("This user has no encryption keys yet. Call publishKeys() first.", {
        userId,
      });
    }
    return record;
  }

  private async loadRecord(userId: string): Promise<AccountRecord | undefined> {
    const bytes = await this.keyStore.loadSecret(userId, ACCOUNT_SECRET);
    if (!bytes) return undefined;
    let record: AccountRecord | undefined;
    try {
      record = JSON.parse(new TextDecoder().decode(bytes)) as AccountRecord;
    } catch {
      // Reported below, without the parser's message, which can quote the input
    }
    if (record?.version !== RECORD_VERSION) {
      throw new EncryptionError("The stored encryption account cannot be read", { userId });
    }
    return record;
  }
}

function restoreAccount(record: AccountRecord): OlmAccount {
  return OlmAccount.fromSecretState(new TextEncoder().encode(record.account));
}

function accountState(account: OlmAccount): string {
  return new TextDecoder("utf-8", { fatal: true }).decode(account.exportSecretState());
}

// The directory is not trusted, so everything it returns is checked.

function verifyKey(kind: KeyKind, { userId, identityKey, signingKey }: DeviceKeys, signed: SignedKey) {
  verifySignature(signingKey, signedContent(kind, userId, identityKey, signed.key), signed.signature);
}

function verifyIdentity(userId: string, deviceKeys: DeviceKeys): void {
  if (deviceKeys.userId !== userId) {
    throw new EncryptionError("The key directory returned another user's keys", { userId });
  }
  verifyKey("identity", deviceKeys, { key: deviceKeys.signingKey, signature: deviceKeys.signature });
}

function verifyClaimedKeys(userId: string, { deviceKeys, oneTimeKey }: ClaimedKeys): SessionKeys {
  verifyIdentity(userId, deviceKeys);
  const { identityKey, signingKey, fallbackKey } = deviceKeys;
  if (oneTimeKey) {
    verifyKey("one-time", deviceKeys, oneTimeKey);
  } else {
    verifyKey("fallback", deviceKeys, fallbackKey);
  }
  return {
    identityKey,
    signingKey,
    oneTimeKey: (oneTimeKey ?? fallbackKey).key,
    usedFallbackKey: !oneTimeKey,
  };
}
