import type { LocalIdentity } from "../models/user.js";
import { EncryptionError, StorageError } from "../utils/errors.js";
import type { KeyStore } from "./adapters.js";
import { decodeIdentity, encodeIdentity, identityAad } from "./identityCodec.js";

const DB_VERSION = 1;
const KEYS = "keys";
const IDENTITIES = "identities";
const WRAPPING_KEY = "wrapping-key";
const IV_LENGTH = 12;

interface EncryptedRecord {
  iv: Uint8Array<ArrayBuffer>;
  ciphertext: ArrayBuffer;
}

function request<T>(req: IDBRequest<T>): Promise<T> {
  return new Promise((resolve, reject) => {
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

function committed(tx: IDBTransaction): Promise<void> {
  return new Promise((resolve, reject) => {
    tx.oncomplete = () => resolve();
    tx.onabort = () => reject(tx.error);
    tx.onerror = () => reject(tx.error);
  });
}

/**
 * Browser key store. Identities are encrypted in IndexedDB with AES-256-GCM under
 * a non-extractable WebCrypto key, so a copy of the stored records alone does not
 * reveal them.
 *
 * Script running on the same origin (XSS) can still use the key through this
 * class. Browsers may also clear site data; call `navigator.storage.persist()` to
 * ask them not to.
 */
export class IndexedDBKeyStore implements KeyStore {
  private database: Promise<IDBDatabase> | undefined;

  constructor(private readonly databaseName: string = "chatly-keystore") {}

  async save(identity: LocalIdentity): Promise<void> {
    const db = await this.open();
    const key = await this.wrappingKey(db);
    const iv = crypto.getRandomValues(new Uint8Array(IV_LENGTH));
    const ciphertext = await crypto.subtle.encrypt(
      { name: "AES-GCM", iv, additionalData: identityAad(identity.userId) },
      key,
      encodeIdentity(identity)
    );
    const record: EncryptedRecord = { iv, ciphertext };

    const tx = db.transaction(IDENTITIES, "readwrite");
    const done = committed(tx);
    tx.objectStore(IDENTITIES).put(record, identity.userId);
    await done;
  }

  async load(userId: string): Promise<LocalIdentity | undefined> {
    const db = await this.open();
    const tx = db.transaction([IDENTITIES, KEYS], "readonly");
    const [record, key] = await Promise.all([
      request<EncryptedRecord | undefined>(tx.objectStore(IDENTITIES).get(userId)),
      request<CryptoKey | undefined>(tx.objectStore(KEYS).get(WRAPPING_KEY)),
    ]);
    if (!record) return undefined;
    if (!key) {
      throw new EncryptionError("The key protecting the stored identity is missing", { userId });
    }

    try {
      const plaintext = await crypto.subtle.decrypt(
        { name: "AES-GCM", iv: record.iv, additionalData: identityAad(userId) },
        key,
        record.ciphertext
      );
      return decodeIdentity(new Uint8Array(plaintext), userId);
    } catch (error) {
      if (error instanceof EncryptionError) throw error;
      throw new EncryptionError("Could not decrypt the stored identity", { userId });
    }
  }

  async delete(userId: string): Promise<void> {
    const db = await this.open();
    const tx = db.transaction(IDENTITIES, "readwrite");
    const done = committed(tx);
    tx.objectStore(IDENTITIES).delete(userId);
    await done;
  }

  private async wrappingKey(db: IDBDatabase): Promise<CryptoKey> {
    const existing = await request<CryptoKey | undefined>(
      db.transaction(KEYS, "readonly").objectStore(KEYS).get(WRAPPING_KEY)
    );
    if (existing) return existing;

    // Generate first: a transaction closes itself while WebCrypto is awaited.
    const candidate = await crypto.subtle.generateKey(
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"]
    );
    const tx = db.transaction(KEYS, "readwrite");
    const done = committed(tx);
    const store = tx.objectStore(KEYS);
    // Another tab may have stored a key meanwhile; never replace it.
    const winner = await request<CryptoKey | undefined>(store.get(WRAPPING_KEY));
    if (!winner) store.put(candidate, WRAPPING_KEY);
    await done;
    return winner ?? candidate;
  }

  private open(): Promise<IDBDatabase> {
    if (!this.database) {
      this.database = new Promise<IDBDatabase>((resolve, reject) => {
        if (typeof indexedDB === "undefined") {
          reject(new StorageError("IndexedDB is not available in this environment", false));
          return;
        }
        const req = indexedDB.open(this.databaseName, DB_VERSION);
        req.onupgradeneeded = () => {
          req.result.createObjectStore(KEYS);
          req.result.createObjectStore(IDENTITIES);
        };
        req.onsuccess = () => {
          const db = req.result;
          const reset = () => {
            this.database = undefined;
          };
          db.onclose = reset;
          db.onversionchange = () => {
            db.close();
            reset();
          };
          resolve(db);
        };
        req.onerror = () => reject(req.error);
      });
      this.database.catch(() => {
        this.database = undefined;
      });
    }
    return this.database;
  }
}
