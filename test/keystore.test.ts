import 'fake-indexeddb/auto';
import { promises as fs } from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { generateIdentityKeyPair } from '../src/crypto/keys.js';
import type { KeyStore } from '../src/keystore/adapters.js';
import { EncryptedFileKeyStore } from '../src/keystore/encryptedFileKeyStore.js';
import { IndexedDBKeyStore } from '../src/keystore/indexedDBKeyStore.js';
import { InMemoryKeyStore } from '../src/keystore/memoryKeyStore.js';
import type { LocalIdentity } from '../src/models/user.js';
import { ConfigError, EncryptionError } from '../src/utils/errors.js';

const PASSPHRASE = 'correct horse battery staple';
const newIdentity = (userId: string): LocalIdentity => ({ userId, ...generateIdentityKeyPair() });

let directory: string;
let databaseName: string;
let count = 0;

beforeEach(async () => {
  directory = await fs.mkdtemp(path.join(os.tmpdir(), 'chatly-keystore-'));
  databaseName = `keystore-${count++}`;
});

afterEach(() => fs.rm(directory, { recursive: true, force: true }));

function openDatabase(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(databaseName);
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

async function access<T>(
  store: string,
  mode: IDBTransactionMode,
  run: (store: IDBObjectStore) => IDBRequest<T>
): Promise<T> {
  const db = await openDatabase();
  try {
    return await new Promise<T>((resolve, reject) => {
      const req = run(db.transaction(store, mode).objectStore(store));
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error);
    });
  } finally {
    db.close();
  }
}

const stores: Array<[string, () => KeyStore]> = [
  ['InMemoryKeyStore', () => new InMemoryKeyStore()],
  ['EncryptedFileKeyStore', () => new EncryptedFileKeyStore({ directory, passphrase: PASSPHRASE })],
  ['IndexedDBKeyStore', () => new IndexedDBKeyStore(databaseName)],
];

describe.each(stores)('%s', (_name, create) => {
  it('saves, replaces and deletes identities per user', async () => {
    const store = create();
    const alice = newIdentity('alice');
    const bob = newIdentity('bob');
    expect(await store.load('alice')).toBeUndefined();

    await store.save(alice);
    await store.save(bob);
    expect(await store.load('alice')).toEqual(alice);
    expect(await store.load('bob')).toEqual(bob);

    const replacement = newIdentity('alice');
    await store.save(replacement);
    expect(await store.load('alice')).toEqual(replacement);

    await store.delete('alice');
    await store.delete('alice'); // Deleting twice is not an error
    expect(await store.load('alice')).toBeUndefined();
    expect(await store.load('bob')).toEqual(bob);
  });
});

describe.each(stores)('%s secrets', (_name, create) => {
  const bytes = (...values: number[]) => new Uint8Array(values);

  it('saves, replaces and deletes secrets per user and name', async () => {
    const store = create();
    expect(await store.loadSecret('alice', 'a')).toBeUndefined();
    await store.saveSecret('alice', 'a', bytes(1, 0, 255));
    await store.saveSecret('alice', 'b', bytes());
    await store.saveSecret('bob', 'a', bytes(3));
    await store.saveSecret('alice', 'a', bytes(4));

    expect(await store.loadSecret('alice', 'a')).toEqual(bytes(4));
    expect(await store.loadSecret('alice', 'b')).toEqual(bytes());
    await store.deleteSecret('alice', 'a');
    await store.deleteSecret('alice', 'a');
    expect(await store.loadSecret('alice', 'a')).toBeUndefined();
    expect(await store.loadSecret('alice', 'b')).toEqual(bytes());
    expect(await store.loadSecret('bob', 'a')).toEqual(bytes(3));
  });

  it('deletes every secret together with the user, and nobody else\'s', async () => {
    const store = create();
    await store.delete('nobody');
    await store.save(newIdentity('alice'));
    for (const user of ['alice', 'alice2', 'alic', 'bob']) await store.saveSecret(user, '../x', bytes(1));

    await store.delete('alice');
    expect(await store.load('alice')).toBeUndefined();
    expect(await store.loadSecret('alice', '../x')).toBeUndefined();
    for (const user of ['alice2', 'alic', 'bob']) {
      expect(await store.loadSecret(user, '../x')).toEqual(bytes(1));
    }
  });

  it('does not share memory with the caller', async () => {
    const store = create();
    const secret = bytes(1);
    await store.saveSecret('alice', 'a', secret);
    secret[0] = 9;
    (await store.loadSecret('alice', 'a'))![0] = 9;
    expect(await store.loadSecret('alice', 'a')).toEqual(bytes(1));
  });
});

describe('EncryptedFileKeyStore at rest', () => {
  const create = (passphrase = PASSPHRASE) => new EncryptedFileKeyStore({ directory, passphrase });
  const onlyFile = async () => path.join(directory, (await fs.readdir(directory))[0]!);

  it('survives a restart', async () => {
    const alice = newIdentity('alice');
    await create().save(alice);
    expect(await create().load('alice')).toEqual(alice);
  });

  it('writes no plaintext key and restricts file access', async () => {
    const alice = newIdentity('alice');
    await create().save(alice);

    expect(await fs.readdir(directory)).toHaveLength(1); // No temporary file left
    const contents = await fs.readFile(await onlyFile(), 'utf8');
    expect(contents).not.toContain(alice.privateKey);
    expect(contents).not.toContain('privateKey');
    if (process.platform !== 'win32') {
      expect((await fs.stat(await onlyFile())).mode & 0o777).toBe(0o600);
    }
  });

  it('saves secrets quickly after the first one', async () => {
    const store = create();
    await store.saveSecret('alice', 'a', new Uint8Array(1)); // Derives the key
    const start = performance.now();
    for (let i = 0; i < 20; i++) await store.saveSecret(`user-${i}`, 'a', new Uint8Array(1));
    // Deriving a key each time would take several seconds
    expect(performance.now() - start).toBeLessThan(1000);
  });

  it('encrypts secrets and rejects one moved to another name or user', async () => {
    const store = create();
    await store.saveSecret('alice', 'a', Buffer.from('TOP-SECRET'));
    const source = await onlyFile();
    const contents = await fs.readFile(source, 'utf8');
    expect(contents).not.toContain('TOP-SECRET');
    expect(contents).not.toContain(Buffer.from('TOP-SECRET').toString('base64'));

    for (const [user, name] of [['alice', 'b'], ['bob', 'a']] as const) {
      await store.saveSecret(user, name, new Uint8Array(1));
      const others = (await fs.readdir(directory)).map((file) => path.join(directory, file));
      for (const other of others) if (other !== source) await fs.copyFile(source, other);
      await expect(create().loadSecret(user, name)).rejects.toThrow(EncryptionError);
    }
    expect(await create().loadSecret('alice', 'a')).toEqual(new Uint8Array(Buffer.from('TOP-SECRET')));
  });

  it('uses a new IV and ciphertext for every save, and a new salt per instance', async () => {
    const store = create();
    const alice = newIdentity('alice');
    await store.save(alice);
    const first = JSON.parse(await fs.readFile(await onlyFile(), 'utf8'));
    await store.save(alice);
    const second = JSON.parse(await fs.readFile(await onlyFile(), 'utf8'));
    for (const field of ['iv', 'ciphertext']) {
      expect(second[field]).not.toBe(first[field]);
    }

    await create().save(alice);
    const third = JSON.parse(await fs.readFile(await onlyFile(), 'utf8'));
    expect(third.salt).not.toBe(first.salt);
  });

  it('rejects a wrong passphrase', async () => {
    await create().save(newIdentity('alice'));
    await expect(create('wrong').load('alice')).rejects.toThrow(EncryptionError);
  });

  it.each(['salt', 'iv', 'ciphertext', 'tag'])('rejects a tampered %s', async (field) => {
    await create().save(newIdentity('alice'));
    const file = JSON.parse(await fs.readFile(await onlyFile(), 'utf8'));
    const bytes = Buffer.from(file[field], 'base64');
    bytes[0]! ^= 1;
    await fs.writeFile(await onlyFile(), JSON.stringify({ ...file, [field]: bytes.toString('base64') }));

    await expect(create().load('alice')).rejects.toThrow(EncryptionError);
  });

  it('rejects a truncated tag, an unknown version and a damaged file', async () => {
    await create().save(newIdentity('alice'));
    const target = await onlyFile();
    const file = JSON.parse(await fs.readFile(target, 'utf8'));
    const shortTag = Buffer.from(file.tag, 'base64').subarray(0, 4).toString('base64');

    for (const contents of [
      JSON.stringify({ ...file, tag: shortTag }),
      JSON.stringify({ ...file, version: 2 }),
      '{"version":1',
    ]) {
      await fs.writeFile(target, contents);
      await expect(create().load('alice')).rejects.toThrow(EncryptionError);
    }
  });

  it("rejects one user's file in place of another's", async () => {
    const store = create();
    await store.save(newIdentity('alice'));
    const aliceFile = await onlyFile();
    await store.save(newIdentity('bob'));
    const bobFile = (await fs.readdir(directory))
      .map((name) => path.join(directory, name))
      .find((name) => name !== aliceFile)!;
    await fs.copyFile(aliceFile, bobFile);

    await expect(create().load('bob')).rejects.toThrow(EncryptionError);
  });

  it('keeps path-like user IDs inside the directory', async () => {
    const store = create();
    const identity = newIdentity('../../escape');
    await store.save(identity);

    expect(await fs.readdir(directory)).toHaveLength(1);
    expect(await store.load('../../escape')).toEqual(identity);
  });

  it('requires a directory and a passphrase', () => {
    expect(() => create('')).toThrow(ConfigError);
    expect(() => new EncryptedFileKeyStore({ directory: '', passphrase: 'x' })).toThrow(ConfigError);
  });
});

describe('IndexedDBKeyStore at rest', () => {
  const create = () => new IndexedDBKeyStore(databaseName);

  it('survives a reload', async () => {
    const alice = newIdentity('alice');
    await create().save(alice);
    expect(await create().load('alice')).toEqual(alice);
  });

  it('upgrades a version 1 database without losing it', async () => {
    const db = await new Promise<IDBDatabase>((resolve, reject) => {
      const req = indexedDB.open(databaseName, 1);
      req.onupgradeneeded = () => {
        req.result.createObjectStore('keys');
        req.result.createObjectStore('identities');
        req.transaction!.objectStore('keys').put('kept', 'marker');
      };
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error);
    });
    db.close();

    const store = create();
    await store.saveSecret('alice', 'a', new Uint8Array([1]));
    expect(await store.loadSecret('alice', 'a')).toEqual(new Uint8Array([1]));
    expect(await access('keys', 'readonly', (s) => s.get('marker'))).toBe('kept');
  });

  it('rejects a secret moved to another name', async () => {
    const store = create();
    await store.saveSecret('alice', 'a', new Uint8Array([1]));
    const record = await access('secrets', 'readonly', (s) => s.get(['alice', 'a']));
    await access('secrets', 'readwrite', (s) => s.put(record, ['alice', 'b']));
    await expect(store.loadSecret('alice', 'b')).rejects.toThrow(EncryptionError);
  });

  it('protects records with a key that cannot be exported', async () => {
    const alice = newIdentity('alice');
    await create().save(alice);

    const key = await access<CryptoKey>('keys', 'readonly', (s) => s.get('wrapping-key'));
    expect(key.extractable).toBe(false);
    await expect(crypto.subtle.exportKey('raw', key)).rejects.toThrow();

    const record = await access('identities', 'readonly', (s) => s.get('alice'));
    expect(Object.keys(record).sort()).toEqual(['ciphertext', 'iv']);
    expect(Buffer.from(record.ciphertext).toString('latin1')).not.toContain(alice.privateKey);
  });

  it('keeps every identity readable when two tabs save first at the same time', async () => {
    const alice = newIdentity('alice');
    const bob = newIdentity('bob');
    await Promise.all([create().save(alice), create().save(bob)]);

    expect(await create().load('alice')).toEqual(alice);
    expect(await create().load('bob')).toEqual(bob);
  });

  it('rejects tampered, swapped and orphaned records', async () => {
    const store = create();
    await store.save(newIdentity('alice'));
    const record = await access('identities', 'readonly', (s) => s.get('alice'));

    await access('identities', 'readwrite', (s) => s.put(record, 'bob'));
    await expect(store.load('bob')).rejects.toThrow(EncryptionError);

    const ciphertext = record.ciphertext.slice(0);
    new Uint8Array(ciphertext)[0]! ^= 1;
    await access('identities', 'readwrite', (s) => s.put({ ...record, ciphertext }, 'alice'));
    await expect(store.load('alice')).rejects.toThrow(EncryptionError);

    await access('identities', 'readwrite', (s) => s.put(record, 'alice'));
    expect(await store.load('alice')).toBeDefined();
    await access('keys', 'readwrite', (s) => s.delete('wrapping-key'));
    await expect(store.load('alice')).rejects.toThrow(EncryptionError);
  });
});
