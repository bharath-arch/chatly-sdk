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

  it('uses a new salt, IV and ciphertext for every save', async () => {
    const store = create();
    const alice = newIdentity('alice');
    await store.save(alice);
    const first = JSON.parse(await fs.readFile(await onlyFile(), 'utf8'));
    await store.save(alice);
    const second = JSON.parse(await fs.readFile(await onlyFile(), 'utf8'));

    for (const field of ['salt', 'iv', 'ciphertext']) {
      expect(second[field]).not.toBe(first[field]);
    }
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
