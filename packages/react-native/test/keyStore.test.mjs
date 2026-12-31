import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { cpSync, existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, test } from 'node:test';

const { keyStoreClass, EncryptionError, StorageError } = createRequire(import.meta.url)('../build/node/native.cjs');

/** Stands in for the Keychain and Android Keystore. */
class FakePhone {
  root = mkdtempSync(join(tmpdir(), 'chatly-phone-'));
  keys = new Map();
  locked = false;
  created = 0;
  directory = async (name) => join(this.root, name, 'records');
  loadKey = async (name, create) => {
    if (this.locked) throw new Error('Reading the key failed (-25308)');
    if (!this.keys.has(name) && create) {
      this.created++;
      this.keys.set(name, randomBytes(32).toString('base64'));
    }
    return this.keys.get(name) ?? null;
  };
  /** As if the app had just started */
  start = (name) => new (keyStoreClass(this))(name);
  files = () => readdirSync(this.root, { recursive: true, withFileTypes: true }).filter((e) => e.isFile()).map((e) => join(e.parentPath, e.name));
}

const bytes = (...values) => new Uint8Array(values);
const identity = (userId) => ({ userId, publicKey: randomBytes(65).toString('base64'), privateKey: randomBytes(32).toString('base64') });
let phone;
beforeEach(() => { phone = new FakePhone(); });
afterEach(() => rmSync(phone.root, { recursive: true, force: true }));

test('keeps identities and secrets after a restart, separately for each user and name', async () => {
  const [alice, other] = [identity('alice'), identity('Ålice 👋 "x"')];
  const store = phone.start();
  assert.equal(await store.load('alice'), undefined);
  assert.equal(await store.loadSecret('alice', 'a'), undefined);
  await store.save(identity('alice'));
  await store.save(alice);
  await store.save(other);
  await store.saveSecret('alice', 'a', bytes(1, 0, 255));
  await store.saveSecret('alice', 'identity', bytes());
  await store.saveSecret(other.userId, 'a', bytes(3));

  const again = phone.start();
  assert.deepEqual(await again.load('alice'), alice);
  assert.deepEqual(await again.load(other.userId), other);
  assert.deepEqual(await again.loadSecret('alice', 'a'), bytes(1, 0, 255));
  assert.deepEqual(await again.loadSecret('alice', 'identity'), bytes());
  assert.deepEqual(await again.loadSecret(other.userId, 'a'), bytes(3));
  assert.equal(phone.created, 1);
});

test('deletes one secret, or everything of one user', async () => {
  const store = phone.start();
  await store.delete('nobody');
  await store.save(identity('alice'));
  for (const user of ['alice', 'alice2', 'alic', 'ALICE']) await store.saveSecret(user, '../x', bytes(1));
  await store.saveSecret('alice', 'y', bytes(2));
  await store.deleteSecret('alice', 'y');
  await store.deleteSecret('alice', 'y');
  assert.equal(await store.loadSecret('alice', 'y'), undefined);
  assert.deepEqual(await store.loadSecret('alice', '../x'), bytes(1));

  await store.delete('alice');
  await store.delete('alice');
  assert.equal(await store.load('alice'), undefined);
  assert.equal(await store.loadSecret('alice', '../x'), undefined);
  for (const user of ['alice2', 'alic', 'ALICE']) assert.deepEqual(await store.loadSecret(user, '../x'), bytes(1));
});

test('does not share memory with the caller, not even while it opens', async () => {
  const store = phone.start();
  const secret = bytes(1);
  const saving = store.saveSecret('alice', 'a', secret);
  secret[0] = 9;
  await saving;
  (await store.loadSecret('alice', 'a'))[0] = 9;
  assert.deepEqual(await store.loadSecret('alice', 'a'), bytes(1));
});

test('keeps the last of many writes, and handles large records', async () => {
  const store = phone.start();
  await Promise.all(Array.from({ length: 50 }, (_, i) => store.saveSecret('alice', 'a', bytes(i))));
  assert.deepEqual(await phone.start().loadSecret('alice', 'a'), bytes(49));
  const large = new Uint8Array(randomBytes(3_000_000));
  await store.saveSecret('alice', 'large', large);
  assert.ok(Buffer.from(await store.loadSecret('alice', 'large')).equals(large));
});

test('two key stores with one name share it, and other names do not', async () => {
  const Store = keyStoreClass(phone);
  const [first, second, separate] = [new Store('a'), new Store('a'), new Store('b')];
  await Promise.all([first.saveSecret('alice', 'x', bytes(1)), second.saveSecret('alice', 'y', bytes(2)), separate.saveSecret('alice', 'x', bytes(3))]);
  assert.deepEqual(await second.loadSecret('alice', 'x'), bytes(1));
  assert.deepEqual(await separate.loadSecret('alice', 'x'), bytes(3));
  assert.equal(phone.created, 2);
});

test('files show no user, name, key or content', async () => {
  const alice = identity('alice');
  const store = phone.start();
  await store.save(alice);
  await store.saveSecret('alice', 'olm-account', new TextEncoder().encode('content'));
  assert.equal(phone.files().length, 2);
  for (const file of phone.files()) {
    const text = file.slice(phone.root.length) + readFileSync(file, 'latin1');
    for (const word of ['alice', alice.privateKey, alice.publicKey, 'olm-account', 'content']) assert.ok(!text.includes(word), word);
  }
});

test('refuses changed files, and files under another key', async () => {
  await phone.start().saveSecret('alice', 'a', bytes(1, 2, 3));
  const [file] = phone.files();
  const original = readFileSync(file);
  writeFileSync(file, Buffer.concat([original.subarray(0, -1), Buffer.from([original.at(-1) ^ 1])]));
  await assert.rejects(phone.start().loadSecret('alice', 'a'), EncryptionError);
  writeFileSync(file, original);
  phone.keys.set('default', randomBytes(32).toString('base64'));
  await assert.rejects(phone.start().loadSecret('alice', 'a'), EncryptionError);
});

test('never makes a new key while there are records', async () => {
  const store = phone.start();
  await store.save(identity('alice'));
  phone.keys.clear();
  await assert.rejects(phone.start().load('alice'), EncryptionError);
  await assert.rejects(phone.start().save(identity('bob')), EncryptionError);
  assert.equal(phone.created, 1);
  assert.equal(phone.keys.size, 0);
});

test('can start again after the key was lost, by deleting every user', async () => {
  const store = phone.start();
  await store.save(identity('alice'));
  await store.save(identity('bob'));
  phone.keys.clear();

  const again = phone.start();
  await again.delete('alice');
  await assert.rejects(again.load('bob'), EncryptionError); // Never lost silently
  await again.delete('bob');
  const bob = identity('bob');
  await again.save(bob);
  assert.deepEqual(await phone.start().load('bob'), bob);
  assert.equal(phone.created, 2);
});

test('a locked phone is an error, not an empty store, and works once it is unlocked', async () => {
  const alice = identity('alice');
  await phone.start().save(alice);
  phone.locked = true;
  const store = phone.start();
  await assert.rejects(store.load('alice'), (error) => error instanceof StorageError && error.retryable);
  phone.locked = false;
  assert.deepEqual(await store.load('alice'), alice);
  assert.equal(phone.created, 1);
});

test('storage that fails is an error that names no path', async () => {
  writeFileSync(join(phone.root, 'default'), 'a file where the folder belongs');
  await assert.rejects(phone.start().save(identity('alice')), (error) => error instanceof StorageError && !JSON.stringify([error.message, error.details]).includes(phone.root));
});

test('an old copy of the files cannot be told from the current one', async () => {
  // Why the platform code keeps the folder out of backups
  const store = phone.start();
  await store.saveSecret('alice', 'a', bytes(1));
  const copy = mkdtempSync(join(tmpdir(), 'chatly-copy-'));
  cpSync(join(phone.root, 'default'), copy, { recursive: true });
  await store.saveSecret('alice', 'a', bytes(2));
  cpSync(copy, join(phone.root, 'default'), { recursive: true });
  rmSync(copy, { recursive: true });
  assert.deepEqual(await phone.start().loadSecret('alice', 'a'), bytes(1));
});

test('refuses names that could lead elsewhere', () => {
  for (const name of ['', '.', '..', '../x', 'a/b', 'a b', '.hidden', 'x'.repeat(65)]) {
    assert.throws(() => phone.start(name), { name: 'ConfigError' }, name);
  }
  assert.ok(phone.start('work.profile-1_b'));
  assert.ok(!existsSync(join(phone.root, 'work.profile-1_b')));
});
