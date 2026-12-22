import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { decryptLegacy, legacyDirectKey, legacyGroupKey } from '../src/crypto/legacy.js';
import { generateIdentityKeyPair, isMatchingKeyPair } from '../src/crypto/keys.js';
import type { KeyPair } from '../src/crypto/keys.js';
import { base64ToBytes, bytesToBase64 } from '../src/crypto/utils.js';
import { generateUUID } from '../src/crypto/uuid.js';
import * as old from './helpers/legacy2x.js';

// The keys in this file were made for it, and never belonged to anyone
const samples = JSON.parse(readFileSync(join(__dirname, 'fixtures/legacy-messages.json'), 'utf8')) as {
  direct: { name: string; a: KeyPair; b: KeyPair; text: string; ciphertext: string; iv: string }[];
  groups: { id: string; text: string; ciphertext: string; iv: string }[];
};

const flip = (base64: string) => {
  const bytes = base64ToBytes(base64);
  bytes[0]! ^= 1;
  return bytesToBase64(bytes);
};

describe('messages recorded with the 2.x code', () => {
  test.each(samples.direct)('1:1, with an $name key', async ({ a, b, text, ciphertext, iv }) => {
    expect(await decryptLegacy(ciphertext, iv, await legacyDirectKey(a, b.publicKey))).toBe(text);
    expect(await decryptLegacy(ciphertext, iv, await legacyDirectKey(b, a.publicKey))).toBe(text);
  });

  test.each(samples.groups)('group $id', async ({ id, text, ciphertext, iv }) => {
    expect(await decryptLegacy(ciphertext, iv, await legacyGroupKey(id))).toBe(text);
  });

  it('are refused when altered or read with another key', async () => {
    const { a, b, ciphertext, iv } = samples.direct[0]!;
    const key = await legacyDirectKey(a, b.publicKey);
    await expect(decryptLegacy(flip(ciphertext), iv, key)).rejects.toThrow();
    await expect(decryptLegacy(ciphertext, flip(iv), key)).rejects.toThrow();
    await expect(decryptLegacy(ciphertext.slice(0, 8), iv, key)).rejects.toThrow();
    const other = await legacyDirectKey(a, old.generateKeyPair().publicKey);
    await expect(decryptLegacy(ciphertext, iv, other)).rejects.toThrow();
  });
});

it('reads what the 2.x code writes, for many keys, sizes and texts', async () => {
  for (const text of ['', 'a', '👋'.repeat(5000)]) {
    for (let i = 0; i < 10; i++) {
      const [a, b] = [await generateIdentityKeyPair(), old.generateKeyPair()];
      const { ciphertext, iv } = old.encryptMessage(text, old.deriveSharedSecret(b, a.publicKey));
      expect(await decryptLegacy(ciphertext, iv, await legacyDirectKey(a, b.publicKey))).toBe(text);
    }
  }
});

describe('identity key pairs', () => {
  it('are unique, and keep the 2.x format', async () => {
    const [a, b] = [await generateIdentityKeyPair(), await generateIdentityKeyPair()];
    expect(a.privateKey).not.toBe(b.privateKey);
    expect(base64ToBytes(a.publicKey)).toHaveLength(65);
    expect(base64ToBytes(a.privateKey)).toHaveLength(32);
  });

  it('match only their own other half', async () => {
    const [a, b] = [await generateIdentityKeyPair(), await generateIdentityKeyPair()];
    expect(await isMatchingKeyPair(a)).toBe(true);
    for (const { a: recorded } of samples.direct) expect(await isMatchingKeyPair(recorded)).toBe(true);
    for (const pair of [
      { ...a, privateKey: b.privateKey },
      { ...a, publicKey: b.publicKey },
      { ...a, privateKey: '' },
      { ...a, privateKey: bytesToBase64(new Uint8Array(33)) },
      { ...a, publicKey: 'nonsense!' },
    ]) {
      expect(await isMatchingKeyPair(pair)).toBe(false);
    }
  });
});

describe('helpers', () => {
  it('convert base64 like Node.js does', () => {
    for (const size of [0, 1, 2, 3, 255, 0x8000, 0x8001, 200_000]) {
      const bytes = Buffer.from(Array.from({ length: size }, (_, i) => (i * 7) % 256));
      expect(bytesToBase64(bytes)).toBe(bytes.toString('base64'));
      expect(Buffer.from(base64ToBytes(bytes.toString('base64'))).equals(bytes)).toBe(true);
    }
    expect(() => base64ToBytes('***')).toThrow('Invalid base64');
  });

  it('make valid IDs without randomUUID', () => {
    try {
      Object.defineProperty(crypto, 'randomUUID', { value: undefined, configurable: true, writable: true });
      const ids = [generateUUID(), generateUUID()];
      for (const id of ids) expect(id).toMatch(/^[\da-f]{8}-[\da-f]{4}-4[\da-f]{3}-[89ab][\da-f]{3}-[\da-f]{12}$/);
      expect(ids[0]).not.toBe(ids[1]);
    } finally {
      delete (crypto as { randomUUID?: unknown }).randomUUID; // Uncovers the real one
    }
  });
});
