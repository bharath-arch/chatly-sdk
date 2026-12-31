import { afterEach, beforeEach, describe, expect, it, jest } from '@jest/globals';
import type { NativeCrypto } from '../src/native.js';

const KEY = Symbol.for('chatly-sdk.native-crypto');
const shared = globalThis as { [KEY]?: unknown };

/** A copy of the modules, as if the app had just started */
async function start() {
  jest.resetModules();
  const { setNativeCrypto } = await import('../src/native.js');
  const vodozemac = await import('../src/crypto/vodozemac/index.js');
  return { setNativeCrypto, ...vodozemac };
}

function fake(): NativeCrypto {
  class Never {
    static fromSecretState(): never {
      throw new Error('invalid state');
    }
  }
  return {
    version: 1,
    verifySignature: jest.fn(),
    Account: Never, Session: Never, OutboundGroupSession: Never, InboundGroupSession: Never,
  } as unknown as NativeCrypto;
}

describe('setNativeCrypto()', () => {
  let before: unknown;
  beforeEach(() => {
    before = shared[KEY];
    delete shared[KEY];
  });
  afterEach(() => {
    delete shared[KEY];
    if (before) Object.defineProperty(shared, KEY, { value: before, configurable: true });
  });

  it('replaces WebAssembly', async () => {
    const { setNativeCrypto, loadVodozemac, verifySignature, OlmAccount } = await start();
    const crypto = fake();
    setNativeCrypto(crypto);
    await loadVodozemac();
    verifySignature('key', new Uint8Array([1]), 'signature');
    expect(crypto.verifySignature).toHaveBeenCalledWith('key', new Uint8Array([1]), 'signature');
    expect(() => OlmAccount.fromSecretState(new Uint8Array())).toThrow(
      expect.objectContaining({ name: 'EncryptionError', details: { reason: 'invalid state' } })
    );
  });

  it('leaves WebAssembly in place without it', async () => {
    const { loadVodozemac, verifySignature, OlmAccount } = await start();
    await loadVodozemac();
    const account = OlmAccount.create();
    const message = new Uint8Array([1]);
    expect(() => verifySignature(account.signingKey, message, account.sign(message))).not.toThrow();
  });

  it('is found by another copy of the SDK', async () => {
    const crypto = fake();
    (await start()).setNativeCrypto(crypto);
    const { loadVodozemac, verifySignature } = await start();
    await loadVodozemac();
    verifySignature('key', new Uint8Array(), 'signature');
    expect(crypto.verifySignature).toHaveBeenCalled();
  });

  it('refuses a version that does not match, and a second one', async () => {
    const { setNativeCrypto } = await start();
    const config = expect.objectContaining({ name: 'ConfigError' });
    expect(() => setNativeCrypto({ ...fake(), version: 2 } as never)).toThrow(config);
    expect(() => setNativeCrypto(undefined as never)).toThrow(config);
    const crypto = fake();
    setNativeCrypto(crypto);
    expect(() => setNativeCrypto(crypto)).not.toThrow();
    expect(() => setNativeCrypto(fake())).toThrow(config);
  });
});
