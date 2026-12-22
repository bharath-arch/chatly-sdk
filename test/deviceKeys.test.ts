import {
  ChatSDK,
  ConfigError,
  EncryptionError,
  EVENTS,
  InMemoryGroupStore,
  InMemoryKeyDirectory,
  InMemoryKeyStore,
  InMemoryMessageStore,
  InMemoryUserStore,
  LogLevel,
  SessionError,
  StorageError,
} from '../src/index.js';
import type { ClaimedKeys, DeviceKeys, SignedKey } from '../src/index.js';
import { DeviceKeyManager, exclusively } from '../src/crypto/deviceKeyManager.js';
import { loadVodozemac, OlmAccount } from '../src/crypto/vodozemac/index.js';

const DAY = 24 * 60 * 60 * 1000;
const FULL = 50;

function device(directory = new InMemoryKeyDirectory()) {
  const keyStore = new InMemoryKeyStore();
  return { directory, keyStore, manager: new DeviceKeyManager(keyStore, directory) };
}

/** The private account a manager saved, as part 2 of #8 will load it. */
async function savedAccount(keyStore: InMemoryKeyStore, userId: string): Promise<OlmAccount> {
  const record = JSON.parse(new TextDecoder().decode((await keyStore.loadSecret(userId, 'olm-account'))!));
  return OlmAccount.fromSecretState(new TextEncoder().encode(record.account));
}

/** Alice starts a session with claimed keys; returns what Bob decrypts. */
async function greet(bobKeys: { identityKey: string; oneTimeKey: string }, bob: OlmAccount) {
  const alice = OlmAccount.create();
  const message = alice
    .createOutboundSession(bobKeys.identityKey, bobKeys.oneTimeKey)
    .encrypt(new TextEncoder().encode('hi'));
  return new TextDecoder().decode(bob.createInboundSession(alice.identityKey, message).plaintext);
}

beforeAll(() => loadVodozemac());
afterEach(() => jest.restoreAllMocks());

describe('publishing keys', () => {
  it('lets someone start a session with a user who is offline', async () => {
    const { directory, keyStore, manager } = device();
    expect(await manager.publish('bob')).toBe(FULL);

    const keys = await device(directory).manager.claim('bob');
    expect(keys.usedFallbackKey).toBe(false);
    expect(await greet(keys, await savedAccount(keyStore, 'bob'))).toBe('hi');
  });

  it('uploads nothing private', async () => {
    const { directory, keyStore, manager } = device();
    const sent: unknown[] = [];
    for (const method of ['putDeviceKeys', 'addOneTimeKeys'] as const) {
      const original = directory[method].bind(directory) as (...args: unknown[]) => Promise<void>;
      jest.spyOn(directory, method).mockImplementation((...args: unknown[]) => {
        sent.push(...args);
        return original(...args);
      });
    }
    await manager.publish('bob');

    const [deviceKeys, , , oneTimeKeys] = sent as [DeviceKeys, string, string, SignedKey[]];
    expect(Object.keys(deviceKeys).sort()).toEqual([
      'fallbackKey', 'identityKey', 'signature', 'signingKey', 'userId',
    ]);
    for (const signed of [deviceKeys.fallbackKey, ...oneTimeKeys]) {
      expect(Object.keys(signed).sort()).toEqual(['key', 'signature']);
    }
    const record = JSON.parse(new TextDecoder().decode((await keyStore.loadSecret('bob', 'olm-account'))!));
    expect(record.account).toContain('signing_key'); // The saved record does hold private state
    expect(JSON.stringify(sent)).not.toContain('signing_key');
  });

  it('keeps the identity and only replaces the keys that were used', async () => {
    const { directory, manager } = device();
    await manager.publish('bob');
    const before = await directory.getDeviceKeys('bob');
    expect(await manager.publish('bob')).toBe(0);

    await manager.claim('bob');
    await manager.claim('bob');
    expect(await manager.publish('bob')).toBe(2);
    expect(await directory.countOneTimeKeys('bob')).toBe(FULL);
    expect(await directory.getDeviceKeys('bob')).toEqual(before);
  });

  it('never hands out the same one-time key twice', async () => {
    const { manager } = device();
    await manager.publish('bob');
    const claims = await Promise.all(Array.from({ length: FULL }, () => manager.claim('bob')));
    await manager.publish('bob');
    claims.push(...(await Promise.all(Array.from({ length: FULL }, () => manager.claim('bob')))));

    expect(claims.some((claim) => claim.usedFallbackKey)).toBe(false);
    expect(new Set(claims.map((claim) => claim.oneTimeKey)).size).toBe(2 * FULL);
  });

  it('falls back to a reusable key when one-time keys run out', async () => {
    const { keyStore, manager } = device();
    await manager.publish('bob');
    for (let i = 0; i < FULL; i++) await manager.claim('bob');

    const [one, two] = [await manager.claim('bob'), await manager.claim('bob')];
    expect(one.usedFallbackKey).toBe(true);
    const bob = await savedAccount(keyStore, 'bob');
    expect(await greet(one, bob)).toBe('hi');
    expect(await greet(two, bob)).toBe('hi');
  });

  it('rotates the fallback key weekly and accepts the previous one for a week', async () => {
    const { directory, keyStore, manager } = device();
    const fallback = async () => (await directory.getDeviceKeys('bob'))!;
    const now = jest.spyOn(Date, 'now');
    const start = Date.now();

    await manager.publish('bob');
    const first = await fallback();
    now.mockReturnValue(start + 6 * DAY);
    await manager.publish('bob');
    expect(await fallback()).toEqual(first);

    now.mockReturnValue(start + 8 * DAY);
    await manager.publish('bob');
    const second = await fallback();
    expect(second.identityKey).toBe(first.identityKey);
    expect(second.fallbackKey.key).not.toBe(first.fallbackKey.key);
    const toFirst = { identityKey: first.identityKey, oneTimeKey: first.fallbackKey.key };
    expect(await greet(toFirst, await savedAccount(keyStore, 'bob'))).toBe('hi');

    now.mockReturnValue(start + 16 * DAY);
    await manager.publish('bob');
    const bob = await savedAccount(keyStore, 'bob');
    await expect(greet(toFirst, bob)).rejects.toThrow(EncryptionError);
  });

  it('creates one identity when called several times at once', async () => {
    const { directory, keyStore, manager } = device();
    const uploads = await Promise.all([
      manager.publish('bob'),
      new DeviceKeyManager(keyStore, directory).publish('bob'),
      manager.publish('bob'),
    ]);
    expect(uploads).toEqual([FULL, 0, 0]);
    expect(await directory.countOneTimeKeys('bob')).toBe(FULL);
  });
});

describe('failures while publishing', () => {
  it('publishes nothing if the private keys cannot be saved', async () => {
    const { directory, keyStore, manager } = device();
    jest.spyOn(keyStore, 'saveSecret').mockRejectedValueOnce(new Error('disk full'));
    await expect(manager.publish('bob')).rejects.toThrow('disk full');
    expect(await directory.getDeviceKeys('bob')).toBeUndefined();
    expect(await manager.publish('bob')).toBe(FULL); // The failure does not block a retry
  });

  it('recovers from a failed upload with the same identity', async () => {
    const { directory, keyStore, manager } = device();
    jest.spyOn(directory, 'putDeviceKeys').mockRejectedValueOnce(new Error('offline'));
    await expect(manager.publish('bob')).rejects.toThrow('offline');
    const identityKey = (await savedAccount(keyStore, 'bob')).identityKey;

    expect(await manager.publish('bob')).toBe(FULL);
    expect((await directory.getDeviceKeys('bob'))!.identityKey).toBe(identityKey);
  });

  it('does not upload a key again if the reply to an upload was lost', async () => {
    const { directory, keyStore, manager } = device();
    const original = directory.addOneTimeKeys.bind(directory);
    const uploaded: string[] = [];
    let loseReply = true;
    jest.spyOn(directory, 'addOneTimeKeys').mockImplementation(async (userId, identityKey, keys) => {
      uploaded.push(...keys.map(({ key }) => key));
      await original(userId, identityKey, keys);
      if (loseReply) throw new Error('connection reset');
    });

    await expect(manager.publish('bob')).rejects.toThrow('connection reset');
    loseReply = false;
    const claimed = await manager.claim('bob');
    await manager.publish('bob');

    expect(new Set(uploaded).size).toBe(uploaded.length);
    expect(await greet(claimed, await savedAccount(keyStore, 'bob'))).toBe('hi');
  });
});

describe('a second installation', () => {
  it('does not replace the published identity unless told to', async () => {
    const first = device();
    await first.manager.publish('bob');
    const published = await first.directory.getDeviceKeys('bob');
    const second = device(first.directory);

    await expect(second.manager.publish('bob')).rejects.toThrow(SessionError);
    expect(await first.directory.getDeviceKeys('bob')).toEqual(published);
    expect(await second.keyStore.loadSecret('bob', 'olm-account')).toBeUndefined();

    expect(await second.manager.publish('bob', { replaceIdentity: true })).toBe(FULL);
    // Only the new installation's one-time keys are left
    expect(await first.directory.countOneTimeKeys('bob')).toBe(FULL);
    const claimed = await first.manager.claim('bob');
    expect(await greet(claimed, await savedAccount(second.keyStore, 'bob'))).toBe('hi');
    await expect(first.manager.publish('bob')).rejects.toThrow(SessionError);
  });

  it('cannot add one-time keys for an identity that was replaced', async () => {
    const { directory, manager } = device();
    await manager.publish('bob');
    await expect(directory.addOneTimeKeys('bob', 'old identity', [])).rejects.toThrow(StorageError);
  });
});

describe('claiming keys from a dishonest directory', () => {
  async function claimWith(change: (claimed: ClaimedKeys, mallory: ClaimedKeys) => unknown) {
    const { directory, manager } = device();
    await manager.publish('bob');
    await manager.publish('mallory');
    const [bob, mallory] = [await directory.claimKeys('bob'), await directory.claimKeys('mallory')];
    jest.spyOn(directory, 'claimKeys').mockResolvedValue(change(bob!, mallory!) as ClaimedKeys);
    return manager.claim('bob');
  }

  it('accepts unchanged keys', async () => {
    expect((await claimWith((bob) => bob)).usedFallbackKey).toBe(false);
  });

  it.each<[string, (bob: ClaimedKeys, mallory: ClaimedKeys) => unknown]>([
    ["another user's keys", (_bob, mallory) => mallory],
    ["another user's keys under this name", (_bob, m) => ({ ...m, deviceKeys: { ...m.deviceKeys, userId: 'bob' } })],
    ['a swapped identity key', (b, m) => ({ ...b, deviceKeys: { ...b.deviceKeys, identityKey: m.deviceKeys.identityKey } })],
    ['a swapped signing key', (b, m) => ({ ...b, deviceKeys: { ...b.deviceKeys, signingKey: m.deviceKeys.signingKey } })],
    ["another user's one-time key", (b, m) => ({ ...b, oneTimeKey: m.oneTimeKey })],
    ['an unsigned one-time key', (b, m) => ({ ...b, oneTimeKey: { ...b.oneTimeKey, key: m.oneTimeKey!.key } })],
    ['the fallback key as a one-time key', (b) => ({ ...b, oneTimeKey: b.deviceKeys.fallbackKey })],
    ["another user's fallback key", (b, m) => ({
      deviceKeys: { ...b.deviceKeys, fallbackKey: m.deviceKeys.fallbackKey },
    })],
    ['a missing fallback key', (b) => ({ deviceKeys: { ...b.deviceKeys, fallbackKey: undefined } })],
    ['missing device keys', () => ({})],
    ['a missing signature', (b) => ({ ...b, deviceKeys: { ...b.deviceKeys, signature: undefined } })],
  ])('rejects %s', async (_name, change) => {
    await expect(claimWith(change)).rejects.toThrow(EncryptionError);
  });

  it('reports a user without keys', async () => {
    await expect(device().manager.claim('nobody')).rejects.toThrow(SessionError);
  });
});

it('refuses a damaged account instead of creating a new identity', async () => {
  const { directory, keyStore, manager } = device();
  await manager.publish('bob');
  const published = await directory.getDeviceKeys('bob');
  for (const damaged of ['', '{', 'null', '{"version":2}']) {
    await keyStore.saveSecret('bob', 'olm-account', new TextEncoder().encode(damaged));
    await expect(manager.publish('bob', { replaceIdentity: true })).rejects.toThrow(EncryptionError);
  }
  expect(await directory.getDeviceKeys('bob')).toEqual(published);
});

describe('ChatSDK.publishKeys', () => {
  function sdkWith(options: { keyDirectory?: InMemoryKeyDirectory; userStore?: InMemoryUserStore } = {}) {
    const sdk = new ChatSDK({
      userStore: new InMemoryUserStore(),
      keyStore: new InMemoryKeyStore(),
      keyDirectory: new InMemoryKeyDirectory(),
      messageStore: new InMemoryMessageStore(),
      groupStore: new InMemoryGroupStore(),
      logLevel: LogLevel.NONE,
      ...options,
    });
    sdk.on(EVENTS.ERROR, () => {});
    return sdk;
  }

  it('publishes keys for the current user', async () => {
    const keyDirectory = new InMemoryKeyDirectory();
    const sdk = sdkWith({ keyDirectory });
    const alice = await sdk.createUser('alice');
    await sdk.setCurrentUser(alice);

    expect(await keyDirectory.countOneTimeKeys(alice.id)).toBe(FULL); // createUser() published them
    await keyDirectory.claimKeys(alice.id);
    expect(await sdk.publishKeys()).toBe(1);
    expect((await keyDirectory.getDeviceKeys(alice.id))!.userId).toBe(alice.id);
  });

  it('refuses to start without a key directory', () => {
    // @ts-expect-error keyDirectory is required
    expect(() => sdkWith({ keyDirectory: undefined })).toThrow(ConfigError);
  });

  it('creates the user even if publishing fails, and can retry', async () => {
    const keyDirectory = new InMemoryKeyDirectory();
    const sdk = sdkWith({ keyDirectory });
    jest.spyOn(keyDirectory, 'putDeviceKeys').mockRejectedValueOnce(new Error('offline'));
    const alice = await sdk.createUser('alice');
    expect(await keyDirectory.getDeviceKeys(alice.id)).toBeUndefined();

    await sdk.setCurrentUser(alice);
    expect(await sdk.publishKeys()).toBe(FULL);
  });

  it('needs a current user, and that user on this device', async () => {
    const keyDirectory = new InMemoryKeyDirectory();
    const sdk = sdkWith({ keyDirectory });
    await expect(sdk.publishKeys()).rejects.toThrow(SessionError);

    const bob = await sdkWith().createUser('bob'); // Lives on another device
    await sdk.setCurrentUser(bob);
    await expect(sdk.publishKeys()).rejects.toThrow(SessionError);
    expect(await keyDirectory.getDeviceKeys(bob.id)).toBeUndefined();
  });

  it('reports a directory failure as a retryable error', async () => {
    const keyDirectory = new InMemoryKeyDirectory();
    const sdk = sdkWith({ keyDirectory });
    await sdk.setCurrentUser(await sdk.createUser('alice'));
    jest.spyOn(keyDirectory, 'getDeviceKeys').mockRejectedValueOnce(new Error('offline'));

    await expect(sdk.publishKeys()).rejects.toMatchObject({ name: 'StorageError', retryable: true });
  });
});

describe('a key store that several browser tabs share', () => {
  // Node.js 22 has no navigator.locks
  const original = Object.getOwnPropertyDescriptor(globalThis, 'navigator');
  afterEach(() => {
    if (original) Object.defineProperty(globalThis, 'navigator', original);
    else delete (globalThis as { navigator?: unknown }).navigator;
  });

  it('runs tasks inside a lock with its name, and passes on results and failures', async () => {
    const names: string[] = [];
    const insideLock: string[] = [];
    const request = async (name: string, task: () => Promise<unknown>) => {
      names.push(name);
      await task().then(() => insideLock.push('ok'), () => insideLock.push('rejected'));
    };
    Object.defineProperty(globalThis, 'navigator', { value: { locks: { request } }, configurable: true });
    const shared = Object.assign(new InMemoryKeyStore(), { lockName: 'store' });

    expect(await exclusively(shared, 'alice', async () => 1)).toBe(1);
    await expect(exclusively(shared, 'alice', async () => { throw new Error('offline'); })).rejects.toThrow('offline');
    expect(await exclusively(new InMemoryKeyStore(), 'alice', async () => 2)).toBe(2); // Not shared
    expect(names).toEqual(['["store","alice"]', '["store","alice"]']);
    expect(insideLock).toEqual(['ok', 'ok']); // Firefox reports a rejection in here as unhandled
  });
});
