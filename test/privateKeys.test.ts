import {
  ChatSDK,
  ChatSession,
  ConfigError,
  EVENTS,
  InMemoryGroupStore,
  InMemoryKeyDirectory,
  InMemoryKeyStore,
  InMemoryMessageStore,
  InMemoryTransport,
  InMemoryUserStore,
  LogLevel,
  SessionError,
  StorageError,
  ValidationError,
  splitLegacyUser,
} from '../src/index.js';
import type { LegacyUser, UserStoreAdapter } from '../src/index.js';
import { generateIdentityKeyPair } from '../src/crypto/keys.js';

/** Wraps a store so that every argument it receives is recorded. */
function recording<T extends object>(target: T, seen: unknown[]): T {
  return new Proxy(target, {
    get(object, property) {
      const value = Reflect.get(object, property);
      if (typeof value !== 'function') return value;
      return (...args: unknown[]) => {
        seen.push(...args.map((arg) => (typeof arg === 'function' ? null : structuredClone(arg))));
        return value.apply(object, args);
      };
    },
  });
}

function setup(
  userStore: UserStoreAdapter = new InMemoryUserStore(),
  keyDirectory = new InMemoryKeyDirectory()
) {
  const serverSaw: unknown[] = [];
  const keyStore = new InMemoryKeyStore();
  const sdk = new ChatSDK({
    userStore: recording(userStore, serverSaw),
    keyStore,
    keyDirectory: recording(keyDirectory, serverSaw),
    messageStore: recording(new InMemoryMessageStore(), serverSaw),
    groupStore: recording(new InMemoryGroupStore(), serverSaw),
    transport: recording(new InMemoryTransport(), serverSaw),
    logLevel: LogLevel.NONE,
  });
  sdk.on(EVENTS.ERROR, () => {});
  return { sdk, keyStore, keyDirectory, serverSaw };
}

function legacyUser(username: string): LegacyUser {
  const keys = generateIdentityKeyPair();
  return { id: `id-${username}`, username, identityKey: keys.publicKey, ...keys };
}

describe('Private keys stay on the device', () => {
  it('never gives a private key to a store, the transport or an event', async () => {
    const { sdk, keyStore, serverSaw } = setup();
    const created = jest.fn();
    sdk.on(EVENTS.USER_CREATED, created);

    const alice = await sdk.createUser('alice');
    const bob = await sdk.createUser('bob');
    await sdk.setCurrentUser(alice);
    await sdk.sendMessage(await sdk.startSession(alice, bob), 'hi');
    await sdk.sendMessage(await sdk.createGroup('Team', [alice, bob]), 'hi all');

    const visible = JSON.stringify([serverSaw, created.mock.calls, alice, bob]);
    expect(visible).toContain(alice.publicKey); // The recorder does see user data
    expect(visible).not.toContain('privateKey');
    for (const user of [alice, bob]) {
      const identity = await keyStore.load(user.id);
      expect(identity).toBeDefined();
      expect(visible).not.toContain(identity!.privateKey);
    }
  });

  it('strips private keys from 2.x user objects passed as group members', async () => {
    const { sdk, serverSaw } = setup();
    const session = await sdk.createGroup('Team', [legacyUser('alice'), legacyUser('bob')]);

    expect(JSON.stringify([serverSaw, session.group])).not.toContain('privateKey');
  });

  it('lets two devices talk when each holds only its own private key', async () => {
    const server = new InMemoryUserStore();
    const directory = new InMemoryKeyDirectory();
    const aliceDevice = setup(server, directory);
    const bobDevice = setup(server, directory);
    const alice = await aliceDevice.sdk.createUser('alice');
    const bob = await bobDevice.sdk.createUser('bob');

    await aliceDevice.sdk.setCurrentUser(alice);
    // The local user can be on either side of the session
    for (const session of [
      await aliceDevice.sdk.startSession(alice, bob),
      await aliceDevice.sdk.startSession(bob, alice),
    ]) {
      const message = await aliceDevice.sdk.sendMessage(session, 'Hello Bob!');
      expect(await bobDevice.sdk.decryptMessage(message, bob)).toBe('Hello Bob!');
    }
  });

  it('fails when the private key is not on this device', async () => {
    const server = new InMemoryUserStore();
    const directory = new InMemoryKeyDirectory();
    const aliceDevice = setup(server, directory);
    const bobDevice = setup(server, directory);
    const alice = await aliceDevice.sdk.createUser('alice');
    const bob = await bobDevice.sdk.createUser('bob');
    await aliceDevice.sdk.setCurrentUser(alice);
    const message = await aliceDevice.sdk.sendMessage(
      await aliceDevice.sdk.startSession(alice, bob),
      'secret'
    );

    const stranger = setup(server, directory).sdk;
    await expect(stranger.decryptMessage(message, bob)).rejects.toThrow(SessionError);
    await expect(stranger.startSession(alice, bob)).rejects.toThrow(SessionError);
  });

  it('does not decrypt for a user outside the session', async () => {
    const { sdk, keyStore, keyDirectory } = setup();
    const alice = await sdk.createUser('alice');
    const bob = await sdk.createUser('bob');
    const mallory = await sdk.createUser('mallory');
    const session = new ChatSession('s', alice, bob, { keyStore, keyDirectory });
    const message = await session.encrypt('secret', alice.id);

    expect(await session.decrypt(message, bob)).toBe('secret');
    await expect(session.decrypt(message, mallory)).rejects.toThrow(SessionError);
  });

  it('refuses to start without a key store', () => {
    const config = {
      userStore: new InMemoryUserStore(),
      messageStore: new InMemoryMessageStore(),
      groupStore: new InMemoryGroupStore(),
    };
    // @ts-expect-error keyStore is required
    expect(() => new ChatSDK(config)).toThrow(ConfigError);
  });

  it('publishes nothing when the private key cannot be saved', async () => {
    const { sdk, keyStore, serverSaw } = setup();
    jest.spyOn(keyStore, 'save').mockRejectedValue(new Error('disk full'));

    await expect(sdk.createUser('alice')).rejects.toThrow(StorageError);
    expect(serverSaw.filter((arg) => arg !== null)).toEqual([]);
  });

  it('removes the unused private key when the profile cannot be stored', async () => {
    const userStore = new InMemoryUserStore();
    jest.spyOn(userStore, 'create').mockRejectedValue(new Error('offline'));
    const { sdk, keyStore } = setup(userStore);
    const save = jest.spyOn(keyStore, 'save');

    await expect(sdk.createUser('alice')).rejects.toThrow(StorageError);
    expect(await keyStore.load(save.mock.calls[0]![0].userId)).toBeUndefined();
  });
});

describe('Importing users', () => {
  it('migrates a 2.x user and keeps the private key off the server', async () => {
    const { sdk, serverSaw } = setup();
    const legacy = legacyUser('alice');
    const { profile, identity } = splitLegacyUser(legacy);

    const alice = await sdk.importUser({ ...profile, createdAt: 1 }, identity);
    const bob = await sdk.createUser('bob');
    await sdk.setCurrentUser(alice);
    await sdk.publishKeys();
    const message = await sdk.sendMessage(await sdk.startSession(alice, bob), 'migrated');

    expect(await sdk.decryptMessage(message, bob)).toBe('migrated');
    expect(JSON.stringify(serverSaw)).not.toContain(legacy.privateKey);
  });

  it('rejects an unsplit 2.x user instead of silently dropping its key', async () => {
    const { sdk, serverSaw } = setup();
    const legacy = { ...legacyUser('alice'), createdAt: 1 };

    await expect(sdk.importUser(legacy)).rejects.toThrow(ValidationError);
    expect(JSON.stringify(serverSaw)).not.toContain(legacy.privateKey);
  });

  it('rejects an identity that does not match the profile', async () => {
    const { sdk, keyStore } = setup();
    const { profile, identity } = splitLegacyUser(legacyUser('alice'));
    const other = generateIdentityKeyPair();
    const stored = { ...profile, createdAt: 1 };

    for (const wrong of [
      { ...identity, userId: 'someone-else' },
      { ...identity, ...other },
      { ...identity, privateKey: other.privateKey },
      { ...identity, privateKey: '' },
    ]) {
      await expect(sdk.importUser(stored, wrong)).rejects.toThrow(ValidationError);
    }
    expect(await keyStore.load(profile.id)).toBeUndefined();
  });
});
