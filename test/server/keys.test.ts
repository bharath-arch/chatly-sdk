import { ChatServer } from '../../src/server/index.js';
import type { ChatServerOptions } from '../../src/server/index.js';
import { KeyService } from '../../src/server/keys.js';
import {
  EncryptionError, EVENTS, InMemoryGroupStore, InMemoryKeyDirectory, InMemoryMessageStore, InMemoryUserStore,
  ServerKeyDirectory, SessionError, WebSocketClient,
} from '../../src/index.js';
import type { ChatSDK, Message, UserProfile } from '../../src/index.js';
import { newDevice, newServer } from '../helpers/devices.js';

let server: ChatServer;
let directory: InMemoryKeyDirectory;
const transports: WebSocketClient[] = [];
const errors: unknown[] = [];

async function start(options: Partial<ChatServerOptions> = {}) {
  directory = new InMemoryKeyDirectory();
  server = await ChatServer.start({
    port: 0,
    host: '127.0.0.1',
    authenticate: (token) => ({ userId: token }),
    keyDirectory: directory,
    onError: (error) => errors.push(error),
    ...options,
  } as ChatServerOptions);
}

function client(options = {}) {
  const transport = new WebSocketClient(`ws://127.0.0.1:${server.port}`, { getToken: (id) => id, ...options });
  transports.push(transport);
  return transport;
}

async function connect(userId: string) {
  const transport = client();
  await transport.connect(userId);
  return { transport, keys: new ServerKeyDirectory(transport) };
}

/** Devices that share nothing but the server, apart from a list of user names and groups. */
function app() {
  const userStore = new InMemoryUserStore();
  const groupStore = new InMemoryGroupStore();
  return async (name: string) => {
    const transport = client();
    const device = newDevice({
      ...newServer(), userStore, groupStore, messageStore: new InMemoryMessageStore(),
    }, { transport, keyDirectory: new ServerKeyDirectory(transport) });
    const profile = await device.sdk.createUser(name);
    await device.sdk.setCurrentUser(profile);
    await device.sdk.publishKeys();
    return { ...device, transport, profile };
  };
}

const nextMessage = (sdk: ChatSDK, user: UserProfile) =>
  new Promise<string>((resolve, reject) =>
    sdk.once(EVENTS.MESSAGE_RECEIVED, (m: Message) => sdk.decryptMessage(m, user).then(resolve, reject)));

const until = async (check: () => boolean | Promise<boolean>) => {
  while (!(await check())) await new Promise((resolve) => setTimeout(resolve, 5));
};

const KEY = 'A'.repeat(43);
const SIGNATURE = 'A'.repeat(86);
const signed = { key: KEY, signature: SIGNATURE };
const deviceKeys = (userId: string) =>
  ({ userId, identityKey: KEY, signingKey: KEY, signature: SIGNATURE, fallbackKey: signed });

afterEach(async () => {
  jest.restoreAllMocks();
  for (const transport of transports.splice(0)) await transport.disconnect();
  await server.close();
  expect(errors.splice(0)).toEqual([]);
});

describe('exchanging keys through the server', () => {
  it('lets devices chat 1:1 and in groups with no other key directory', async () => {
    const groups = new InMemoryGroupStore();
    await start({ getGroupMembers: async (id) => (await groups.findById(id))?.members.map((m) => m.id) });
    const join = app();
    const [alice, bob] = [await join('alice'), await join('bob')];
    const received = nextMessage(bob.sdk, bob.profile);
    await alice.sdk.sendMessage(await alice.sdk.startSession(alice.profile, bob.profile), 'hi bob');
    expect(await received).toBe('hi bob');

    const session = await alice.sdk.createGroup('Team', [alice.profile, bob.profile]);
    await groups.create(session.group);
    const inGroup = nextMessage(bob.sdk, bob.profile);
    await alice.sdk.sendMessage(session, 'hi team');
    expect(await inGroup).toBe('hi team');
  });

  it('works when the other person is offline', async () => {
    await start();
    const join = app();
    const [alice, bob] = [await join('alice'), await join('bob')];
    await bob.sdk.disconnect();
    await alice.sdk.sendMessage(await alice.sdk.startSession(alice.profile, bob.profile), 'see you later');
    const received = nextMessage(bob.sdk, bob.profile);
    await bob.sdk.reconnect();
    expect(await received).toBe('see you later');
  });

  it('publishes a new user by itself after sign-in', async () => {
    await start();
    const transport = client();
    const device = newDevice(newServer(), { transport, keyDirectory: new ServerKeyDirectory(transport) });
    const alice = await device.sdk.createUser('alice'); // Not connected yet
    expect(await directory.getDeviceKeys(alice.id)).toBeUndefined();
    await device.sdk.setCurrentUser(alice);
    await until(async () => (await directory.countOneTimeKeys(alice.id)) === 50);
  });

  it('tops up by itself when keys run low, also after being offline', async () => {
    await start();
    const bob = await app()('bob');
    const drain = async (count: number) => {
      for (let i = 0; i < count; i++) await (await connect(`contact-${Math.random()}`)).keys.claimKeys(bob.profile.id);
    };
    await drain(39);
    expect(await directory.countOneTimeKeys(bob.profile.id)).toBe(11);
    await drain(1);
    await until(async () => (await directory.countOneTimeKeys(bob.profile.id)) === 50);
    await bob.sdk.disconnect();
    await drain(45);
    expect(await directory.countOneTimeKeys(bob.profile.id)).toBe(5);
    await bob.sdk.reconnect();
    await until(async () => (await directory.countOneTimeKeys(bob.profile.id)) === 50);
  });

  it('does not trust keys that a dishonest server returns', async () => {
    await start();
    const join = app();
    const [alice, bob, mallory] = [await join('alice'), await join('bob'), await join('mallory')];
    jest.spyOn(directory, 'claimKeys').mockImplementation(async () => ({
      deviceKeys: { ...(await directory.getDeviceKeys(mallory.profile.id))!, userId: bob.profile.id },
    }));
    const session = await alice.sdk.startSession(alice.profile, bob.profile);
    await expect(alice.sdk.sendMessage(session, 'hi')).rejects.toThrow(EncryptionError);
  });

  it('does not silently replace another installation', async () => {
    await start();
    const bob = await app()('bob');
    const transport = client();
    const second = newDevice(newServer(), { transport, keyDirectory: new ServerKeyDirectory(transport) });
    await second.keyStore.save((await bob.keyStore.load(bob.profile.id))!);
    await second.sdk.setCurrentUser(bob.profile);
    const before = await directory.getDeviceKeys(bob.profile.id);
    await expect(second.sdk.publishKeys()).rejects.toThrow(SessionError);
    expect(await directory.getDeviceKeys(bob.profile.id)).toEqual(before);
  });
});

describe('misuse', () => {
  it('cannot publish keys for someone else', async () => {
    await start();
    const eve = await connect('eve');
    await expect(eve.keys.putDeviceKeys(deviceKeys('bob'))).rejects.toMatchObject({ details: { code: 'forbidden' } });
    expect(await directory.getDeviceKeys('bob')).toBeUndefined();
  });

  it('adds and counts only for the signed-in user', async () => {
    await start();
    await directory.putDeviceKeys(deviceKeys('bob'));
    const eve = await connect('eve');
    await eve.keys.putDeviceKeys(deviceKeys('eve'));
    await eve.keys.addOneTimeKeys('bob', KEY, [signed]);
    expect(await eve.keys.countOneTimeKeys('bob')).toBe(1);
    expect(await directory.countOneTimeKeys('bob')).toBe(0);
    expect(await directory.countOneTimeKeys('eve')).toBe(1);
  });

  it('cannot use up the one-time keys of someone else', async () => {
    await start();
    await directory.putDeviceKeys(deviceKeys('bob'));
    await directory.addOneTimeKeys('bob', KEY, Array(50).fill(signed));
    const eve = await connect('eve');
    const claims = [];
    for (let i = 0; i < 20; i++) claims.push(await eve.keys.claimKeys('bob'));
    expect(claims.filter((claim) => claim!.oneTimeKey)).toHaveLength(5);
    expect(claims[19]).toEqual({ deviceKeys: deviceKeys('bob') }); // Can still write to him
    expect(await directory.countOneTimeKeys('bob')).toBe(45);
    const again = await connect('eve'); // Reconnecting does not help
    expect((await again.keys.claimKeys('bob'))!.oneTimeKey).toBeUndefined();
    expect((await (await connect('alice')).keys.claimKeys('bob'))!.oneTimeKey).toBeDefined();
  });

  it('cannot claim keys without end, or store too many', async () => {
    await start({ limits: { claimsPerSecond: 0.01, claimBurst: 3 } });
    const eve = await connect('eve');
    for (let i = 0; i < 3; i++) expect(await eve.keys.claimKeys(`user-${i}`)).toBeUndefined();
    await expect(eve.keys.claimKeys('user-3')).rejects.toMatchObject({
      retryable: true, details: { code: 'rate-limited', retryAfter: expect.any(Number) },
    });
    await eve.keys.putDeviceKeys(deviceKeys('eve'));
    for (let i = 0; i < 2; i++) await eve.keys.addOneTimeKeys('eve', KEY, Array(100).fill(signed));
    await expect(eve.keys.addOneTimeKeys('eve', KEY, [signed])).rejects.toMatchObject({ details: { code: 'forbidden' } });
  });

  it.each<[string, Record<string, unknown>]>([
    ['an unknown action', { action: 'delete-everything' }],
    ['no user', { action: 'get-keys' }],
    ['a user that is not text', { action: 'claim-keys', userId: { $gt: '' } }],
    ['a key of the wrong size', { action: 'put-keys', keys: { ...deviceKeys('eve'), identityKey: 'AAAA' } }],
    ['no signature', { action: 'put-keys', keys: { ...deviceKeys('eve'), signature: '' } }],
    ['no fallback key', { action: 'put-keys', keys: { ...deviceKeys('eve'), fallbackKey: null } }],
    ['too many keys', { action: 'add-one-time-keys', identityKey: KEY, keys: Array(101).fill(signed) }],
    ['a broken key', { action: 'add-one-time-keys', identityKey: KEY, keys: [signed, null] }],
  ])('refuses %s', async (_name, request) => {
    await start();
    const eve = await connect('eve');
    await expect(eve.transport.request(request as never)).rejects.toMatchObject({ details: { code: 'invalid' } });
  });

  it('stores known fields only', async () => {
    await start();
    const eve = await connect('eve');
    await eve.keys.putDeviceKeys({ ...deviceKeys('eve'), privateKey: 'oops', fallbackKey: { ...signed, extra: 1 } } as never);
    expect(await directory.getDeviceKeys('eve')).toEqual(deviceKeys('eve'));
  });
});

describe('failures', () => {
  it('explains a server without a key directory', async () => {
    await start({ keyDirectory: undefined } as never);
    await expect((await connect('alice')).keys.getDeviceKeys('bob')).rejects.toThrow(/does not store keys/);
  });

  it('hides internal errors, and reports them on the server', async () => {
    await start();
    const alice = await connect('alice');
    const failure = new Error('password is hunter2');
    jest.spyOn(directory, 'getDeviceKeys').mockRejectedValueOnce(failure);
    const error = await alice.keys.getDeviceKeys('bob').catch((e) => e);
    expect(error).toMatchObject({ retryable: true, details: { code: 'internal' } });
    expect(JSON.stringify(error)).not.toContain('hunter2');
    expect(errors.splice(0)).toEqual([failure]);
  });

  it('rejects a request when offline, unanswered, or cut off', async () => {
    await start();
    await expect(new ServerKeyDirectory(client()).countOneTimeKeys('x')).rejects.toThrow(/not connected/);
    const transport = client({ timeout: 80 });
    await transport.connect('alice');
    jest.spyOn(directory, 'getDeviceKeys').mockImplementation(() => new Promise(() => {}));
    await expect(new ServerKeyDirectory(transport).getDeviceKeys('bob')).rejects.toThrow(/did not answer/);
    const other = await connect('carol');
    const cut = other.keys.getDeviceKeys('bob');
    await other.transport.disconnect();
    await expect(cut).rejects.toThrow(/connection closed/);
  });

  it('forgets quiet users', async () => {
    directory = new InMemoryKeyDirectory();
    const service = new KeyService(directory, { claimsPerSecond: 1, claimBurst: 1 }, () => {});
    await service.handle('a', { action: 'claim-keys', userId: 'b' });
    service.prune();
    await expect(service.handle('a', { action: 'claim-keys', userId: 'b' })).rejects.toThrow(/Too many/);
    jest.spyOn(performance, 'now').mockReturnValue(performance.now() + 5000);
    service.prune();
    expect((service as unknown as { claims: { size: number } }).claims.size).toBe(0);
  });
});
