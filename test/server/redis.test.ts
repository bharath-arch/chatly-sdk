import { spawn } from 'node:child_process';
import type { ChildProcess } from 'node:child_process';
import { createServer } from 'node:net';
import type { AddressInfo } from 'node:net';
import { createClient } from 'redis';
import { ChatServer, InMemoryQueue, QueueFullError } from '../../src/server/index.js';
import type { ChatServerOptions, MessageQueue, RelayMessage } from '../../src/server/index.js';
import { RedisCluster, RedisQueue } from '../../src/server/redis.js';
import { EVENTS, InMemoryMessageStore, ServerKeyDirectory, WebSocketClient } from '../../src/index.js';
import type { Message } from '../../src/index.js';
import { newServer, newUser } from '../helpers/devices.js';

/** Against a real Redis: the one at REDIS_URL, or one started here. */
let redis: ChildProcess | undefined;
let url = process.env.REDIS_URL!;
const newClient = () => createClient({ url, socket: { reconnectStrategy: 20 } }).on('error', () => {});
type Client = ReturnType<typeof newClient>;
let client: Client;
let prefix = '';
let tests = 0;

beforeAll(async () => {
  if (!url) {
    const probe = createServer().listen(0, '127.0.0.1');
    await new Promise((resolve) => probe.once('listening', resolve));
    const { port } = probe.address() as AddressInfo;
    await new Promise((resolve) => probe.close(resolve));
    redis = spawn('redis-server', ['--port', String(port), '--save', '', '--bind', '127.0.0.1'], { stdio: 'ignore' });
    redis.on('error', () => {}); // Not installed: connecting fails below, so that nobody misses it
    url = `redis://127.0.0.1:${port}`;
  }
  client = newClient();
  await Promise.race([
    client.connect(),
    new Promise((_, reject) => setTimeout(() => reject(new Error('Install redis-server, or set REDIS_URL')), 4000)),
  ]);
});
afterAll(async () => {
  client?.destroy();
  redis?.kill();
});

const pause = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));
async function until(check: () => boolean | Promise<boolean>) {
  const end = Date.now() + 4000;
  while (!(await check())) {
    if (Date.now() > end) throw new Error('timed out');
    await pause(5);
  }
}

const servers: { server: ChatServer; subscriber: Client }[] = [];
const transports: WebSocketClient[] = [];
const errors: unknown[] = [];

beforeEach(() => {
  prefix = `test-${process.pid}-${tests++}:`;
});
afterEach(async () => {
  for (const transport of transports.splice(0)) await transport.disconnect();
  for (const { server, subscriber } of servers.splice(0)) {
    await server.close();
    subscriber.destroy();
  }
  const keys = await client.keys(`${prefix}*`);
  if (keys.length > 0) await client.del(keys);
  expect(errors.splice(0)).toEqual([]);
});

const cluster = (subscriber: Client) => new RedisCluster({ client, subscriber, prefix });
async function start(options: Partial<ChatServerOptions> = {}) {
  const subscriber = newClient();
  await subscriber.connect();
  const server = await ChatServer.start({
    port: 0, host: '127.0.0.1',
    authenticate: (userId) => ({ userId }),
    canSeePresence: () => true,
    queue: new RedisQueue(client, { prefix }),
    cluster: cluster(subscriber),
    onError: (error) => errors.push(error),
    ...options,
  });
  servers.push({ server, subscriber });
  return { server, subscriber, port: server.port };
}
function connect(port: number) {
  const transport = new WebSocketClient(`ws://127.0.0.1:${port}`, { getToken: (id) => id });
  transports.push(transport);
  return transport;
}
async function user(shared: ReturnType<typeof newServer>, name: string, port: number) {
  const transport = connect(port);
  const device = await newUser(shared, name, {
    transport, messageStore: new InMemoryMessageStore(), keyDirectory: new ServerKeyDirectory(transport),
  });
  await device.sdk.publishKeys();
  const texts: string[] = [];
  device.sdk.on(EVENTS.MESSAGE_RECEIVED, async (message) => {
    texts.push(await device.sdk.decryptMessage(message, device.profile));
  });
  return { ...device, transport, texts };
}

const message = (id: string, extra: Partial<RelayMessage> = {}): RelayMessage => ({
  id, senderId: 'alice', receiverId: 'bob', ciphertext: 'chatly3.0.AAAA', iv: '', timestamp: 1, type: 'text', ...extra,
});

describe.each<[string, (limits?: object) => MessageQueue]>([
  ['InMemoryQueue', (limits) => new InMemoryQueue(limits)],
  ['RedisQueue', (limits) => new RedisQueue(client, { prefix, ...limits })],
])('%s', (_name, create) => {
  it('keeps messages per user, oldest first, until they are removed', async () => {
    const queue = create();
    for (let i = 0; i < 120; i++) await queue.add('bob', message(`m${i}`));
    await queue.add('carol', message('other'));
    await queue.add('bob', message('m5')); // Again
    expect((await queue.list('bob')).map(({ id }) => id)).toEqual(Array.from({ length: 120 }, (_, i) => `m${i}`));
    expect((await queue.list('bob'))[3]).toEqual(message('m3'));
    await queue.remove('bob', 'alice', 'm0');
    await queue.remove('bob', 'mallory', 'm1'); // Another sender's message with that ID
    await queue.remove('bob', 'alice', 'unknown');
    expect((await queue.list('bob'))[0]!.id).toBe('m1');
    expect(await queue.list('carol')).toEqual([message('other')]);
    expect(await queue.list('nobody')).toEqual([]);
  });

  it('refuses more than its limits, and has room again after removing', async () => {
    const byCount = create({ maxPerUser: 2 });
    await byCount.add('bob', message('1'));
    await byCount.add('bob', message('2'));
    await expect(byCount.add('bob', message('3'))).rejects.toThrow(QueueFullError);
    await byCount.remove('bob', 'alice', '1');
    await byCount.add('bob', message('3'));
    for (const id of ['2', '3']) await byCount.remove('bob', 'alice', id);

    for (const limits of [{ maxSizePerSender: 2500 }, { maxTotalSize: 2500 }]) {
      const bySize = create(limits); // Each message counts for a little over 1024
      await bySize.add('bob', message('1'));
      await bySize.add('carol', message('2'));
      await expect(bySize.add('bob', message('3'))).rejects.toThrow(QueueFullError);
      await bySize.remove('bob', 'alice', '1');
      await bySize.add('bob', message('3'));
      await bySize.remove('carol', 'alice', '2');
      await bySize.remove('bob', 'alice', '3');
    }
  });
});

describe('RedisQueue', () => {
  it('stores a group message once, and leaves nothing behind', async () => {
    const queue = new RedisQueue(client, { prefix, maxSizePerSender: 3000 });
    const { receiverId: _, ...rest } = message('g1');
    const members = Array.from({ length: 50 }, (_, i) => `user-${i}`);
    const group = { ...rest, groupId: 'g' };
    await queue.addToAll(members, group);
    await queue.addToAll(members, group);
    expect(await client.keys(`${prefix}message:*`)).toHaveLength(1);
    expect(await queue.list('user-49')).toEqual([group]);
    await Promise.all(members.map((id) => queue.remove(id, 'alice', 'g1')));
    expect((await client.keys(`${prefix}*`)).sort()).toEqual([`${prefix}sequence`, `${prefix}size`]);
    expect(await client.get(`${prefix}size`)).toBe('0');
  });

  it('keeps messages apart that share an ID but not their content', async () => {
    const queue = new RedisQueue(client, { prefix });
    await queue.add('bob', message('same'));
    await queue.add('carol', message('same', { receiverId: 'carol', ciphertext: 'chatly3.0.BBBB' }));
    expect((await queue.list('bob'))[0]!.ciphertext).toBe('chatly3.0.AAAA');
    expect((await queue.list('carol'))[0]!.ciphertext).toBe('chatly3.0.BBBB');
  });

  it('says that it is full when Redis is', async () => {
    const full = { sendCommand: async () => { throw new Error("OOM command not allowed when used memory > 'maxmemory'."); } };
    await expect(new RedisQueue(full).add('bob', message('1'))).rejects.toThrow(QueueFullError);
  });
});

describe('several servers', () => {
  it('need a shared queue', async () => {
    const options = { port: 0, authenticate: () => undefined, cluster: cluster(client) };
    await expect(ChatServer.start(options)).rejects.toThrow(/shared queue/);
  });

  it('let users on different servers chat, 1:1 and in a group', async () => {
    const shared = newServer();
    const options = {
      keyDirectory: shared.keyDirectory,
      getGroupMembers: async (id: string) => (await shared.groupStore.findById(id))?.members.map((m) => m.id),
    };
    const [one, two, three] = [await start(options), await start(options), await start(options)];
    const [alice, bob, carol] = [
      await user(shared, 'alice', one.port), await user(shared, 'bob', two.port), await user(shared, 'carol', three.port),
    ];
    const delivered: string[] = [];
    alice.sdk.on(EVENTS.MESSAGE_DELIVERED, ({ messageId }) => delivered.push(messageId));
    const session = await alice.sdk.startSession(alice.profile, bob.profile);
    const expected = Array.from({ length: 30 }, (_, i) => `${i}`);
    for (const text of expected) await alice.sdk.sendMessage(session, text);
    await until(() => bob.texts.length === 30);
    expect(bob.texts).toEqual(expected);
    await until(() => delivered.length === 30);

    const group = await alice.sdk.createGroup('team', [alice, bob, carol].map((u) => u.profile));
    await alice.sdk.sendMessage(group, 'to all');
    await until(() => bob.texts.length === 31 && carol.texts.length === 1);
    await until(async () => (await client.keys(`${prefix}message:*`)).length === 0);
  });

  it('lose nothing when a server goes away', async () => {
    const shared = newServer();
    const options = { keyDirectory: shared.keyDirectory };
    const [one, two] = [await start(options), await start(options)];
    const [alice, bob] = [await user(shared, 'alice', one.port), await user(shared, 'bob', two.port)];
    await bob.sdk.disconnect();
    await alice.sdk.sendMessage(await alice.sdk.startSession(alice.profile, bob.profile), 'waiting');
    await two.server.close();
    await one.server.close();

    const three = await start(options);
    (bob.sdk as any).config.keyDirectory = shared.keyDirectory; // His old connection is gone
    const again = connect(three.port);
    const received: Message[] = [];
    again.onMessage((m) => void received.push(m));
    await again.connect(bob.profile.id);
    await until(() => received.length === 1);
    expect(await bob.sdk.decryptMessage(received[0]!, bob.profile)).toBe('waiting');
  });

  it('deliver what arrived while the connection to Redis was down', async () => {
    const [one, two] = [await start(), await start()];
    const [alice, bob] = [connect(one.port), connect(two.port)];
    const received: string[] = [];
    bob.onMessage((m) => void received.push(m.id));
    await alice.connect('alice');
    await bob.connect('bob');
    await pause(50); // Until the server listens for him
    // As if the notice never arrived
    await new RedisQueue(client, { prefix }).add('bob', message('missed'));
    await pause(50);
    expect(received).toEqual([]);
    const id = await two.subscriber.sendCommand(['CLIENT', 'ID']);
    await client.sendCommand(['CLIENT', 'KILL', 'ID', String(id)]);
    await until(() => received.length === 1);
    await alice.send(message('after') as Message);
    await until(() => received.length === 2);
    expect(received).toEqual(['missed', 'after']);
  });

  it('disconnect a user everywhere, and ask for keys on the right server', async () => {
    const shared = newServer();
    const options = { keyDirectory: shared.keyDirectory };
    const [one, two] = [await start(options), await start(options)];
    const { transport: bob, profile } = await user(shared, 'bob', two.port);
    let low = 0;
    bob.onKeysLow(() => low++);
    jest.spyOn(shared.keyDirectory, 'countOneTimeKeys').mockResolvedValue(3);
    const alice = connect(one.port);
    await alice.connect('alice');
    await alice.request({ action: 'claim-keys', userId: profile.id });
    await until(() => low === 1);

    const states: string[] = [];
    bob.onConnectionStateChange((state) => states.push(state));
    one.server.disconnectUser(profile.id);
    await until(() => states.length > 0);
  });
});

describe('presence across servers', () => {
  const follow = async (port: number, userIds: string[]) => {
    const watcher = connect(port);
    const seen: string[] = [];
    await watcher.connect('watcher');
    watcher.watchPresence(userIds, (id, online) => seen.push(`${id} ${online}`));
    return seen;
  };

  it('is online while connected anywhere', async () => {
    const [one, two, three] = [await start(), await start(), await start()];
    const seen = await follow(one.port, ['bob']);
    await until(() => seen.length === 1);
    const [phone, laptop] = [connect(two.port), connect(three.port)];
    await phone.connect('bob');
    await until(() => seen.length === 2);
    await laptop.connect('bob');
    await pause(50);
    await phone.disconnect();
    await pause(100);
    expect(seen).toEqual(['bob false', 'bob true']);
    await laptop.disconnect();
    await until(() => seen.length === 3);
    expect(seen[2]).toBe('bob false');
    expect(await follow(two.port, ['watcher', 'bob']).then(async (list) => (await until(() => list.length === 2), list)))
      .toEqual(['watcher true', 'bob false']);
  });

  it('ends when a server crashed, although it said nothing', async () => {
    const { port, subscriber } = await start({ heartbeatInterval: 100 });
    await cluster(subscriber).join('bob', 250); // A server that never renews or leaves
    const seen = await follow(port, ['bob']);
    await until(() => seen.length === 2);
    expect(seen).toEqual(['bob true', 'bob false']);
  });

  it('continues for as long as the user is connected', async () => {
    const [one, two] = [await start({ heartbeatInterval: 60 }), await start({ heartbeatInterval: 60 })];
    await connect(two.port).connect('bob');
    const seen = await follow(one.port, ['bob']);
    await pause(500); // Longer than three heartbeats
    expect(seen).toEqual(['bob true']);
  });

  it('ends for everyone when a server closes', async () => {
    const [one, two] = [await start(), await start()];
    const bob = connect(two.port);
    await bob.connect('bob');
    const seen = await follow(one.port, ['bob']);
    await until(() => seen.length === 1);
    await bob.disconnect();
    await two.server.close();
    await until(() => seen.length === 2);
    expect(await client.keys(`${prefix}online:bob`)).toEqual([]);
  });

  it('stops listening once nobody needs it', async () => {
    const { server, port } = await start();
    const seen = await follow(port, ['bob', 'carol']);
    await until(() => seen.length === 2);
    const channels = async () => (await client.sendCommand(['PUBSUB', 'CHANNELS', `${prefix}*`]) as string[]).length;
    expect(await channels()).toBe(3);
    await transports[0]!.disconnect();
    await until(async () => (await channels()) === 0);
    expect(server.isOnline('watcher')).toBe(false);
  });
});
