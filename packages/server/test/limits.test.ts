import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { WebSocket as Socket } from 'ws';
import { ChatServer, InMemoryQueue, QueueFullError } from '../src/index.js';
import type { ChatServerOptions, RateLimits, RelayMessage } from '../src/index.js';
import { addressKey, Buckets, isLocalAddress, resolveLimits, TokenBucket } from '../src/limits.js';
import { WebSocketClient } from '../../../src/index.js';
import type { Message } from '../../../src/index.js';

let server: ChatServer | undefined;
const sockets: Socket[] = [];
const transports: WebSocketClient[] = [];
const errors: unknown[] = [];

async function start(limits: Partial<RateLimits> = {}, options: Partial<ChatServerOptions> = {}) {
  server = await ChatServer.start({
    port: 0,
    host: '127.0.0.1',
    authenticate: (token) => ({ userId: token }),
    onError: (error) => errors.push(error),
    limits,
    ...options,
  } as ChatServerOptions);
  return server.port;
}

afterEach(async () => {
  jest.restoreAllMocks();
  for (const transport of transports.splice(0)) await transport.disconnect();
  for (const socket of sockets.splice(0)) socket.terminate();
  await server?.close();
  server = undefined;
  expect(errors.splice(0)).toEqual([]);
});

/** Signs in and collects frames. */
async function signIn(userId: string, headers: Record<string, string> = {}) {
  const socket = new Socket(`ws://127.0.0.1:${server!.port}`, { headers });
  sockets.push(socket);
  const frames: Array<Record<string, any>> = [];
  let closed: number | undefined;
  socket.on('message', (data) => frames.push(JSON.parse(data.toString())));
  socket.on('close', (code) => (closed = code));
  await new Promise((resolve, reject) => socket.once('open', resolve).once('error', reject));
  const send = (frame: unknown) => socket.send(JSON.stringify(frame));
  send({ type: 'auth', token: userId });
  await until(() => frames.length > 0 || closed !== undefined);
  frames.shift();
  return { socket, frames, send, code: () => closed };
}

async function until(check: () => boolean) {
  while (!check()) await new Promise((resolve) => setTimeout(resolve, 2));
}
const pause = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

let nextId = 0;
const message = (senderId: string, extra: Partial<RelayMessage> = {}): RelayMessage => ({
  id: `m${nextId++}`, senderId, receiverId: 'bob', ciphertext: 'chatly3.0.AAAA', iv: '', timestamp: 1, type: 'text', ...extra,
});

describe('message limits', () => {
  it('refuse a burst, say when to retry, and then allow more', async () => {
    await start({ messagesPerSecond: 20, messageBurst: 3 });
    const alice = await signIn('alice');
    const sent = Array.from({ length: 5 }, () => message('alice'));
    for (const m of sent) alice.send({ type: 'message', message: m });
    await until(() => alice.frames.length === 5);
    expect(alice.frames.map((f) => f.type)).toEqual(['sent', 'sent', 'sent', 'error', 'error']);
    const refused = alice.frames[3]!;
    expect(refused).toMatchObject({ code: 'rate-limited', id: sent[3]!.id });
    expect(refused.retryAfter).toBeGreaterThan(0);
    expect(refused.retryAfter).toBeLessThanOrEqual(50);
    await pause(refused.retryAfter + 5);
    alice.send({ type: 'message', message: sent[3] });
    await until(() => alice.frames.length === 6);
    expect(alice.frames[5]).toEqual({ type: 'sent', id: sent[3]!.id });
  });

  it('count per user, over all connections and after reconnecting, but not for others', async () => {
    await start({ messagesPerSecond: 0.001, messageBurst: 2 });
    const [one, two, carol] = [await signIn('alice'), await signIn('alice'), await signIn('carol')];
    one.send({ type: 'message', message: message('alice') });
    await until(() => one.frames.length === 1);
    two.send({ type: 'message', message: message('alice') });
    await until(() => two.frames.length === 1);
    one.socket.close();
    two.socket.close();
    await until(() => !server!.isOnline('alice'));
    const again = await signIn('alice');
    again.send({ type: 'message', message: message('alice') });
    await until(() => again.frames.length === 1);
    expect(again.frames[0]).toMatchObject({ code: 'rate-limited' });
    carol.send({ type: 'message', message: message('carol') });
    await until(() => carol.frames.length === 1);
    expect(carol.frames[0]).toMatchObject({ type: 'sent' });
  });

  it('count size as well, and still allow one message above the burst', async () => {
    await start({ bytesPerSecond: 1000, byteBurst: 5000 });
    const alice = await signIn('alice');
    const large = () => message('alice', { ciphertext: `chatly3.0.${'A'.repeat(20_000)}` });
    alice.send({ type: 'message', message: large() });
    alice.send({ type: 'message', message: message('alice') });
    await until(() => alice.frames.length === 2);
    expect(alice.frames.map((f) => f.code ?? f.type)).toEqual(['sent', 'rate-limited']);
  });

  it('are not used up by looking things up for refused messages', async () => {
    const getGroupMembers = jest.fn(async () => ['alice']);
    await start({ messagesPerSecond: 0.001, messageBurst: 1 }, { getGroupMembers });
    const alice = await signIn('alice');
    for (let i = 0; i < 5; i++) {
      const { receiverId: _receiver, ...rest } = message('alice');
      alice.send({ type: 'message', message: { ...rest, groupId: 'team' } });
    }
    await until(() => alice.frames.length === 5);
    expect(getGroupMembers).toHaveBeenCalledTimes(1);
  });
});

describe('request limits', () => {
  it('slow a flood down without closing the connection', async () => {
    await start({ requestsPerSecond: 100, requestBurst: 10 });
    const alice = await signIn('alice');
    const started = performance.now();
    for (let i = 0; i < 40; i++) alice.send({ type: 'ping' });
    await until(() => alice.frames.length === 40);
    expect(performance.now() - started).toBeGreaterThan(250); // 30 over the burst, at 100 a second
    expect(alice.code()).toBeUndefined();
  });

  it.each<[string, unknown]>([
    ['invalid frames', { type: 'nonsense' }],
    ['forged messages', { type: 'message', message: message('eve') }],
    ['invented receipts', { type: 'received', id: 'x', senderId: 'y' }],
  ])('also slow down %s', async (_name, frame) => {
    await start({ requestsPerSecond: 100, requestBurst: 1 });
    const alice = await signIn('alice');
    const started = performance.now();
    for (let i = 0; i < 20; i++) alice.send(frame);
    alice.send({ type: 'ping' });
    await until(() => alice.frames.some((f) => f.type === 'pong'));
    expect(performance.now() - started).toBeGreaterThan(150);
  });

  it('charge more for watching many users', async () => {
    await start({ requestsPerSecond: 100, requestBurst: 101 });
    const alice = await signIn('alice');
    const userIds = Array.from({ length: 1000 }, (_, i) => `user-${i}`);
    const started = performance.now();
    for (let i = 0; i < 2; i++) alice.send({ type: 'watch', userIds });
    await until(() => alice.frames.length === 2000);
    expect(performance.now() - started).toBeGreaterThan(500);
  });

  it('do not slow down confirming many waiting messages', async () => {
    await start({ requestsPerSecond: 1, requestBurst: 1, messageBurst: Infinity });
    const alice = await signIn('alice');
    for (let i = 0; i < 300; i++) alice.send({ type: 'message', message: message('alice') });
    await until(() => alice.frames.length === 300);
    const bob = await signIn('bob');
    await until(() => bob.frames.length === 300);
    const started = performance.now();
    for (const { message: m } of bob.frames) bob.send({ type: 'received', id: m.id, senderId: 'alice' });
    bob.send({ type: 'ping' });
    await until(() => bob.frames.length === 301);
    expect(performance.now() - started).toBeLessThan(900);
  });
});

describe('connection limits', () => {
  it('cap the connections of one user, and free them when they close', async () => {
    await start({ connectionsPerUser: 2 });
    const first = await signIn('alice');
    await signIn('alice');
    const third = await signIn('alice');
    await until(() => third.code() !== undefined);
    expect(third.code()).toBe(4002);
    expect((await signIn('bob')).code()).toBeUndefined();
    first.socket.close();
    await until(() => first.code() !== undefined);
    await pause(20);
    expect((await signIn('alice')).code()).toBeUndefined();
  });

  it('cap new connections per address, before sign-in', async () => {
    const authenticate = jest.fn((token: string) => ({ userId: token }));
    await start(
      { connectsPerSecond: 0.001, connectBurst: 2 },
      { authenticate, clientAddress: (request) => request.headers['x-real-ip'] as string }
    );
    const from = (ip: string) => signIn('alice', { 'x-real-ip': ip });
    await from('203.0.113.1');
    await from('203.0.113.1');
    await expect(from('203.0.113.1')).rejects.toThrow(/429/);
    expect(authenticate).toHaveBeenCalledTimes(2);
    await from('203.0.113.2');
    await from('2001:db8::1');
    await from('2001:db8::2');
    await expect(from('2001:db8:0:0:ffff::3')).rejects.toThrow(/429/); // The same /64
  });

  it('count unknown addresses together', async () => {
    const boom = new Error('no header');
    await start({ connectsPerSecond: 0.001, connectBurst: 1 }, { clientAddress: () => { throw boom; } });
    await signIn('alice');
    await expect(signIn('bob')).rejects.toThrow(/429/);
    expect(errors.splice(0)).toEqual([boom, boom]);
  });

  it('do not lock everyone out behind a proxy, and say what to do', async () => {
    await start({ connectsPerSecond: 0.001, connectBurst: 1 });
    for (let i = 0; i < 3; i++) await signIn('alice', { 'x-forwarded-for': '203.0.113.1' });
    expect(errors.splice(0)).toEqual([expect.objectContaining({ message: expect.stringContaining('clientAddress') })]);
  });

  it('also apply when attached to an HTTP server', async () => {
    const http = createServer();
    await new Promise<void>((resolve) => http.listen(0, '127.0.0.1', resolve));
    await start({ connectBurst: 1, connectsPerSecond: 0.001 }, {
      port: undefined, host: undefined, server: http, clientAddress: () => '203.0.113.9',
    } as never);
    const open = () => new Promise((resolve, reject) => {
      const socket = new Socket(`ws://127.0.0.1:${(http.address() as AddressInfo).port}`);
      sockets.push(socket);
      socket.once('open', resolve).once('error', reject);
    });
    await open();
    await expect(open()).rejects.toThrow(/429/);
    for (const socket of sockets) socket.terminate();
    await new Promise((resolve) => http.close(resolve));
  });
});

describe('InMemoryQueue', () => {
  it('keeps one sender from using up all the space', async () => {
    const queue = new InMemoryQueue({ maxSizePerSender: 5000 });
    const large = (senderId: string) => message(senderId, { ciphertext: `chatly3.0.${'A'.repeat(3000)}` });
    const first = large('eve');
    await queue.add('a', first);
    await expect(queue.add('b', large('eve'))).rejects.toThrow(QueueFullError);
    await queue.add('b', large('alice'));
    await queue.remove('a', 'eve', first.id);
    await queue.add('b', large('eve'));
  });
});

describe('WebSocketClient', () => {
  const connect = async (port: number, options = {}) => {
    const transport = new WebSocketClient(`ws://127.0.0.1:${port}`, { getToken: (id) => id, ...options });
    transports.push(transport);
    await transport.connect('alice');
    return transport;
  };

  it('waits and retries by itself, in order and without losing anything', async () => {
    const port = await start({ messagesPerSecond: 100, messageBurst: 5 });
    const transport = await connect(port, { timeout: 150 });
    const sent = Array.from({ length: 40 }, () => message('alice') as Message);
    const started = performance.now();
    await Promise.all(sent.map((m) => transport.send(m)));
    expect(performance.now() - started).toBeGreaterThan(300); // Longer than its own timeout
    const bob = await signIn('bob');
    await until(() => bob.frames.length === 40);
    expect(bob.frames.map((f) => f.message.id)).toEqual(sent.map((m) => m.id));
  });

  it('carries on after a held message is refused for good', async () => {
    let calls = 0;
    const port = await start({ messagesPerSecond: 100, messageBurst: 1 }, { canSend: () => ++calls !== 2 });
    const transport = await connect(port);
    const results = await Promise.allSettled([1, 2, 3].map(() => transport.send(message('alice') as Message)));
    expect(results.map((r) => r.status)).toEqual(['fulfilled', 'rejected', 'fulfilled']);
  });

  it('sends nothing new while it was asked to wait', async () => {
    const port = await start({ messagesPerSecond: 5, messageBurst: 1 });
    const transport = await connect(port);
    await transport.send(message('alice') as Message);
    const write = jest.spyOn(WebSocket.prototype, 'send');
    const first = transport.send(message('alice') as Message); // Refused, then held for 200 ms
    await pause(60);
    const second = transport.send(message('alice') as Message);
    await pause(20);
    expect(write).toHaveBeenCalledTimes(1);
    await Promise.all([first, second]);
  });

  it('gives up on held messages when the connection closes', async () => {
    const port = await start({ messagesPerSecond: 0.1, messageBurst: 1 });
    const transport = await connect(port);
    await transport.send(message('alice') as Message);
    const held = [1, 2].map(() => transport.send(message('alice') as Message));
    const results = Promise.allSettled(held);
    await pause(50);
    await transport.disconnect();
    expect((await results).map((r) => r.status)).toEqual(['rejected', 'rejected']);
  });
});

describe('settings and helpers', () => {
  it.each([[{ messageBurst: 0 }], [{ messageBurst: NaN }], [{ messageBurst: '5' }], [{ mesageBurst: 5 }]])(
    'rejects the limits %p',
    async (limits) => {
      await expect(start(limits as never)).rejects.toThrow(TypeError);
    }
  );

  it('fills in defaults and allows Infinity', () => {
    expect(resolveLimits({ messageBurst: Infinity })).toMatchObject({ messageBurst: Infinity, messagesPerSecond: 10 });
    const bucket = new TokenBucket(1, Infinity);
    for (let i = 0; i < 1000; i++) bucket.take(1e9);
    expect(bucket.wait(1e9)).toBe(0);
  });

  it('forgets quiet users, but not busy ones', async () => {
    const now = jest.spyOn(performance, 'now').mockReturnValue(0);
    const buckets = new Buckets<[TokenBucket]>(() => [new TokenBucket(1, 10)]);
    buckets.get('busy')[0].take(10);
    buckets.get('quiet')[0].take(1);
    now.mockReturnValue(2000);
    buckets.prune();
    expect(buckets.size).toBe(1);
    expect(buckets.get('busy')[0].wait(10)).toBe(8000);
  });

  it.each([
    ['203.0.113.7', '203.0.113.7'],
    ['::ffff:203.0.113.7', '203.0.113.7'],
    ['2001:db8:1:2:3:4:5:6', '2001:db8:1:2::/64'],
    ['2001:0DB8:0001:0002::1', '2001:db8:1:2::/64'],
    ['2001:db8::1', '2001:db8:0:0::/64'],
    ['::1', '0:0:0:0::/64'],
    ['fe80::1%eth0', 'fe80:0:0:0::/64'],
    ['unknown', 'unknown'],
  ])('counts %s as %s', (address, key) => expect(addressKey(address)).toBe(key));

  it('recognises local addresses', () => {
    for (const a of ['127.0.0.1', '::ffff:10.1.2.3', '172.16.0.1', '172.31.0.1', '192.168.1.1', '::1', 'fd00::1', 'fe80::1']) {
      expect([a, isLocalAddress(a)]).toEqual([a, true]);
    }
    for (const a of ['172.32.0.1', '11.0.0.1', '203.0.113.1', '2001:db8::1', '192.169.0.1']) {
      expect([a, isLocalAddress(a)]).toEqual([a, false]);
    }
  });
});
