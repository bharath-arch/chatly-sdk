import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { WebSocket as Socket } from 'ws';
import { ChatServer, InMemoryQueue, QueueFullError } from '../../src/server/index.js';
import type { ChatServerOptions, RelayMessage } from '../../src/server/index.js';

type Frame = Record<string, any>;

let server: ChatServer | undefined;
const clients: Client[] = [];
const errors: unknown[] = [];

/** A bare client, so that these tests control every frame. */
class Client {
  readonly frames: Frame[] = [];
  closed: { code: number } | undefined;
  private waiting: Array<() => void> = [];

  constructor(readonly socket: Socket) {
    clients.push(this);
    const wake = () => this.waiting.splice(0).forEach((resolve) => resolve());
    socket.on('message', (data) => {
      this.frames.push(JSON.parse(data.toString()));
      wake();
    });
    socket.on('close', (code) => {
      this.closed = { code };
      wake();
    });
    socket.on('error', () => {});
  }

  send(frame: unknown): void {
    this.socket.send(typeof frame === 'string' ? frame : JSON.stringify(frame));
  }

  /** Take the next frame of a type; other frames stay. */
  async next(type: string): Promise<Frame> {
    for (;;) {
      const index = this.frames.findIndex((frame) => frame.type === type);
      if (index >= 0) return this.frames.splice(index, 1)[0]!;
      if (this.closed) throw new Error(`closed with ${this.closed.code} while waiting for ${type}`);
      await new Promise<void>((resolve) => this.waiting.push(resolve));
    }
  }

  async close(): Promise<number> {
    while (!this.closed) await new Promise<void>((resolve) => this.waiting.push(resolve));
    return this.closed.code;
  }

  /** Everything sent before this has been handled once it resolves. */
  async settled(): Promise<Frame[]> {
    this.send({ type: 'ping' });
    await this.next('pong');
    return this.frames;
  }
}

const start = async (options: Partial<ChatServerOptions> = {}) => {
  server = await ChatServer.start({
    port: 0,
    host: '127.0.0.1',
    authenticate: (token) => (token.startsWith('token-') ? { userId: token.slice(6) } : undefined),
    onError: (error) => errors.push(error),
    ...options,
  } as ChatServerOptions);
  return server;
};

async function open(port = server!.port, path = ''): Promise<Client> {
  const socket = new Socket(`ws://127.0.0.1:${port}${path}`);
  const client = new Client(socket);
  await new Promise((resolve, reject) => socket.once('open', resolve).once('error', reject));
  return client;
}

async function signIn(userId: string): Promise<Client> {
  const client = await open();
  client.send({ type: 'auth', token: `token-${userId}` });
  expect(await client.next('ready')).toEqual({ type: 'ready', userId });
  return client;
}

let nextId = 0;
const message = (senderId: string, to: Partial<RelayMessage>, extra: Frame = {}): RelayMessage => ({
  id: `m${nextId++}`, senderId, ciphertext: 'chatly3.0.AAAA', iv: '', timestamp: 1, type: 'text', ...to, ...extra,
});

afterEach(async () => {
  for (const { socket } of clients.splice(0)) socket.terminate();
  await server?.close();
  server = undefined;
  expect(errors.splice(0)).toEqual([]);
});

describe('signing in', () => {
  it('accepts a valid token, and nothing before it', async () => {
    await start();
    const early = await open();
    early.send({ type: 'message', message: message('alice', { receiverId: 'bob' }) });
    expect(await early.close()).toBe(4001);
    expect((await (await signIn('bob')).settled())).toEqual([]);
  });

  it.each([
    ['a wrong token', { type: 'auth', token: 'nope' }, 4001],
    ['no token', { type: 'auth' }, 4000],
    ['something that is not JSON', '{', 4000],
    ['a user ID in place of a token', { type: 'auth', userId: 'alice' }, 4000],
  ])('refuses %s', async (_name, frame, code) => {
    await start();
    const client = await open();
    client.send(frame);
    expect(await client.close()).toBe(code);
  });

  it('ignores a user ID in the URL', async () => {
    await start({ authTimeout: 50 });
    const client = await open(server!.port, '/?userId=alice');
    expect(await client.close()).toBe(4001);
    expect(server!.isOnline('alice')).toBe(false);
  });

  it('refuses everyone if the check fails, and reports why', async () => {
    await start({ authenticate: async () => Promise.reject(new Error('auth service down')) });
    const client = await open();
    client.send({ type: 'auth', token: 'token-alice' });
    expect(await client.close()).toBe(4001);
    expect(errors.splice(0)).toEqual([new Error('auth service down')]);
  });

  it.each([['expired', -1], ['not a number', NaN]])('refuses a token whose expiry is %s', async (_name, offset) => {
    await start({ authenticate: () => ({ userId: 'alice', expiresAt: Date.now() + offset }) });
    const client = await open();
    client.send({ type: 'auth', token: 'x' });
    expect(await client.close()).toBe(4001);
    expect(client.frames).toEqual([]); // Never signed in, not even briefly
  });

  it('closes the connection when the token expires, or on request', async () => {
    await start({ authenticate: (token) => ({ userId: token, ...(token === 'a' && { expiresAt: Date.now() + 80 }) }) });
    const [a, b] = [await open(), await open()];
    a.send({ type: 'auth', token: 'a' });
    b.send({ type: 'auth', token: 'b' });
    await a.next('ready');
    await b.next('ready');
    expect(await a.close()).toBe(4001);
    expect(b.closed).toBeUndefined();
    server!.disconnectUser('b');
    expect(await b.close()).toBe(4001);
  });
});

describe('relaying', () => {
  it('delivers a 1:1 message to its recipient only', async () => {
    await start();
    const [alice, bob, eve] = [await signIn('alice'), await signIn('bob'), await signIn('eve')];
    const sent = message('alice', { receiverId: 'bob' });
    alice.send({ type: 'message', message: sent });
    expect(await alice.next('sent')).toEqual({ type: 'sent', id: sent.id });
    expect((await bob.next('message')).message).toEqual(sent);
    expect(await eve.settled()).toEqual([]);
    expect(await alice.settled()).toEqual([]);
  });

  it('does not let anyone send as someone else', async () => {
    await start();
    const [eve, bob] = [await signIn('eve'), await signIn('bob')];
    const forged = message('alice', { receiverId: 'bob' });
    eve.send({ type: 'message', message: forged });
    expect(await eve.next('error')).toMatchObject({ code: 'forbidden', id: forged.id });
    expect(await bob.settled()).toEqual([]);
  });

  it('delivers group messages to the members, from members only', async () => {
    let members = ['alice', 'bob', 'carol'];
    await start({ getGroupMembers: async (id) => (id === 'team' ? members : undefined) });
    const [alice, bob, carol, eve] = [
      await signIn('alice'), await signIn('bob'), await signIn('carol'), await signIn('eve'),
    ];
    const group = message('alice', { groupId: 'team' }, { ciphertext: 'chatly3g.AAAA' });
    alice.send({ type: 'message', message: group });
    await alice.next('sent');
    for (const member of [bob, carol]) expect((await member.next('message')).message).toEqual(group);
    expect(await alice.settled()).toEqual([]);

    eve.send({ type: 'message', message: message('eve', { groupId: 'team' }) });
    eve.send({ type: 'message', message: message('eve', { groupId: 'no such group' }) });
    const [outsider, missing] = [await eve.next('error'), await eve.next('error')];
    expect(outsider).toMatchObject({ code: 'forbidden' });
    expect({ ...missing, id: '' }).toEqual({ ...outsider, id: '' });

    members = ['alice', 'carol'];
    bob.send({ type: 'message', message: message('bob', { groupId: 'team' }) });
    expect(await bob.next('error')).toMatchObject({ code: 'forbidden' });
    alice.send({ type: 'message', message: message('alice', { groupId: 'team' }) });
    await alice.next('sent');
    await carol.next('message');
    expect(await bob.settled()).toEqual([]);
  });

  it('refuses groups when it cannot check members, and 1:1 messages that are blocked', async () => {
    await start({ canSend: (from, to) => !(from === 'eve' && to === 'bob') });
    const [eve, bob] = [await signIn('eve'), await signIn('bob')];
    eve.send({ type: 'message', message: message('eve', { groupId: 'team' }) });
    eve.send({ type: 'message', message: message('eve', { receiverId: 'bob' }) });
    expect((await eve.next('error')).code).toBe('forbidden');
    expect((await eve.next('error')).code).toBe('forbidden');
    expect(await bob.settled()).toEqual([]);
  });

  it('keeps the order of many messages, even if checks take different times', async () => {
    await start({ canSend: async () => { await new Promise((r) => setTimeout(r, Math.random() * 4)); return true; } });
    const [alice, bob] = [await signIn('alice'), await signIn('bob')];
    const sent = Array.from({ length: 100 }, () => message('alice', { receiverId: 'bob' }));
    for (const m of sent) alice.send({ type: 'message', message: m });
    for (const m of sent) expect((await bob.next('message')).message.id).toBe(m.id);
  });

  it('answers with an error if a lookup fails, and carries on', async () => {
    let fail = true;
    await start({ getGroupMembers: async () => { if (fail) throw new Error('db password is hunter2'); return ['alice', 'bob']; } });
    const alice = await signIn('alice');
    alice.send({ type: 'message', message: message('alice', { groupId: 'team' }) });
    const error = await alice.next('error');
    expect(error.code).toBe('internal');
    expect(JSON.stringify(error)).not.toContain('hunter2');
    expect(errors.splice(0)).toHaveLength(1);
    fail = false;
    alice.send({ type: 'message', message: message('alice', { groupId: 'team' }) });
    await alice.next('sent');
  });
});

describe('invalid messages', () => {
  const valid = () => message('alice', { receiverId: 'bob' });
  it.each<[string, (m: Frame) => unknown]>([
    ['plaintext', (m) => ({ ...m, ciphertext: 'hello' })],
    ['a 2.x message', (m) => ({ ...m, ciphertext: 'AAAA', iv: 'AAAA' })],
    ['no recipient', ({ receiverId: _, ...m }) => m],
    ['two recipients', (m) => ({ ...m, groupId: 'team' })],
    ['a recipient that is not text', (m) => ({ ...m, receiverId: { $ne: '' } })],
    ['a very long ID', (m) => ({ ...m, id: 'x'.repeat(256) })],
    ['a time that is not a number', (m) => ({ ...m, timestamp: 'now' })],
    ['an unknown type', (m) => ({ ...m, type: 'admin' })],
    ['a system message to a group', ({ receiverId: _, ...m }) => ({ ...m, groupId: 'g1', type: 'system' })],
    ['media without a file', (m) => ({ ...m, type: 'media' })],
    ['a file on a text message', (m) => ({ ...m, media: {} })],
    ['a broken file', (m) => ({ ...m, type: 'media', media: { type: 'image', metadata: {} } })],
    ['nothing', () => null],
  ])('refuses %s without closing the connection', async (_name, change) => {
    await start({ getGroupMembers: async () => ['alice', 'bob'] });
    const [alice, bob] = [await signIn('alice'), await signIn('bob')];
    alice.send({ type: 'message', message: change(valid()) });
    expect((await alice.next('error')).code).toBe('invalid');
    expect(await bob.settled()).toEqual([]);
  });

  it('relays known fields only', async () => {
    await start();
    const [alice, bob] = [await signIn('alice'), await signIn('bob')];
    const media = { type: 'image', data: 'AAAA', metadata: { filename: 'encrypted', mimeType: 'x/y', size: 4 } };
    const sent = message('alice', { receiverId: 'bob' }, { type: 'media', media });
    alice.send({ type: 'message', message: {
      ...sent, plaintext: 'oops', media: { ...media, metadata: { ...media.metadata, thumbnail: 'oops' } },
    } });
    expect((await bob.next('message')).message).toEqual(sent);
  });

  it('refuses unknown and binary frames, and closes on a frame that is too large', async () => {
    await start({ maxFrameSize: 1000 });
    const alice = await signIn('alice');
    alice.send({ type: 'constructor' });
    alice.send([]);
    alice.socket.send(Buffer.from([1, 2, 3]));
    alice.send({ type: 'auth', token: 'token-bob' });
    for (let i = 0; i < 4; i++) expect((await alice.next('error')).code).toBe('invalid');
    alice.send({ type: 'ping', padding: 'x'.repeat(2000) });
    expect(await alice.close()).toBe(1009);
  });
});

describe('waiting messages', () => {
  it('are delivered in order after sign-in, again until confirmed, and then no more', async () => {
    await start();
    const alice = await signIn('alice');
    const sent = [0, 1, 2].map(() => message('alice', { receiverId: 'bob' }));
    for (const m of sent) alice.send({ type: 'message', message: m });
    for (const _ of sent) await alice.next('sent');

    const bob = await signIn('bob');
    for (const m of sent) expect((await bob.next('message')).message).toEqual(m);
    bob.send({ type: 'received', id: sent[0]!.id, senderId: 'alice' });
    await bob.settled();
    bob.socket.terminate();

    const again = await signIn('bob');
    for (const m of sent.slice(1)) {
      expect((await again.next('message')).message).toEqual(m);
      again.send({ type: 'received', id: m.id, senderId: 'alice' });
    }
    expect(await again.settled()).toEqual([]);
    expect(await (await signIn('bob')).settled()).toEqual([]);
  });

  it('cannot be removed by anyone but the recipient', async () => {
    await start();
    const [alice, eve] = [await signIn('alice'), await signIn('eve')];
    const sent = message('alice', { receiverId: 'bob' });
    alice.send({ type: 'message', message: sent });
    await alice.next('sent');
    eve.send({ type: 'received', id: sent.id, senderId: 'alice' });
    alice.send({ type: 'received', id: sent.id, senderId: 'alice' });
    await eve.settled();
    await alice.settled();
    expect((await (await signIn('bob')).next('message')).message).toEqual(sent);
  });

  it('are not duplicated when sent twice, and not mixed up between senders', async () => {
    await start();
    const [alice, eve] = [await signIn('alice'), await signIn('eve')];
    const sent = message('alice', { receiverId: 'bob' });
    for (let i = 0; i < 2; i++) {
      alice.send({ type: 'message', message: sent });
      await alice.next('sent');
    }
    eve.send({ type: 'message', message: { ...sent, senderId: 'eve' } });
    await eve.next('sent');
    const bob = await signIn('bob');
    const senders = (await bob.settled()).map((frame) => frame.message.senderId);
    expect(senders).toEqual(['alice', 'eve']);
  });

  it('are not acknowledged to the sender before they are stored', async () => {
    const queue = new InMemoryQueue();
    let store!: () => void;
    const stored = new Promise<void>((resolve) => (store = resolve));
    const add = queue.add.bind(queue);
    queue.add = async (...args) => { await stored; return add(...args); };
    await start({ queue });
    const alice = await signIn('alice');
    alice.send({ type: 'message', message: message('alice', { receiverId: 'bob' }) });
    await new Promise((resolve) => setTimeout(resolve, 50));
    expect(alice.frames).toEqual([]);
    store();
    await alice.next('sent');
  });

  it('do not lose or reorder what arrives while they are loading', async () => {
    const queue = new InMemoryQueue();
    const list = queue.list.bind(queue);
    queue.list = async (userId) => {
      const snapshot = await list(userId); // Taken first, returned late
      await new Promise((resolve) => setTimeout(resolve, 60));
      return snapshot;
    };
    await start({ queue });
    const alice = await signIn('alice');
    const sent = [0, 1, 2].map(() => message('alice', { receiverId: 'bob' }));
    alice.send({ type: 'message', message: sent[0] });
    await alice.next('sent');
    const bob = await signIn('bob');
    for (const m of sent.slice(1)) alice.send({ type: 'message', message: m });
    for (const m of sent) expect((await bob.next('message')).message.id).toBe(m.id);
    expect(await bob.settled()).toEqual([]);
  });

  it('make the client reconnect if they cannot be loaded', async () => {
    const queue = new InMemoryQueue();
    queue.list = async () => Promise.reject(new Error('disk'));
    await start({ queue });
    const bob = await open();
    bob.send({ type: 'auth', token: 'token-bob' });
    expect(await bob.close()).toBe(1011);
    expect(errors.splice(0)).toHaveLength(1);
  });

  it('are refused when the queue is full, and accepted again afterwards', async () => {
    await start({ queue: new InMemoryQueue({ maxPerUser: 1 }) });
    const alice = await signIn('alice');
    alice.send({ type: 'message', message: message('alice', { receiverId: 'bob' }) });
    await alice.next('sent');
    alice.send({ type: 'message', message: message('alice', { receiverId: 'bob' }) });
    expect((await alice.next('error')).code).toBe('queue-full');
    const bob = await signIn('bob');
    const { message: waiting } = await bob.next('message');
    bob.send({ type: 'received', id: waiting.id, senderId: 'alice' });
    await bob.settled();
    alice.send({ type: 'message', message: message('alice', { receiverId: 'bob' }) });
    await alice.next('sent');
  });
});

describe('InMemoryQueue', () => {
  it('limits the total size, counting a group message once', async () => {
    const queue = new InMemoryQueue({ maxTotalSize: 5000 });
    const large = message('alice', { groupId: 'team' }, { ciphertext: `chatly3g.${'A'.repeat(3000)}` });
    for (const user of ['a', 'b', 'c']) await queue.add(user, large);
    await expect(queue.add('d', { ...large, id: 'other' })).rejects.toThrow(QueueFullError);
    await queue.remove('a', 'alice', large.id);
    await queue.remove('b', 'alice', large.id);
    await queue.remove('b', 'alice', large.id);
    await expect(queue.add('d', { ...large, id: 'other' })).rejects.toThrow(QueueFullError);
    await queue.remove('c', 'alice', large.id);
    await queue.add('d', { ...large, id: 'other' });
    expect(await queue.list('c')).toEqual([]);
  });
});

describe('presence', () => {
  it('follows users that the viewer may see', async () => {
    await start({ canSeePresence: (viewer, user) => viewer === 'alice' && user !== 'hidden' });
    const alice = await signIn('alice');
    const hidden = await signIn('hidden');
    alice.send({ type: 'watch', userIds: ['bob', 'hidden'] });
    expect([await alice.next('presence'), await alice.next('presence')]).toEqual([
      { type: 'presence', userId: 'bob', online: false },
      { type: 'presence', userId: 'hidden', online: false }, // Looks the same as offline
    ]);
    const [bob, second] = [await signIn('bob'), await signIn('bob')];
    expect(await alice.next('presence')).toEqual({ type: 'presence', userId: 'bob', online: true });
    second.socket.close();
    await second.close();
    expect(await alice.settled()).toEqual([]); // Still online on the first connection
    bob.socket.close();
    expect(await alice.next('presence')).toEqual({ type: 'presence', userId: 'bob', online: false });
    hidden.socket.close();
    await hidden.close();

    alice.send({ type: 'watch', userIds: [] });
    await alice.settled();
    await signIn('bob');
    expect(await alice.settled()).toEqual([]);
  });

  it('is hidden by default', async () => {
    await start();
    const [alice] = [await signIn('alice'), await signIn('bob')];
    alice.send({ type: 'watch', userIds: ['bob'] });
    expect((await alice.next('presence')).online).toBe(false);
  });
});

describe('running the server', () => {
  it('drops connections that stop answering', async () => {
    await start({ heartbeatInterval: 40 });
    const [alive, dead] = [await signIn('alice'), await signIn('bob')];
    dead.socket.pause(); // No longer reads, so it does not answer pings
    await new Promise((resolve) => setTimeout(resolve, 200));
    expect(server!.isOnline('bob')).toBe(false);
    expect(server!.isOnline('alice')).toBe(true);
    expect(alive.closed).toBeUndefined();
    dead.socket.resume();
  });

  it('attaches to an HTTP server on one path', async () => {
    const http = createServer((_req, res) => res.end('app'));
    await new Promise<void>((resolve) => http.listen(0, '127.0.0.1', resolve));
    const { port } = http.address() as AddressInfo;
    await start({ port: undefined, host: undefined, server: http, path: '/ws' } as never);
    await expect(open(port, '/other')).rejects.toThrow();
    const client = await open(port, '/ws');
    client.send({ type: 'auth', token: 'token-alice' });
    await client.next('ready');
    client.socket.terminate();
    await new Promise((resolve) => http.close(resolve));
  });

  it('rejects a port that is in use, and missing options', async () => {
    await start();
    const authenticate = () => undefined;
    await expect(ChatServer.start({ port: server!.port, host: '127.0.0.1', authenticate })).rejects.toThrow(/EADDRINUSE/);
    await expect(ChatServer.start({ authenticate })).rejects.toThrow(TypeError);
    await expect(ChatServer.start({ port: 0 } as never)).rejects.toThrow(TypeError);
  });
});

test('the default error log does not contain the text of errors', async () => {
  const log = jest.spyOn(console, 'error').mockImplementation(() => {});
  try {
    const own = await ChatServer.start({
      port: 0,
      host: '127.0.0.1',
      authenticate: (token) => {
        throw Object.assign(new TypeError(`cannot read ${token}`), { code: 'EBAD' });
      },
    });
    const client = new Client(new Socket(`ws://127.0.0.1:${own.port}`));
    await new Promise((resolve) => client.socket.once('open', resolve));
    client.send({ type: 'auth', token: 'secret-token' });
    await client.close();
    await own.close();

    const output = log.mock.calls.flat().join('\n');
    expect(output).toContain('TypeError (EBAD)');
    expect(output).toContain('server.test.ts');
    expect(output).not.toContain('secret-token');
  } finally {
    log.mockRestore();
  }
});
