import { ChatServer } from '../../src/server/index.js';
import type { ChatServerOptions } from '../../src/server/index.js';
import { AuthError, ConfigError, ConnectionState, EVENTS, InMemoryMessageStore, WebSocketClient } from '../../src/index.js';
import type { Message } from '../../src/index.js';
import { newServer, newUser } from '../helpers/devices.js';

/** The real SDK and client against the real server. */

let server: ChatServer;
const transports: WebSocketClient[] = [];

async function start(options: Partial<ChatServerOptions> = {}) {
  server = await ChatServer.start({
    port: 0,
    host: '127.0.0.1',
    authenticate: (token) => (token.startsWith('token-') ? { userId: token.slice(6) } : undefined),
    ...options,
  } as ChatServerOptions);
  return server.port;
}

function client(port: number, options = {}) {
  const transport = new WebSocketClient(`ws://127.0.0.1:${port}`, {
    getToken: (userId) => `token-${userId}`,
    ...options,
  });
  transports.push(transport);
  return transport;
}

/** A user on their own device, with their own message store. */
async function user(shared: ReturnType<typeof newServer>, name: string, port: number, options = {}) {
  const transport = client(port, options);
  const messageStore = new InMemoryMessageStore();
  const device = await newUser(shared, name, { transport, messageStore });
  const received: Message[] = [];
  const waiting: Array<() => void> = [];
  device.sdk.on(EVENTS.MESSAGE_RECEIVED, (message: Message) => {
    received.push(message);
    waiting.splice(0).forEach((resolve) => resolve());
  });
  let read = 0;
  const next = async () => {
    while (received.length <= read) await new Promise<void>((resolve) => waiting.push(resolve));
    return device.sdk.decryptMessage(received[read++]!, device.profile);
  };
  return { ...device, transport, messageStore, received, next };
}

const until = async (check: () => boolean) => {
  while (!check()) await new Promise((resolve) => setTimeout(resolve, 5));
};

afterEach(async () => {
  jest.restoreAllMocks();
  for (const transport of transports.splice(0)) await transport.disconnect();
  await server.close();
});

const mine = (message: Partial<Message> = {}): Message => ({
  id: 'm1', senderId: 'alice', receiverId: 'bob', ciphertext: 'chatly3.0.AAAA', iv: '', timestamp: 1, type: 'text', ...message,
});

describe('chatting through the server', () => {
  it('delivers encrypted 1:1 and group messages between separate devices', async () => {
    const shared = newServer();
    const port = await start({
      getGroupMembers: async (id) => (await shared.groupStore.findById(id))?.members.map((m) => m.id),
    });
    const [alice, bob, carol] = [
      await user(shared, 'alice', port), await user(shared, 'bob', port), await user(shared, 'carol', port),
    ];
    const direct = await alice.sdk.startSession(alice.profile, bob.profile);
    await alice.sdk.sendMessage(direct, 'hi bob');
    expect(await bob.next()).toBe('hi bob');
    await bob.sdk.sendMessage(await bob.sdk.startSession(bob.profile, alice.profile), 'hi alice');
    expect(await alice.next()).toBe('hi alice');

    const group = await alice.sdk.createGroup('Team', [alice.profile, bob.profile, carol.profile]);
    for (const text of ['one', 'two']) await alice.sdk.sendMessage(group, text);
    for (const member of [bob, carol]) {
      expect(await member.next()).toBe('one');
      expect(await member.next()).toBe('two');
    }
    await alice.sdk.removeGroupMember(group.group.id, bob.profile.id);
    await alice.sdk.sendMessage(group, 'three');
    expect(await carol.next()).toBe('three');
    expect(bob.received).toHaveLength(3);
  });

  it('delivers messages that were sent while the recipient was offline, once', async () => {
    const shared = newServer();
    const port = await start();
    const [alice, bob] = [await user(shared, 'alice', port), await user(shared, 'bob', port)];
    await bob.sdk.disconnect();
    const session = await alice.sdk.startSession(alice.profile, bob.profile);
    for (const text of ['1', '2', '3']) await alice.sdk.sendMessage(session, text);
    await bob.sdk.reconnect();
    for (const text of ['1', '2', '3']) expect(await bob.next()).toBe(text);
    await new Promise((resolve) => setTimeout(resolve, 50));
    await bob.sdk.reconnect();
    await new Promise((resolve) => setTimeout(resolve, 50));
    expect(bob.received).toHaveLength(3);
  });

  it('delivers a message again if the recipient could not store it', async () => {
    const shared = newServer();
    const port = await start();
    const [alice, bob] = [await user(shared, 'alice', port), await user(shared, 'bob', port)];
    jest.spyOn(bob.messageStore, 'create').mockRejectedValueOnce(new Error('disk full'));
    await alice.sdk.sendMessage(await alice.sdk.startSession(alice.profile, bob.profile), 'important');
    await until(() => bob.received.length === 1);
    expect(await bob.messageStore.listByUser(bob.profile.id)).toHaveLength(0);
    await bob.sdk.reconnect();
    await until(() => bob.received.length === 2);
    expect(await bob.messageStore.listByUser(bob.profile.id)).toHaveLength(1);
  });

  it('stores a message once when both sides use the same database', async () => {
    const shared = newServer();
    const port = await start();
    const [alice, bob] = [
      await newUser(shared, 'alice', { transport: client(port) }),
      await newUser(shared, 'bob', { transport: client(port) }),
    ];
    const received = new Promise((resolve) => bob.sdk.once(EVENTS.MESSAGE_RECEIVED, resolve));
    await alice.sdk.sendMessage(await alice.sdk.startSession(alice.profile, bob.profile), 'hi');
    await received;
    expect(await shared.messageStore.listByUser(bob.profile.id)).toHaveLength(1);
  });

  it('queues messages while offline and sends them after reconnecting', async () => {
    const shared = newServer();
    const port = await start();
    const [alice, bob] = [await user(shared, 'alice', port), await user(shared, 'bob', port)];
    await alice.sdk.disconnect();
    await alice.sdk.sendMessage(await alice.sdk.startSession(alice.profile, bob.profile), 'from the tunnel');
    expect(alice.sdk.getQueueStatus().size).toBe(1);
    await alice.sdk.reconnect();
    expect(await bob.next()).toBe('from the tunnel');
  });
});

describe('receipts through the server', () => {
  it('reach a sender who was offline', async () => {
    const shared = newServer();
    const port = await start();
    const [alice, bob] = [await user(shared, 'alice', port), await user(shared, 'bob', port)];
    const events: [string, string][] = [];
    for (const event of [EVENTS.MESSAGE_DELIVERED, EVENTS.MESSAGE_READ]) {
      alice.sdk.on(event, ({ messageId }) => events.push([event, messageId]));
    }
    const { id } = await alice.sdk.sendMessage(await alice.sdk.startSession(alice.profile, bob.profile), 'hi');
    await alice.sdk.disconnect();
    expect(await bob.next()).toBe('hi');
    bob.sdk.markAsRead(bob.received[0]!);
    await until(() => bob.sdk.getQueueStatus().size === 0 && events.length === 0);
    await new Promise((resolve) => setTimeout(resolve, 400));
    await alice.sdk.reconnect();
    await until(() => events.length === 2);
    expect(events).toEqual([['message:delivered', id], ['message:read', id]]);
    expect(alice.received).toEqual([]);
  });
});

describe('WebSocketClient', () => {
  it('needs getToken, and never puts the user or token in the URL', async () => {
    expect(() => new WebSocketClient('ws://localhost', {} as never)).toThrow(ConfigError);
    const urls: string[] = [];
    const Original = globalThis.WebSocket;
    jest.spyOn(globalThis, 'WebSocket').mockImplementation(((url: string) => {
      urls.push(url);
      return new Original(url);
    }) as never);
    const port = await start();
    await client(port).connect('alice');
    expect(urls).toEqual([`ws://127.0.0.1:${port}`]);
  });

  it('is connected only after the server accepted the token', async () => {
    let accept!: () => void;
    const accepted = new Promise<void>((resolve) => (accept = resolve));
    const transport = client(await start({ authenticate: async () => { await accepted; return { userId: 'alice' }; } }));
    const connecting = transport.connect('alice');
    await new Promise((resolve) => setTimeout(resolve, 50));
    expect(transport.isConnected()).toBe(false);
    await expect(transport.send(mine())).rejects.toThrow(/not connected/);
    accept();
    await connecting;
    expect(transport.isConnected()).toBe(true);
  });

  it.each([
    ['is refused', () => 'nope'],
    ["is another user's", () => 'token-mallory'],
  ])('gives up if the token %s', async (_name, getToken) => {
    const transport = client(await start(), { getToken });
    await expect(transport.connect('alice')).rejects.toThrow(AuthError);
    expect(transport.getConnectionState()).toBe(ConnectionState.FAILED);
  });

  it('asks for a new token and reconnects when the old one expires', async () => {
    let tokens = 0;
    const port = await start({
      authenticate: (token) => ({ userId: 'alice', ...(token === '1' && { expiresAt: Date.now() + 60 }) }),
    });
    const transport = client(port, { getToken: async () => String(++tokens) });
    const states: ConnectionState[] = [];
    transport.onConnectionStateChange((state) => states.push(state));
    await transport.connect('alice');
    await until(() => states.filter((state) => state === ConnectionState.CONNECTED).length === 2);
    expect(tokens).toBe(2);
    expect(states).toContain(ConnectionState.RECONNECTING);
  });

  it('keeps trying to connect, however long it takes', async () => {
    const original = setTimeout;
    const delays: number[] = [];
    jest.spyOn(globalThis, 'setTimeout').mockImplementation(((run: () => void, delay: number) => {
      delays.push(delay);
      return original(run, Math.min(delay, 2));
    }) as never);
    let online = false;
    const transport = client(await start(), {
      getToken: () => {
        if (!online) throw new Error('no signal');
        return 'token-alice';
      },
    });
    await transport.connect('alice').catch(() => {});
    await until(() => delays.filter((delay) => delay >= 30_000).length > 10);
    expect(Math.max(...delays)).toBeLessThanOrEqual(31_000);
    expect(transport.getConnectionState()).not.toBe(ConnectionState.FAILED);
    online = true;
    jest.restoreAllMocks();
    await until(() => transport.isConnected());
  });

  it('still reconnects by itself after a manual reconnect', async () => {
    const transport = client(await start());
    await transport.connect('alice');
    await transport.reconnect();
    const states: ConnectionState[] = [];
    transport.onConnectionStateChange((state) => states.push(state));
    (server as unknown as { connections: Set<{ socket: { terminate(): void } }> }).connections.forEach((c) => c.socket.terminate());
    await until(() => states.includes(ConnectionState.CONNECTED));
  });

  it('rejects a message that the server refuses', async () => {
    const transport = client(await start({ canSend: () => false }));
    await transport.connect('alice');
    await expect(transport.send(mine())).rejects.toMatchObject({ retryable: false, details: { code: 'forbidden' } });
    await expect(transport.send(mine({ ciphertext: 'plain' }))).rejects.toMatchObject({ details: { code: 'invalid' } });
  });

  it('rejects a message if the connection drops or the server does not answer', async () => {
    const port = await start({ canSend: () => new Promise(() => {}) });
    const transport = client(port, { timeout: 100 });
    await transport.connect('alice');
    const [one, again] = [transport.send(mine()), transport.send(mine())];
    await expect(one).rejects.toThrow(/did not confirm/);
    await expect(again).rejects.toThrow(/did not confirm/);
    const other = client(port);
    await other.connect('alice');
    const sending = other.send(mine());
    await other.disconnect();
    await expect(sending).rejects.toThrow(/connection closed/);
  });

  it('notices a server that stops answering', async () => {
    const transport = client(await start(), { heartbeatInterval: 40, timeout: 200 });
    await transport.connect('alice');
    const states: ConnectionState[] = [];
    transport.onConnectionStateChange((state) => states.push(state));
    (server as unknown as { connections: Set<{ socket: { pause(): void } }> }).connections.forEach((c) => c.socket.pause());
    await until(() => states.includes(ConnectionState.RECONNECTING));
  });

  it('times out if the server never answers, and can be cancelled', async () => {
    const port = await start({ authenticate: () => new Promise(() => {}), authTimeout: 60_000 });
    await expect(client(port, { timeout: 50 }).connect('alice')).rejects.toThrow(/timeout/);
    const transport = client(port);
    const connecting = transport.connect('alice');
    await new Promise((resolve) => setTimeout(resolve, 30));
    await transport.disconnect();
    await expect(connecting).rejects.toThrow();
    expect(transport.getConnectionState()).toBe(ConnectionState.DISCONNECTED);
  });

  it('switches users without mixing their messages', async () => {
    const port = await start();
    const transport = client(port);
    const received: string[] = [];
    transport.onMessage((message) => void received.push(message.receiverId!));
    await transport.connect('bob');
    await transport.connect('carol');
    const alice = client(port);
    await alice.connect('alice');
    await alice.send(mine({ id: '1', receiverId: 'bob' }));
    await alice.send(mine({ id: '2', receiverId: 'carol' }));
    await until(() => received.length > 0);
    expect(received).toEqual(['carol']);
  });

  it('follows presence, also after reconnecting', async () => {
    const port = await start({ canSeePresence: () => true });
    const [alice, bob] = [client(port), client(port)];
    const seen: Array<[string, boolean]> = [];
    await alice.connect('alice');
    alice.watchPresence(['bob'], (userId, online) => seen.push([userId, online]));
    await until(() => seen.length === 1);
    await bob.connect('bob');
    await until(() => seen.length === 2);
    await alice.reconnect();
    await until(() => seen.length === 3);
    expect(seen).toEqual([['bob', false], ['bob', true], ['bob', true]]);
  });
});
