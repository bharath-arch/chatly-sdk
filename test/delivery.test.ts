import {
  ChatSDK, ConnectionState, EVENTS, NetworkError, TransportError,
} from '../src/index.js';
import type { ChatSDKConfig, Message, MessageHandler, MessageReceipt, TransportAdapter } from '../src/index.js';
import { Outbox } from '../src/chat/outbox.js';
import { InMemoryKeyStore, InMemoryMessageStore } from '../src/index.js';
import { memoryStorage, newDevice, newServer, newUser } from './helpers/devices.js';

const pause = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));
async function until(condition: () => boolean, timeout = 4000) {
  const end = Date.now() + timeout;
  while (!condition()) {
    if (Date.now() > end) throw new Error('timed out');
    await pause(5);
  }
}

/** Connects devices directly, and lets a test decide what goes wrong. */
class Hub {
  readonly devices = new Map<string, HubTransport>();
  /** Everything that arrived, in order */
  readonly arrived: Message[] = [];
  /** Return an error to refuse a message */
  refuse: (message: Message) => Error | undefined = () => undefined;
  readonly waiting: Message[] = [];

  async accept(from: string | undefined, message: Message) {
    const error = message.senderId === from ? this.refuse(message) : new TransportError('Not you', false);
    if (error) throw error;
    this.arrived.push(message);
    this.waiting.push(message);
    void this.deliver();
  }
  async deliver() {
    for (const message of this.waiting.splice(0)) {
      const { senderId, receiverId } = message;
      const targets = receiverId ? [receiverId] : [...this.devices.keys()].filter((id) => id !== senderId);
      for (const id of targets) await this.devices.get(id)?.handler?.(structuredClone(message));
    }
  }
  texts() {
    return this.arrived.filter(({ type }) => type !== 'system');
  }
}

class HubTransport implements TransportAdapter {
  handler: MessageHandler | undefined;
  private changed: ((state: ConnectionState) => void) | undefined;
  private state = ConnectionState.DISCONNECTED;
  private userId: string | undefined;
  constructor(private readonly hub: Hub) {}
  async connect(userId: string) {
    this.userId = userId;
    this.hub.devices.set(userId, this);
    this.set(ConnectionState.CONNECTED);
  }
  async disconnect() {
    this.set(ConnectionState.DISCONNECTED);
  }
  async reconnect() {
    this.set(ConnectionState.CONNECTED);
  }
  set(state: ConnectionState) {
    this.state = state;
    this.changed?.(state);
  }
  async send(message: Message) {
    if (!this.isConnected()) throw new NetworkError('offline');
    await pause(1);
    await this.hub.accept(this.userId, message);
  }
  onMessage(handler: MessageHandler) {
    this.handler = handler;
  }
  onConnectionStateChange(handler: (state: ConnectionState) => void) {
    this.changed = handler;
  }
  getConnectionState() {
    return this.state;
  }
  isConnected() {
    return this.state === ConnectionState.CONNECTED;
  }
}

const running: ChatSDK[] = [];
afterEach(async () => {
  for (const sdk of running.splice(0)) await sdk.disconnect();
});

async function user(hub: Hub, shared: ReturnType<typeof newServer>, name: string, options: Partial<ChatSDKConfig> = {}) {
  const transport = new HubTransport(hub);
  const messageStore = options.messageStore ?? new InMemoryMessageStore();
  const device = await newUser(shared, name, { transport, ...options, messageStore });
  const seen = { received: [] as Message[], texts: [] as string[], delivered: [] as MessageReceipt[], read: [] as MessageReceipt[], failed: [] as [string, boolean][] };
  const listen = (sdk: ChatSDK, decrypt = true) => {
    running.push(sdk);
    sdk.on(EVENTS.MESSAGE_RECEIVED, (message) => {
      seen.received.push(message);
      if (decrypt) void sdk.decryptMessage(message, device.profile).then((text) => seen.texts.push(text), () => {});
    });
    sdk.on(EVENTS.MESSAGE_DELIVERED, (receipt) => seen.delivered.push(receipt));
    sdk.on(EVENTS.MESSAGE_READ, (receipt) => seen.read.push(receipt));
    sdk.on(EVENTS.MESSAGE_FAILED, (message, _error, { willRetry }) => seen.failed.push([message.id, willRetry]));
  };
  listen(device.sdk);
  return { ...device, ...seen, transport, messageStore, listen };
}

async function pair(aliceOptions: Partial<ChatSDKConfig> = {}, bobOptions: Partial<ChatSDKConfig> = {}) {
  const [hub, shared] = [new Hub(), newServer()];
  const alice = await user(hub, shared, 'alice', aliceOptions);
  const bob = await user(hub, shared, 'bob', bobOptions);
  const session = await alice.sdk.startSession(alice.profile, bob.profile);
  const back = await bob.sdk.startSession(bob.profile, alice.profile);
  return { hub, shared, alice, bob, session, back };
}

describe('sending', () => {
  it('keeps the order when an earlier message has to wait', async () => {
    const { hub, alice, bob, session } = await pair();
    hub.refuse = () => new NetworkError('busy');
    const first = await alice.sdk.sendMessage(session, '1');
    hub.refuse = () => undefined;
    await alice.sdk.sendMessage(session, '2'); // Does not overtake, although it could be sent
    expect(hub.texts()).toEqual([]);
    expect(alice.failed).toEqual([[first.id, true]]);
    expect(alice.sdk.getQueueStatus()).toEqual({ size: 2, pending: 1, retryable: 1 });
    await alice.sdk.reconnect();
    await until(() => bob.texts.length === 2);
    expect(bob.texts).toEqual(['1', '2']);
  });

  it('keeps the order of calls that do not wait for each other', async () => {
    const messageStore = new InMemoryMessageStore();
    const create = messageStore.create.bind(messageStore);
    let delay = 20;
    messageStore.create = async (message) => (await pause((delay -= 4)), create(message));
    const { hub, alice, session } = await pair({ messageStore });
    const sent = await Promise.all(['1', '2', '3', '4'].map((text) => alice.sdk.sendMessage(session, text)));
    expect(hub.texts().map(({ id }) => id)).toEqual(sent.map(({ id }) => id));
    const times = sent.map(({ timestamp }) => timestamp);
    expect([...new Set(times)].sort((a, b) => a - b)).toEqual(times); // Sorting by time agrees
  });

  it('tries again by itself while connected', async () => {
    const { hub, alice, bob, session } = await pair();
    hub.refuse = () => new NetworkError('busy');
    await alice.sdk.sendMessage(session, 'hi');
    hub.refuse = () => undefined;
    await until(() => bob.texts.length === 1);
    expect(alice.sdk.getQueueStatus().size).toBe(0);
  });

  it('never gives up on a temporary failure', async () => {
    const { hub, alice, bob, session } = await pair();
    hub.refuse = () => new Error('unknown');
    await alice.sdk.sendMessage(session, 'hi');
    for (let i = 0; i < 6; i++) {
      await alice.sdk.reconnect();
      await pause(10);
    }
    expect(alice.failed.length).toBeGreaterThan(5);
    hub.refuse = () => undefined;
    await alice.sdk.reconnect();
    await until(() => bob.texts.length === 1);
  });

  it('gives up when refused for good, and goes on with the next one', async () => {
    const { hub, alice, bob, session } = await pair();
    await alice.sdk.disconnect();
    const bad = await alice.sdk.sendMessage(session, 'refused');
    await alice.sdk.sendMessage(session, 'fine');
    hub.refuse = ({ id }) => (id === bad.id ? new TransportError('forbidden', false) : undefined);
    await alice.sdk.reconnect();
    await until(() => bob.texts.length === 1);
    expect(bob.texts).toEqual(['fine']);
    expect(alice.failed).toEqual([[bad.id, false]]);
    expect(alice.sdk.getQueueStatus().size).toBe(0);
  });

  it('does not let one conversation hold up another', async () => {
    const { hub, shared, alice, bob, session } = await pair();
    const carol = await user(hub, shared, 'carol');
    hub.refuse = ({ receiverId }) => (receiverId === bob.profile.id ? new NetworkError('full') : undefined);
    await alice.sdk.sendMessage(session, 'stuck');
    await alice.sdk.sendMessage(await alice.sdk.startSession(alice.profile, carol.profile), 'hi carol');
    await until(() => carol.texts.length === 1);
  });

  it('does not let a slow upload hold up text', async () => {
    const { provider } = memoryStorage();
    let finish!: () => void;
    const uploaded = new Promise<void>((resolve) => (finish = resolve));
    const upload = provider.upload;
    provider.upload = async (...args) => (await uploaded, upload(...args));
    const { hub, alice, session } = await pair({ storageProvider: provider });
    const media = { type: 'image' as any, data: 'AAAA', metadata: { filename: 'a.png', mimeType: 'image/png', size: 3 } };
    const file = alice.sdk.sendMediaMessage(session, 'photo', media);
    const text = await alice.sdk.sendMessage(session, 'meanwhile');
    finish();
    expect(hub.texts().map(({ id }) => id)).toEqual([text.id]);
    const { id } = await file;
    expect(hub.texts().map((message) => message.id)).toEqual([text.id, id]);
  });

  it('survives a restart, with the same ID and content', async () => {
    const { hub, alice, bob, session } = await pair();
    await alice.sdk.disconnect();
    const sent = [await alice.sdk.sendMessage(session, '1'), await alice.sdk.sendMessage(session, '2')];

    const restarted = alice.restart();
    alice.listen(restarted);
    await restarted.setCurrentUser(alice.profile);
    await until(() => bob.texts.length === 2);
    expect(bob.texts).toEqual(['1', '2']);
    expect(hub.texts()).toEqual(sent);

    const again = alice.restart();
    await again.setCurrentUser(alice.profile);
    await pause(20);
    expect(hub.texts()).toHaveLength(2);
    expect(again.getQueueStatus().size).toBe(0);
  });

  it('is only done as the user who wrote the message', async () => {
    const [hub, shared] = [new Hub(), newServer()];
    const alice = await user(hub, shared, 'alice');
    const bob = await user(hub, shared, 'bob');
    // Alice and Carol share a device
    const carol = await alice.sdk.createUser('carol');
    const session = await alice.sdk.startSession(alice.profile, bob.profile);
    hub.refuse = () => new NetworkError('busy');
    await alice.sdk.sendMessage(session, 'from alice');
    hub.refuse = () => undefined;

    const connect = alice.transport.connect.bind(alice.transport);
    alice.transport.connect = async (id) => (await pause(30), connect(id));
    const switching = alice.sdk.setCurrentUser(carol);
    await until(() => alice.sdk.getCurrentUser()?.id === carol.id);
    const fromCarol = alice.sdk.sendMessage(await alice.sdk.startSession(carol, bob.profile), 'from carol');
    await Promise.all([switching, fromCarol]);
    await until(() => bob.texts.length === 1);
    expect(bob.texts).toEqual(['from carol']);
    expect(alice.failed.every(([, willRetry]) => willRetry)).toBe(true);
    await alice.sdk.setCurrentUser(alice.profile);
    await until(() => bob.texts.length === 2);
    expect(bob.texts[1]).toBe('from alice');
  });

  it('fails when a message cannot be saved, without sending it', async () => {
    const { hub, alice, session } = await pair();
    const save = alice.keyStore.saveSecret.bind(alice.keyStore);
    alice.keyStore.saveSecret = async (id, name, secret) => {
      if (name === 'outbox') throw new Error('disk full');
      return save(id, name, secret);
    };
    await expect(alice.sdk.sendMessage(session, 'hi')).rejects.toThrow('disk full');
    expect(hub.texts()).toEqual([]);
    expect(alice.sdk.getQueueStatus().size).toBe(0);
  });

  it('refuses new messages when too many wait, instead of dropping old ones', async () => {
    const outbox = await Outbox.open(new InMemoryKeyStore(), 'u1', {
      isConnected: () => false, send: async () => {}, onSent: () => {}, onFailed: () => {},
    });
    const message = { senderId: 'u1', receiverId: 'u2', ciphertext: 'x', iv: '', timestamp: 1, type: 'text' as const };
    for (let i = 0; i < 1000; i++) {
      outbox.assertNotFull();
      await outbox.add({ ...message, id: `m${i}` }).tried;
    }
    expect(() => outbox.assertNotFull()).toThrow('Too many unsent messages');
    expect(outbox.size).toBe(1000);
  });
});

describe('receiving', () => {
  it('reports a message once, however often it is sent', async () => {
    const { hub, alice, bob, session } = await pair();
    let answered = false;
    alice.transport.send = async (message) => {
      await hub.accept(message.senderId, message); // It arrives, but the answer is lost
      if (!answered && message.type === 'text') throw new NetworkError('no answer');
    };
    await alice.sdk.sendMessage(session, 'hi');
    answered = true;
    await alice.sdk.reconnect();
    await until(() => hub.texts().length === 2);
    await pause(20);
    expect(bob.received).toHaveLength(1);
    expect(await bob.messageStore.listByUser(bob.profile.id)).toHaveLength(1);
  });

  it('gives a reply a later time than the message, even if the clock is behind', async () => {
    const { alice, bob, session, back } = await pair();
    const question = await alice.sdk.sendMessage(session, '?');
    await until(() => bob.texts.length === 1);
    const now = Date.now();
    const clock = jest.spyOn(Date, 'now').mockImplementation(() => now - 60_000);
    try {
      expect((await bob.sdk.sendMessage(back, '!')).timestamp).toBe(question.timestamp + 1);
    } finally {
      clock.mockRestore();
    }
  });

  it('does not follow a clock that is far ahead', async () => {
    const { alice, bob, session, back } = await pair();
    const now = Date.now();
    await alice.sdk.disconnect();
    const clock = jest.spyOn(Date, 'now').mockImplementation(() => now + 24 * 60 * 60_000);
    await alice.sdk.sendMessage(session, 'from tomorrow');
    clock.mockRestore();
    await alice.sdk.reconnect(); // Arrives while Bob's clock is right
    await until(() => bob.texts.length === 1);
    expect((await bob.sdk.sendMessage(back, 'hi')).timestamp).toBeLessThan(now + 60_000);
  });
});

describe('receipts', () => {
  it('say separately when a message was delivered and read', async () => {
    const { hub, alice, bob, session } = await pair();
    const sent = [await alice.sdk.sendMessage(session, '1'), await alice.sdk.sendMessage(session, '2')];
    await until(() => alice.delivered.length === 2);
    expect(alice.delivered).toEqual(sent.map(({ id }) => (
      { messageId: id, userId: bob.profile.id, timestamp: expect.any(Number) }
    )));
    expect(alice.read).toEqual([]);

    bob.sdk.markAsRead(bob.received);
    await until(() => alice.read.length === 2);
    expect(alice.read.map(({ messageId }) => messageId)).toEqual(sent.map(({ id }) => id));

    // Reading history again does not confirm it again
    await bob.sdk.decryptMessage(bob.received[0]!, bob.profile);
    await pause(300);
    const receipts = hub.arrived.filter(({ type }) => type === 'system');
    expect(receipts).toHaveLength(2); // One for both deliveries, one for both reads
    expect(JSON.stringify(receipts)).not.toMatch(new RegExp(`${sent[0]!.id}|delivered|read`));
    expect(alice.received).toEqual([]);
    expect(await alice.messageStore.listByUser(alice.profile.id)).toHaveLength(2);
  });

  it('come from every group member', async () => {
    const [hub, shared] = [new Hub(), newServer()];
    const [alice, bob, carol] = [
      await user(hub, shared, 'alice'), await user(hub, shared, 'bob'), await user(hub, shared, 'carol'),
    ];
    const group = await alice.sdk.createGroup('team', [alice, bob, carol].map((u) => u.profile));
    const { id } = await alice.sdk.sendMessage(group, 'hi');
    await until(() => alice.delivered.length === 2);
    expect(alice.delivered.map(({ userId }) => userId).sort()).toEqual([bob.profile.id, carol.profile.id].sort());
    bob.sdk.markAsRead(bob.received[0]!);
    await until(() => alice.read.length === 1);
    expect(alice.read[0]).toMatchObject({ messageId: id, userId: bob.profile.id });

    // About someone else's message, although all of them are members
    const fromCarol = await carol.sdk.sendMessage(await carol.sdk.loadGroup(group.group.id), 'hey');
    await until(() => bob.texts.length === 2);
    bob.sdk.markAsRead({ ...fromCarol, senderId: alice.profile.id });
    await pause(400);
    expect(alice.read).toHaveLength(1);
  });

  it('are not sent before a message could be decrypted, or when turned off', async () => {
    const off = await pair({}, { deliveryReceipts: false });
    await off.alice.sdk.sendMessage(off.session, 'hi');
    await until(() => off.bob.texts.length === 1);

    const { alice, bob, session } = await pair();
    bob.sdk.removeAllListeners(EVENTS.MESSAGE_RECEIVED);
    const message = await alice.sdk.sendMessage(session, 'hi');
    await pause(300);
    expect(alice.delivered).toEqual([]);
    expect(off.alice.delivered).toEqual([]);
    await bob.sdk.decryptMessage(message, bob.profile);
    await until(() => alice.delivered.length === 1);
  });

  it('count only from people who received the message', async () => {
    const { hub, shared, alice, bob, session, back } = await pair();
    const mallory = await user(hub, shared, 'mallory');
    const { id } = await alice.sdk.sendMessage(session, 'for bob');
    const fromBob = await bob.sdk.sendMessage(back, 'for alice');
    await until(() => alice.delivered.length === 1);
    mallory.sdk.markAsRead({ ...fromBob, id, senderId: alice.profile.id }); // Not hers
    bob.sdk.markAsRead({ ...fromBob, senderId: alice.profile.id }); // His own message
    bob.sdk.markAsRead({ ...fromBob, id: 'unknown', senderId: alice.profile.id });
    await until(() => hub.arrived.filter(({ type }) => type === 'system').length >= 4);
    await pause(20);
    expect(alice.read).toEqual([]);
  });

  it('are kept until the sender is reachable, and tried again if a store fails', async () => {
    const { hub, alice, bob, session } = await pair();
    await alice.sdk.sendMessage(session, 'hi');
    await until(() => bob.texts.length === 1);
    await bob.sdk.disconnect(); // Before the receipt was sent
    expect(bob.sdk.getQueueStatus().size).toBe(1);
    const answers: unknown[] = [];
    const { handler } = alice.transport;
    alice.transport.handler = async (message) => {
      const answer = await handler!(message);
      answers.push(answer);
      if (answer === false) hub.waiting.push(message);
    };
    jest.spyOn(alice.messageStore, 'findById').mockRejectedValueOnce(new Error('busy'));
    await bob.sdk.reconnect();
    await until(() => answers.length === 1);
    expect(alice.delivered).toEqual([]);
    await hub.deliver();
    expect(answers).toEqual([false, true]);
    expect(alice.delivered).toHaveLength(1);
  });

  it('that are damaged or forged are dropped', async () => {
    const { alice, bob, session } = await pair();
    const { id } = await alice.sdk.sendMessage(session, 'hi');
    const base = { id: 'r1', senderId: bob.profile.id, receiverId: alice.profile.id, iv: '', timestamp: 1, type: 'system' as const };
    for (const ciphertext of ['', 'nonsense', 'chatly3.1.AAAA', JSON.stringify({ status: 'read', messageIds: [id] })]) {
      expect(await alice.transport.handler!({ ...base, ciphertext })).toBe(true);
    }
    expect(alice.read).toEqual([]);
    expect(alice.received).toEqual([]);
  });
});

test('a device without a transport works as before', async () => {
  const server = newServer();
  const { sdk, profile } = await newUser(server, 'alice');
  const other = await newUser(server, 'bob');
  const message = await sdk.sendMessage(await sdk.startSession(profile, other.profile), 'hi');
  expect(await other.sdk.decryptMessage(message, other.profile)).toBe('hi');
  other.sdk.markAsRead(message);
  expect(sdk.getQueueStatus()).toEqual({ size: 0, pending: 0, retryable: 0 });
  expect(() => newDevice(server).sdk.markAsRead(message)).toThrow('No current user');
});
