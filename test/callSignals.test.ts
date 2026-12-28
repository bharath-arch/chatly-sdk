import { jest } from '@jest/globals';
import { parseCallSignal } from '../src/calls/signals.js';
import type { CallSignal } from '../src/calls/signals.js';
import { OlmMessenger } from '../src/crypto/olmMessenger.js';
import {
  ChatSDK, ConnectionState, EncryptionError, EVENTS, IdentityChangedError, InMemoryMessageStore, NetworkError, ValidationError,
} from '../src/index.js';
import type { Message, MessageHandler, TransportAdapter } from '../src/index.js';
import { newServer, newUser, reinstall } from './helpers/devices.js';

/** Delivers at once, and lets a test decide what is refused. */
class Network {
  readonly handlers = new Map<string, MessageHandler>();
  readonly sent: Message[] = [];
  readonly results: unknown[] = [];
  refuse: (message: Message) => boolean = () => false;

  transport(): TransportAdapter & { online: boolean } {
    let handler: MessageHandler;
    let changed: ((state: ConnectionState) => void) | undefined;
    const change = (online: boolean) => {
      transport.online = online;
      changed?.(transport.getConnectionState());
    };
    const transport: ReturnType<Network['transport']> = {
      online: false,
      connect: async (userId) => {
        this.handlers.set(userId, handler);
        change(true);
      },
      disconnect: async () => change(false),
      reconnect: async () => change(true),
      send: async (message) => {
        if (this.refuse(message)) throw new NetworkError('refused');
        this.sent.push(message);
        this.results.push(await this.handlers.get(message.receiverId!)?.(structuredClone(message)));
      },
      onMessage: (given) => void (handler = given),
      onConnectionStateChange: (given) => void (changed = given),
      getConnectionState: () => (transport.online ? ConnectionState.CONNECTED : ConnectionState.DISCONNECTED),
      isConnected: () => transport.online,
    };
    return transport;
  }
}

const running: ChatSDK[] = [];
afterEach(async () => {
  for (const sdk of running.splice(0)) await sdk.disconnect();
});

async function setUp() {
  const network = new Network();
  const server = newServer();
  const user = async (name: string) => {
    const transport = network.transport();
    const messageStore = new InMemoryMessageStore();
    const device = await newUser(server, name, { transport, messageStore, deliveryReceipts: false });
    running.push(device.sdk);
    const id = device.profile.id;
    const signals: Array<{ callId: string; contactId: string; signal: CallSignal }> = [];
    const messages: Message[] = [];
    device.sdk.onCallSignal((received) => void signals.push(received));
    device.sdk.on(EVENTS.MESSAGE_RECEIVED, (message) => messages.push(message));
    const messenger = new OlmMessenger(device.keyStore, server.keyDirectory);
    return { ...device, id, transport, messageStore, signals, messages, messenger };
  };
  const [alice, bob] = [await user('alice'), await user('bob')];
  return { network, server, user, alice, bob };
}
type User = Awaited<ReturnType<Awaited<ReturnType<typeof setUp>>['user']>>;

const sessionsWith = async (user: User, contact: User) => {
  const saved = await user.keyStore.loadSecret(user.id, JSON.stringify(['olm-calls', contact.id]));
  return saved ? JSON.parse(new TextDecoder().decode(saved)).calls.map(({ callId }: { callId: string }) => callId) : [];
};

const envelope = (from: User, to: User) => ({
  id: crypto.randomUUID(), senderId: from.id, receiverId: to.id, timestamp: 1, type: 'system' as const,
});
/** What a contact with changed software can send */
const forge = async (from: User, to: User, content: object) => {
  const outer = envelope(from, to);
  const ciphertext = await from.messenger.encryptSignal(outer, { type: 'system', kind: 'call', ...content } as never);
  return { ...outer, ciphertext, iv: '' };
};

const SIGNALS: CallSignal[] = [
  { action: 'invite', video: true },
  { action: 'received' },
  { action: 'ring' },
  { action: 'accept' },
  { action: 'decline', reason: 'busy' },
  { action: 'description', type: 'offer', sdp: 'v=0\r\na=fingerprint:sha-256 AA:BB\r\n' },
  { action: 'candidates', candidates: [{ candidate: 'candidate:1', sdpMid: '0', sdpMLineIndex: 0, usernameFragment: null }] },
  { action: 'end' },
];

describe('call signals', () => {
  it('arrive in order, both ways, and never look like messages', async () => {
    const { network, alice, bob } = await setUp();
    for (const signal of SIGNALS) {
      await alice.sdk.sendCallSignal(bob.id, 'call', signal);
      await bob.sdk.sendCallSignal(alice.id, 'call', signal);
    }
    expect(bob.signals).toEqual(SIGNALS.map((signal) => ({ callId: 'call', contactId: alice.id, signal })));
    expect(alice.signals).toEqual(SIGNALS.map((signal) => ({ callId: 'call', contactId: bob.id, signal })));
    expect(network.results.every((result) => result === true)).toBe(true);
    for (const user of [alice, bob]) {
      expect(user.messages).toEqual([]);
      expect(await user.messageStore.listByUser(user.id)).toEqual([]);
    }
  });

  it('show the server nothing about the call', async () => {
    const { network, alice, bob } = await setUp();
    await alice.sdk.sendCallSignal(bob.id, 'secret-call-id', { action: 'description', type: 'offer', sdp: 'secret-sdp' });
    await alice.sdk.sendCallSignal(bob.id, 'secret-call-id', { action: 'description', type: 'offer', sdp: 'secret-sdp' });
    const [first, second] = network.sent as [Message, Message];
    expect(Object.keys(first).sort()).toEqual(['ciphertext', 'id', 'iv', 'receiverId', 'senderId', 'timestamp', 'type']);
    expect(first).toMatchObject({ type: 'system', iv: '', ciphertext: expect.stringMatching(/^chatly3\./) });
    expect(JSON.stringify(network.sent)).not.toContain('secret');
    expect(first.ciphertext).not.toBe(second.ciphertext);
  });

  it('do not wait for a chat message, and do not make it unreadable', async () => {
    const { network, alice, bob } = await setUp();
    const session = await alice.sdk.startSession(alice.profile, bob.profile);
    const back = await bob.sdk.startSession(bob.profile, alice.profile);
    // Both have written before, so that the chat has a working session
    await alice.sdk.sendMessage(session, 'hi');
    await bob.sdk.decryptMessage(bob.messages[0]!, bob.profile);
    await bob.sdk.sendMessage(back, 'hello');
    await alice.sdk.decryptMessage(alice.messages[0]!, alice.profile);

    network.refuse = ({ type }) => type === 'text';
    await alice.sdk.sendMessage(session, 'waits');
    expect(alice.sdk.getQueueStatus().size).toBe(1);
    // In the session of the chat, six changes of direction are enough to lose it
    for (let i = 0; i < 12; i++) {
      await alice.sdk.sendCallSignal(bob.id, 'call', { action: 'ring' });
      await bob.sdk.sendCallSignal(alice.id, 'call', { action: 'accept' });
    }
    expect(bob.signals).toHaveLength(12);
    expect(alice.sdk.getQueueStatus().size).toBe(1);

    network.refuse = () => false;
    await alice.sdk.reconnect();
    while (bob.messages.length < 2) await new Promise((resolve) => setTimeout(resolve, 5));
    expect(await bob.sdk.decryptMessage(bob.messages[1]!, bob.profile)).toBe('waits');
  });

  it('are not kept to send later', async () => {
    const { network, alice, bob } = await setUp();
    network.refuse = () => true;
    await expect(alice.sdk.sendCallSignal(bob.id, 'call', { action: 'ring' })).rejects.toThrow(NetworkError);
    network.refuse = () => false;
    await alice.sdk.disconnect();
    await expect(alice.sdk.sendCallSignal(bob.id, 'call', { action: 'ring' })).rejects.toThrow(NetworkError);
    expect(alice.sdk.getQueueStatus().size).toBe(0);
    await alice.sdk.reconnect();
    expect(network.sent).toEqual([]);
  });

  it('cannot go to oneself', async () => {
    const { alice } = await setUp();
    await expect(alice.sdk.sendCallSignal(alice.id, 'call', { action: 'ring' })).rejects.toThrow(ValidationError);
  });

  it('work before the first message, and leave the chat working', async () => {
    const { alice, bob } = await setUp();
    await alice.sdk.sendCallSignal(bob.id, 'call', { action: 'ring' });
    await bob.sdk.sendCallSignal(alice.id, 'call', { action: 'accept' });
    const session = await bob.sdk.startSession(bob.profile, alice.profile);
    await bob.sdk.sendMessage(session, 'after the call');
    expect(await alice.sdk.decryptMessage(alice.messages[0]!, alice.profile)).toBe('after the call');
  });

  it('that are altered, replayed or for someone else are dropped for good', async () => {
    const { network, alice, bob, user } = await setUp();
    const carol = await user('carol');
    await alice.sdk.sendCallSignal(bob.id, 'call', { action: 'ring' });
    const [message] = network.sent as [Message];
    const deliver = (to: User, changed: Partial<Message> = {}) => network.handlers.get(to.id)!({ ...message, ...changed });
    const middle = Math.floor(message.ciphertext.length / 2);
    const altered = message.ciphertext.slice(0, middle) + (message.ciphertext[middle] === 'A' ? 'B' : 'A') + message.ciphertext.slice(middle + 1);

    expect(await deliver(bob)).toBe(true); // Replayed
    expect(await deliver(bob, { id: 'new', ciphertext: altered })).toBe(true);
    expect(await deliver(bob, { senderId: carol.id })).toBe(true); // Under another name
    expect(await deliver(carol, { receiverId: carol.id })).toBe(true); // To the wrong person
    expect(bob.signals).toHaveLength(1);
    expect(carol.signals).toEqual([]);
  });

  it('cannot start a call again that is still known', async () => {
    const { network, server, alice, bob } = await setUp();
    // Without one-time keys, the reusable fallback key is claimed, which a replay can use again
    const claim = server.keyDirectory.claimKeys.bind(server.keyDirectory);
    jest.spyOn(server.keyDirectory, 'claimKeys').mockImplementation(async (id) => {
      const { oneTimeKey: _unused, ...keys } = (await claim(id))!;
      return keys;
    });
    await alice.sdk.sendCallSignal(bob.id, 'call', { action: 'invite', video: false });
    expect(await network.handlers.get(bob.id)!(network.sent[0]!)).toBe(true);
    expect(bob.signals).toHaveLength(1);
  });

  it('are refused when the contact has a new identity, until the user accepts it', async () => {
    const { server, alice, bob } = await setUp();
    await alice.sdk.sendCallSignal(bob.id, 'first', { action: 'ring' });
    await reinstall(server, bob.profile, bob.keyStore);
    await expect(alice.sdk.sendCallSignal(bob.id, 'second', { action: 'ring' })).rejects.toThrow(IdentityChangedError);
    await alice.sdk.trustNewIdentity(bob.id);
    expect(await sessionsWith(alice, bob)).toEqual([]); // Those of the old identity are gone
    await alice.sdk.sendCallSignal(bob.id, 'third', { action: 'ring' });
  });

  it('that fail in the handler are not delivered again', async () => {
    const { network, alice, bob } = await setUp();
    bob.sdk.onCallSignal(() => { throw new Error('bug in the app'); });
    await alice.sdk.sendCallSignal(bob.id, 'call', { action: 'ring' });
    expect(network.results).toEqual([true]);
  });
});

describe('the keys of calls', () => {
  it('are forgotten after a call, and without touching other calls', async () => {
    const { alice, bob } = await setUp();
    await alice.sdk.sendCallSignal(bob.id, 'one', { action: 'ring' });
    await alice.sdk.sendCallSignal(bob.id, 'two', { action: 'ring' });
    await alice.sdk.endCallSession(bob.id, 'one');
    expect(await sessionsWith(alice, bob)).toEqual(['two']);
    await alice.sdk.sendCallSignal(bob.id, 'two', { action: 'end' });
    expect(bob.signals.map(({ callId }) => callId)).toEqual(['one', 'two', 'two']);
    await alice.sdk.endCallSession(bob.id, 'two');
    expect(await sessionsWith(alice, bob)).toEqual([]);
  });

  it('do not pile up when a contact keeps calling', async () => {
    const { alice, bob } = await setUp();
    for (let i = 0; i < 12; i++) await alice.sdk.sendCallSignal(bob.id, `call ${i}`, { action: 'ring' });
    expect(await sessionsWith(bob, alice)).toHaveLength(8);
    expect(bob.signals).toHaveLength(12);
  });
});

describe('signals from changed software', () => {
  it.each([
    { signal: { action: 'ring' } },
    { callId: 5, signal: { action: 'ring' } },
    { callId: '', signal: { action: 'ring' } },
    { callId: 'x'.repeat(65), signal: { action: 'ring' } },
    { callId: 'call' },
    { callId: 'call', signal: { action: 'later version' } },
  ])('are dropped if malformed: %j', async (content) => {
    const { network, alice, bob } = await setUp();
    expect(await network.handlers.get(bob.id)!(await forge(alice, bob, content))).toBe(true);
    expect(bob.signals).toEqual([]);
  });

  it('cannot pose as another kind of message in the session of a call', async () => {
    const { alice, bob } = await setUp();
    await alice.sdk.sendCallSignal(bob.id, 'call', { action: 'ring' });
    const outer = { ...envelope(alice, bob), type: 'text' as const };
    const ciphertext = await alice.messenger.encryptSignal(outer, { type: 'text', text: 'hi', callId: 'call' } as never);
    await expect(bob.messenger.decrypt(bob.id, outer, ciphertext)).rejects.toThrow(EncryptionError);
    const inChat = envelope(alice, bob);
    const signal = { type: 'system', kind: 'call', callId: 'call', signal: { action: 'ring' } };
    await alice.messenger.encryptSystem(envelope(alice, bob), { type: 'system', kind: 'receipt', status: 'read', messageIds: [] });
    const sent = await alice.messenger.encryptSystem(inChat, signal as never);
    await expect(bob.messenger.receiveSystem(inChat, sent, ['call'], async () => {})).rejects.toThrow(EncryptionError);
  });
});

describe('parseCallSignal', () => {
  it('keeps the known fields only', () => {
    for (const signal of SIGNALS) expect(parseCallSignal({ ...signal, extra: 1 })).toEqual(signal);
    expect(parseCallSignal({ action: 'candidates', candidates: [{ candidate: 'x', extra: 1 }] }))
      .toEqual({ action: 'candidates', candidates: [{ candidate: 'x', sdpMid: null, sdpMLineIndex: null, usernameFragment: null }] });
  });

  it.each([
    null, 'ring', {}, { action: 'invite' }, { action: 'invite', video: 'yes' }, { action: 'decline', reason: 'other' },
    { action: 'description', type: 'rollback', sdp: '' }, { action: 'description', type: 'offer', sdp: 5 },
    { action: 'description', type: 'offer', sdp: 'x'.repeat(200_001) },
    { action: 'candidates' }, { action: 'candidates', candidates: [null] },
    { action: 'candidates', candidates: Array(101).fill({ candidate: '' }) },
    { action: 'candidates', candidates: [{ candidate: 'x'.repeat(1001) }] },
    { action: 'candidates', candidates: [{ candidate: '', sdpMLineIndex: -1 }] },
    { action: 'candidates', candidates: [{ candidate: '', sdpMLineIndex: 0.5 }] },
    { action: 'candidates', candidates: [{ candidate: '', sdpMid: 1 }] },
  ])('refuses malformed signals (%#)', (value) => {
    expect(parseCallSignal(value)).toBeUndefined();
  });
});
