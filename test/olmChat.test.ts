import {
  ChatSDK,
  ChatSession,
  EncryptionError,
  EVENTS,
  IdentityChangedError,
  InMemoryGroupStore,
  InMemoryKeyDirectory,
  InMemoryKeyStore,
  InMemoryMessageStore,
  InMemoryUserStore,
  LogLevel,
  MediaType,
  SessionError,
  StorageError,
} from '../src/index.js';
import type { MediaAttachment, Message, StorageProvider, UserProfile } from '../src/index.js';
import { decryptMedia, encryptMedia } from '../src/crypto/mediaCipher.js';

/** What the server holds: shared by every device in a test. */
function newServer() {
  return {
    userStore: new InMemoryUserStore(),
    keyDirectory: new InMemoryKeyDirectory(),
    messageStore: new InMemoryMessageStore(),
    groupStore: new InMemoryGroupStore(),
  };
}

function newDevice(server: ReturnType<typeof newServer>, storageProvider?: StorageProvider) {
  const keyStore = new InMemoryKeyStore();
  const start = () => {
    const sdk = new ChatSDK({
      ...server,
      keyStore,
      logLevel: LogLevel.NONE,
      ...(storageProvider && { storageProvider }),
    });
    sdk.on(EVENTS.ERROR, () => {});
    return sdk;
  };
  return { sdk: start(), keyStore, restart: start };
}

async function twoDevices(storageProvider?: StorageProvider) {
  const server = newServer();
  const a = newDevice(server, storageProvider);
  const b = newDevice(server, storageProvider);
  const alice = await a.sdk.createUser('alice');
  const bob = await b.sdk.createUser('bob');
  await a.sdk.setCurrentUser(alice);
  await b.sdk.setCurrentUser(bob);
  const fromAlice = async (text: string) =>
    a.sdk.sendMessage(await a.sdk.startSession(alice, bob), text);
  const fromBob = async (text: string) =>
    b.sdk.sendMessage(await b.sdk.startSession(bob, alice), text);
  return { server, a, b, alice, bob, fromAlice, fromBob };
}

/** Bob loses his device and sets up a new one with the same account. */
async function reinstall(server: ReturnType<typeof newServer>, user: UserProfile, old: InMemoryKeyStore) {
  const device = newDevice(server);
  await device.keyStore.save((await old.load(user.id))!);
  await device.sdk.setCurrentUser(user);
  await device.sdk.publishKeys({ replaceIdentity: true });
  return device;
}

function flip(message: Message, index = 0): Message {
  const [prefix, type, body] = message.ciphertext.split('.');
  const bytes = Buffer.from(body!, 'base64');
  bytes[index]! ^= 1;
  return { ...message, ciphertext: [prefix, type, bytes.toString('base64')].join('.') };
}

const media: MediaAttachment = {
  type: MediaType.IMAGE,
  data: Buffer.from('image bytes').toString('base64'),
  metadata: { filename: 'holiday.png', mimeType: 'image/png', size: 11, width: 3, thumbnail: 'dGh1bWI=' },
};

afterEach(() => jest.restoreAllMocks());

describe('1:1 messages between two devices', () => {
  it.each([['text', 'Hello Bob!'], ['unicode', '👋 こんにちは'], ['long', 'A'.repeat(10_000)]])(
    'delivers %s both ways',
    async (_name, text) => {
      const { a, b, alice, bob, fromAlice, fromBob } = await twoDevices();
      expect(await b.sdk.decryptMessage(await fromAlice(text), bob)).toBe(text);
      expect(await a.sdk.decryptMessage(await fromBob(text), alice)).toBe(text);
      expect(await b.sdk.decryptMessage(await fromAlice(text), bob)).toBe(text);
    }
  );

  it('lets both sides reread messages, also after a restart', async () => {
    const { a, b, alice, bob, fromAlice } = await twoDevices();
    const message = await fromAlice('keep me');
    for (let i = 0; i < 2; i++) {
      expect(await b.restart().decryptMessage(message, bob)).toBe('keep me');
      expect(await a.restart().decryptMessage(message, alice)).toBe('keep me');
    }
  });

  it('continues the conversation after a restart of either side', async () => {
    const { a, b, alice, bob, fromAlice } = await twoDevices();
    await b.sdk.decryptMessage(await fromAlice('1'), bob);
    const [a2, b2] = [a.restart(), b.restart()];
    await a2.setCurrentUser(alice);
    await b2.setCurrentUser(bob);
    const reply = await b2.sendMessage(await b2.startSession(bob, alice), '2');
    expect(await a2.decryptMessage(reply, alice)).toBe('2');
    const third = await a2.sendMessage(await a2.startSession(alice, bob), '3');
    expect(await b2.decryptMessage(third, bob)).toBe('3');
  });

  it('decrypts messages in any order', async () => {
    const { b, bob, fromAlice } = await twoDevices();
    const messages = [];
    for (let i = 0; i < 5; i++) messages.push(await fromAlice(String(i)));
    for (const i of [3, 0, 4, 1, 2]) {
      expect(await b.sdk.decryptMessage(messages[i]!, bob)).toBe(String(i));
    }
  });

  it('handles many messages sent and read at the same time', async () => {
    const { a, b, alice, bob } = await twoDevices();
    const session = await a.sdk.startSession(alice, bob);
    const texts = Array.from({ length: 20 }, (_, i) => `message ${i}`);
    const messages = await Promise.all(texts.map((text) => a.sdk.sendMessage(session, text)));
    expect(new Set(messages.map((message) => message.ciphertext)).size).toBe(20);
    expect(await Promise.all(messages.map((m) => b.sdk.decryptMessage(m, bob)))).toEqual(texts);
  });

  it('works when both sides write first at the same time', async () => {
    const { a, b, alice, bob, fromAlice, fromBob } = await twoDevices();
    const [toBob, toAlice] = [await fromAlice('from alice'), await fromBob('from bob')];
    expect(await b.sdk.decryptMessage(toBob, bob)).toBe('from alice');
    expect(await a.sdk.decryptMessage(toAlice, alice)).toBe('from bob');
    for (let i = 0; i < 3; i++) {
      const [x, y] = [await fromAlice(`a${i}`), await fromBob(`b${i}`)];
      expect(await a.sdk.decryptMessage(y, alice)).toBe(`b${i}`);
      expect(await b.sdk.decryptMessage(x, bob)).toBe(`a${i}`);
    }
  });

  it('starts a chat when no one-time keys are left', async () => {
    const { server, b, bob, fromAlice } = await twoDevices();
    while ((await server.keyDirectory.claimKeys(bob.id))!.oneTimeKey);
    expect(await b.sdk.decryptMessage(await fromAlice('hi'), bob)).toBe('hi');
  });

  it('uses one one-time key per contact, not per message', async () => {
    const { server, bob, fromAlice } = await twoDevices();
    const before = await server.keyDirectory.countOneTimeKeys(bob.id);
    await fromAlice('1');
    await fromAlice('2');
    expect(await server.keyDirectory.countOneTimeKeys(bob.id)).toBe(before - 1);
  });

  it('reads a message whose store dropped the type and returned the time as text', async () => {
    const { b, bob, fromAlice } = await twoDevices();
    const { type: _type, ...row } = await fromAlice('from a database');
    const loaded = { ...row, timestamp: String(row.timestamp) } as unknown as Message;
    expect(await b.sdk.decryptMessage(loaded, bob)).toBe('from a database');
  });

  it('gives the server no plaintext', async () => {
    const { server, fromAlice, alice } = await twoDevices();
    await fromAlice('TOP SECRET');
    const stored = JSON.stringify(await server.messageStore.listByUser(alice.id));
    expect(stored).toContain('chatly3.');
    expect(stored).not.toContain('SECRET');
    expect(stored).not.toContain(Buffer.from('TOP SECRET').toString('base64').slice(0, 10));
  });
});

describe('a dishonest server', () => {
  it('cannot alter, redirect or relabel a message, and the original still works', async () => {
    const { server, b, alice, bob, fromAlice } = await twoDevices();
    const mallory = await newDevice(server).sdk.createUser('mallory');
    const message = await fromAlice('pay 10');
    const changes: Message[] = [
      flip(message),
      flip(message, -1 + Buffer.from(message.ciphertext.split('.')[2]!, 'base64').length),
      { ...message, id: 'other' },
      { ...message, timestamp: message.timestamp + 1 },
      { ...message, type: 'media' },
      { ...message, senderId: mallory.id },
      { ...message, senderId: bob.id, receiverId: alice.id },
      { ...message, receiverId: mallory.id },
      { ...message, ciphertext: message.ciphertext.replace('chatly3.0', 'chatly3.1') },
      { ...message, ciphertext: 'chatly3.0.' },
      { ...message, ciphertext: message.ciphertext.replace('chatly3', 'chatly4') },
      { ...message, ciphertext: message.ciphertext.split('.')[2]! },
      { ...message, ciphertext: '' },
    ];
    for (const changed of changes) {
      await expect(b.sdk.decryptMessage(changed, bob)).rejects.toThrow(/./);
    }
    expect(await b.sdk.decryptMessage(message, bob)).toBe('pay 10');
    // Still checked once a readable copy is on the device
    for (const changed of changes) {
      await expect(b.sdk.decryptMessage(changed, bob)).rejects.toThrow(/./);
    }
  });

  it('cannot replay a message as a new one', async () => {
    const { b, bob, fromAlice } = await twoDevices();
    const message = await fromAlice('pay 10');
    await b.sdk.decryptMessage(message, bob);
    await expect(b.sdk.decryptMessage({ ...message, id: 'new' }, bob)).rejects.toThrow(EncryptionError);
  });

  it('cannot let someone else read a message', async () => {
    const { server, alice, bob, fromAlice } = await twoDevices();
    const message = await fromAlice('secret');
    const spy = newDevice(server);
    const mallory = await spy.sdk.createUser('mallory');
    await expect(spy.sdk.decryptMessage(message, bob)).rejects.toThrow(SessionError);
    await expect(
      spy.sdk.decryptMessage({ ...message, receiverId: mallory.id }, mallory)
    ).rejects.toThrow(EncryptionError);
    await expect(spy.sdk.decryptMessage(message, alice)).rejects.toThrow(SessionError);
  });

  it('lets a contact block nobody else by reusing a message ID', async () => {
    const { server, a, b, alice, bob, fromAlice } = await twoDevices();
    const message = await fromAlice('from alice');
    const mallory = newDevice(server);
    const m = await mallory.sdk.createUser('mallory');
    await mallory.sdk.setCurrentUser(m);
    const session = await mallory.sdk.startSession(m, bob);
    const uuid = jest.spyOn(globalThis.crypto, 'randomUUID');
    uuid.mockReturnValue(message.id as ReturnType<typeof crypto.randomUUID>);
    const clash = await mallory.sdk.sendMessage(session, 'from mallory');
    uuid.mockRestore();

    expect(await b.sdk.decryptMessage({ ...clash }, bob)).toBe('from mallory');
    expect(await b.sdk.decryptMessage(message, bob)).toBe('from alice');
    expect(await a.sdk.decryptMessage(message, alice)).toBe('from alice');
  });
});

describe('a contact whose identity changes', () => {
  it('blocks sending until the new identity is accepted', async () => {
    const { server, a, b, alice, bob, fromAlice, fromBob } = await twoDevices();
    const old = await fromAlice('before');
    await b.sdk.decryptMessage(old, bob);
    await a.sdk.decryptMessage(await fromBob('reply'), alice);
    const b2 = await reinstall(server, bob, b.keyStore);

    await expect(a.sdk.startSession(alice, bob)).rejects.toThrow(IdentityChangedError);
    await expect(a.sdk.startSession(alice, bob)).rejects.toMatchObject({
      code: 'IDENTITY_CHANGED',
      details: { userId: bob.id },
    });
    await a.sdk.trustNewIdentity(bob.id);
    expect(await b2.sdk.decryptMessage(await fromAlice('after'), bob)).toBe('after');
    expect(await a.sdk.decryptMessage(old, alice)).toBe('before'); // History is kept
  });

  it('blocks reading their messages until the new identity is accepted', async () => {
    const { server, a, b, alice, bob, fromBob } = await twoDevices();
    await a.sdk.decryptMessage(await fromBob('before'), alice);
    const b2 = await reinstall(server, bob, b.keyStore);
    const message = await b2.sdk.sendMessage(await b2.sdk.startSession(bob, alice), 'new phone');

    await expect(a.sdk.decryptMessage(message, alice)).rejects.toThrow(IdentityChangedError);
    await a.sdk.trustNewIdentity(bob.id);
    expect(await a.sdk.decryptMessage(message, alice)).toBe('new phone');
  });

  it('keeps the session when the identity being accepted is the same', async () => {
    const { a, b, bob, server, fromAlice } = await twoDevices();
    await b.sdk.decryptMessage(await fromAlice('1'), bob);
    const before = await server.keyDirectory.countOneTimeKeys(bob.id);
    await a.sdk.trustNewIdentity(bob.id);
    expect(await b.sdk.decryptMessage(await fromAlice('2'), bob)).toBe('2');
    expect(await server.keyDirectory.countOneTimeKeys(bob.id)).toBe(before);
  });

  it('checks again when the first message is sent', async () => {
    const { server, a, b, alice, bob } = await twoDevices();
    const session = await a.sdk.startSession(alice, bob);
    await a.sdk.trustNewIdentity(bob.id); // Accepted, but nothing sent yet
    await reinstall(server, bob, b.keyStore);
    await expect(a.sdk.sendMessage(session, 'hi')).rejects.toThrow(IdentityChangedError);
  });

  it('keeps chatting while the directory cannot be reached', async () => {
    const { server, b, bob, fromAlice } = await twoDevices();
    await b.sdk.decryptMessage(await fromAlice('1'), bob);
    jest.spyOn(server.keyDirectory, 'getDeviceKeys').mockRejectedValue(new Error('offline'));
    expect(await b.sdk.decryptMessage(await fromAlice('2'), bob)).toBe('2');
  });
});

describe('missing keys and failures', () => {
  it('explains what is missing', async () => {
    const { server, a, alice, bob, fromAlice } = await twoDevices();
    jest.spyOn(server.keyDirectory, 'claimKeys').mockResolvedValue(undefined);
    await expect(fromAlice('hi')).rejects.toThrow(/has not published/);

    await a.keyStore.deleteSecret(alice.id, 'olm-account');
    await expect(fromAlice('hi')).rejects.toThrow(/publishKeys/);
    await expect(a.sdk.startSession(bob, bob)).rejects.toThrow(SessionError);
  });

  it('sends nothing if the new state cannot be saved', async () => {
    const { server, a, alice, fromAlice } = await twoDevices();
    jest.spyOn(a.keyStore, 'saveSecret').mockRejectedValueOnce(new Error('disk full'));
    await expect(fromAlice('hi')).rejects.toThrow('disk full');
    expect(await server.messageStore.listByUser(alice.id)).toEqual([]);
  });

  it.each([1, 2, 3])('does not lose a message if save %i of reading it fails', async (failing) => {
    const { b, bob, fromAlice } = await twoDevices();
    const [first, second] = [await fromAlice('first'), await fromAlice('second')];
    const save = b.keyStore.saveSecret.bind(b.keyStore);
    let calls = 0;
    jest.spyOn(b.keyStore, 'saveSecret').mockImplementation(async (...args) => {
      if (++calls === failing) throw new Error('disk full');
      return save(...args);
    });
    await expect(b.sdk.decryptMessage(first, bob)).rejects.toThrow('disk full');
    expect(await b.restart().decryptMessage(first, bob)).toBe('first');
    expect(await b.restart().decryptMessage(second, bob)).toBe('second');
  });
});

describe('1:1 media', () => {
  function memoryStorage() {
    const files = new Map<string, { data: string; mimeType: string }>();
    const provider: StorageProvider = {
      name: 'local',
      upload: async (data, filename, mimeType) => {
        files.set(filename, { data: String(data), mimeType });
        return { storageKey: filename, url: `memory://${filename}` };
      },
      download: async (key) => files.get(key)!.data,
      delete: async (key) => void files.delete(key),
    };
    return { files, provider };
  }

  it.each([['inline', false], ['stored remotely', true]])('round-trips %s', async (_name, remote) => {
    const storage = memoryStorage();
    const { a, b, alice, bob } = await twoDevices(remote ? storage.provider : undefined);
    const message = await a.sdk.sendMediaMessage(await a.sdk.startSession(alice, bob), 'look', media);

    for (const [sdk, user] of [[b.sdk, bob], [a.sdk, alice], [b.sdk, bob]] as const) {
      const result = await sdk.decryptMediaMessage(message, user);
      expect(result.text).toBe('look');
      expect(result.media).toMatchObject({ type: media.type, data: media.data, metadata: media.metadata });
    }
    const visible = JSON.stringify([message, ...storage.files]);
    for (const secret of ['holiday', 'image/png', 'dGh1bWI', media.data!]) {
      expect(visible).not.toContain(secret);
    }
  });

  it('uses a new key per file, and rejects altered or swapped files', async () => {
    const { a, b, alice, bob } = await twoDevices();
    const session = await a.sdk.startSession(alice, bob);
    const [one, two] = [
      await a.sdk.sendMediaMessage(session, '1', media),
      await a.sdk.sendMediaMessage(session, '2', media),
    ];
    expect(one.media!.data).not.toBe(two.media!.data);

    const bytes = Buffer.from(one.media!.data!, 'base64');
    bytes[0]! ^= 1;
    for (const data of [bytes.toString('base64'), two.media!.data!]) {
      const altered = { ...one, media: { ...one.media!, data } };
      await expect(b.sdk.decryptMediaMessage(altered, bob)).rejects.toThrow(EncryptionError);
    }
    const { data: _data, ...withoutData } = one.media!;
    await expect(b.sdk.decryptMediaMessage({ ...one, media: withoutData }, bob)).rejects.toThrow(StorageError);
    expect((await b.sdk.decryptMediaMessage(one, bob)).media.data).toBe(media.data);
  });

  it('ties a file to its message', async () => {
    const context = { messageId: 'm', senderId: 'a', receiverId: 'b' };
    const { ciphertext, mediaKey } = await encryptMedia('file', context);
    expect(await decryptMedia(ciphertext, mediaKey, context)).toBe('file');
    for (const change of [{ messageId: 'x' }, { senderId: 'x' }, { receiverId: 'x' }]) {
      await expect(decryptMedia(ciphertext, mediaKey, { ...context, ...change })).rejects.toThrow(EncryptionError);
    }
  });

  it('uploads nothing if the contact has no keys', async () => {
    const storage = memoryStorage();
    const { server, a, alice, bob } = await twoDevices(storage.provider);
    jest.spyOn(server.keyDirectory, 'claimKeys').mockResolvedValue(undefined);
    const session = await a.sdk.startSession(alice, bob);
    await expect(a.sdk.sendMediaMessage(session, 'look', media)).rejects.toThrow(SessionError);
    expect(storage.files.size).toBe(0);
  });
});

it('keeps at most a few sessions per contact, and still reads new messages', async () => {
  const { server, a, b, alice, bob } = await twoDevices();
  const peer = JSON.stringify(['olm-peer', bob.id]);
  for (let i = 0; i < 8; i++) {
    await a.keyStore.deleteSecret(alice.id, peer); // Alice forgets and starts over
    const session = new ChatSession('s', alice, bob, { keyStore: a.keyStore, keyDirectory: server.keyDirectory });
    expect(await b.sdk.decryptMessage(await session.encrypt(`${i}`, alice.id), bob)).toBe(`${i}`);
  }
  const record = await b.keyStore.loadSecret(bob.id, JSON.stringify(['olm-peer', alice.id]));
  expect(JSON.parse(new TextDecoder().decode(record)).sessions).toHaveLength(5);
});
