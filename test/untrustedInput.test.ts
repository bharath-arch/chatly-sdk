import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import * as path from 'node:path';
import {
  EncryptionError, EVENTS, InMemoryGroupStore, InMemoryMessageStore, MediaType, SessionError, StorageError,
} from '../src/index.js';
import type { MediaAttachment, Message, MessageReceipt } from '../src/index.js';
import { LocalStorageProvider } from '../src/node.js';
import { OlmMessenger } from '../src/crypto/olmMessenger.js';
import { InMemoryTransport } from '../src/index.js';
import { newServer, newUser } from './helpers/devices.js';

// What a contact or a server can send on purpose. The encryption is intact in all of
// these: it shows who wrote something, not that it is harmless.

type User = Awaited<ReturnType<typeof newUser>>;

const picture: MediaAttachment = {
  type: MediaType.IMAGE,
  data: btoa('content'),
  metadata: { filename: 'a.png', mimeType: 'image/png', size: 7, width: 2, height: 1, thumbnail: btoa('small') },
};

async function pair() {
  const server = newServer();
  const [mallory, bob] = [await newUser(server, 'mallory'), await newUser(server, 'bob')];
  const session = await mallory.sdk.startSession(mallory.profile, bob.profile);
  return { server, mallory, bob, session };
}

describe('the content of a message', () => {
  it.each([[{ toString: 1 }], [['x']], [5], [null], [undefined]])('is refused if the text is %j', async (text) => {
    const { mallory, bob, session } = await pair();
    const message = await session.encrypt(text as unknown as string, mallory.profile.id);
    await expect(bob.sdk.decryptMessage(message, bob.profile)).rejects.toThrow(EncryptionError);
    const next = await session.encrypt('still works', mallory.profile.id);
    expect(await bob.sdk.decryptMessage(next, bob.profile)).toBe('still works');
  });

  it('is refused in a group too', async () => {
    const { mallory, bob } = await pair();
    const group = await mallory.sdk.createGroup('Team', [mallory.profile, bob.profile]);
    const message = await group.encrypt({} as unknown as string, mallory.profile.id);
    await expect(bob.sdk.decryptMessage(message, bob.profile)).rejects.toThrow(EncryptionError);
  });

  const receive = async (media: unknown) => {
    const { mallory, bob, session } = await pair();
    const message = await session.encryptMedia('', media as MediaAttachment, mallory.profile.id);
    return { message, open: () => bob.sdk.decryptMediaMessage(message, bob.profile) };
  };
  const withDetails = (details: object) => ({ ...picture, metadata: { ...picture.metadata, ...details } });

  it.each([
    ['no details', { ...picture, metadata: null }],
    ['a list as details', { ...picture, metadata: [] }],
    ['an object as type', { ...picture, type: {} }],
    ['an object as file name', withDetails({ filename: {} })],
    ['an object as MIME type', withDetails({ mimeType: {} })],
    ['text as size', withDetails({ size: '7' })],
    ['a negative size', withDetails({ size: -1 })],
    ['text as width', withDetails({ width: 'expression(1)' })],
    ['an object as thumbnail', withDetails({ thumbnail: {} })],
  ])('is refused if a file has %s', async (_what, media) => {
    await expect((await receive(media)).open()).rejects.toThrow(EncryptionError);
  });

  it('keeps every detail of an ordinary file', async () => {
    const { media } = await (await receive(picture)).open();
    expect(media).toEqual({ ...picture });
  });

  // Shown under their own type, these could run a script on the app's own origin
  it.each(['text/html', 'image/svg+xml', 'application/xhtml+xml', 'image/png,text/html', 'image/png\n', 'application/pdf', ''])(
    'makes a "picture" of type %j a plain file',
    async (mimeType) => {
      const { media } = await (await receive(withDetails({ mimeType }))).open();
      expect(media.type).toBe(MediaType.DOCUMENT);
      expect(media.metadata.mimeType).toBe('application/octet-stream');
      expect(media.data).toBe(picture.data);
    }
  );

  it('keeps a supported type that names a codec, without the codec', async () => {
    const { media } = await (await receive({ ...withDetails({ mimeType: 'audio/webm;codecs=opus' }), type: 'audio' })).open();
    expect([media.type, media.metadata.mimeType]).toEqual([MediaType.AUDIO, 'audio/webm']);
  });

  it('cannot give a file a name that is a path', async () => {
    const { media } = await (await receive(withDetails({ filename: '..\\../a\0.png' }))).open();
    expect(media.metadata.filename).toBe('.._.._a_.png');
  });

  it('does not repeat a link that the server added', async () => {
    const { message, open } = await receive(picture);
    message.media!.url = 'javascript:alert(1)';
    expect((await open()).media).not.toHaveProperty('url');
  });
});

describe('receipts', () => {
  const device = async () => {
    const { server, mallory, bob } = await pair();
    const transport = new InMemoryTransport();
    const messageStore = new InMemoryMessageStore();
    const alice = await newUser(server, 'alice', { transport, messageStore });
    let handler!: (message: Message) => unknown;
    jest.spyOn(transport, 'onMessage').mockImplementation((given) => void (handler = given));
    // Again, now that the handler can be caught
    const sdk = alice.restart();
    await sdk.setCurrentUser(alice.profile);
    const seen: MessageReceipt[] = [];
    sdk.on(EVENTS.MESSAGE_READ, (receipt) => seen.push(receipt));
    sdk.on(EVENTS.MESSAGE_DELIVERED, (receipt) => seen.push(receipt));
    const arrive = async (content: object) => {
      const envelope = {
        id: crypto.randomUUID(), senderId: mallory.profile.id, receiverId: alice.profile.id, timestamp: 1, type: 'system' as const,
      };
      const ciphertext = await new OlmMessenger(mallory.keyStore, server.keyDirectory)
        .encryptSystem(envelope, { type: 'system', kind: 'receipt', ...content } as never);
      return handler({ ...envelope, ciphertext, iv: '' });
    };
    return { sdk, alice, mallory, bob, messageStore, seen, arrive };
  };
  afterEach(() => jest.restoreAllMocks());

  it.each([
    { status: 'read', messageIds: 5 },
    { status: 'read' },
    { status: 'read', messageIds: [{ $ne: null }] },
    { status: 'read', messageIds: ['a', 1] },
    { status: 'other', messageIds: ['a'] },
  ])('that are malformed are dropped for good, and never reach the store: %j', async (content) => {
    const { messageStore, seen, arrive } = await device();
    const find = jest.spyOn(messageStore, 'findById');
    expect(await arrive(content)).toBe(true); // The server can forget it
    expect(find).not.toHaveBeenCalled();
    expect(seen).toEqual([]);
  });

  it('that are fine still arrive', async () => {
    const { sdk, alice, mallory, seen, arrive } = await device();
    const session = await sdk.startSession(alice.profile, mallory.profile);
    const { id } = await sdk.sendMessage(session, 'hi');
    expect(await arrive({ status: 'read', messageIds: [id] })).toBe(true);
    expect(seen).toMatchObject([{ messageId: id, userId: mallory.profile.id }]);
    await sdk.disconnect();
  });
});

describe('a group message from someone who is not a member', () => {
  /** What a dishonest server can arrange: only `outsider` is told that they are in the group. */
  const setUp = async () => {
    const server = newServer();
    const outsiderGroups = new InMemoryGroupStore();
    const alice = await newUser(server, 'alice');
    const bob = await newUser(server, 'bob');
    const mallory = await newUser(server, 'mallory', { groupStore: outsiderGroups });
    const { group } = await alice.sdk.createGroup('Team', [alice.profile, bob.profile]);
    await outsiderGroups.create({ ...group, members: [mallory.profile, bob.profile, alice.profile] });
    const send = async (user: User, text: string) => user.sdk.sendMessage(await user.sdk.loadGroup(group.id), text);
    const read = (user: User, message: Message) => user.sdk.decryptMessage(message, user.profile);
    return { server, alice, bob, mallory, group, send, read };
  };

  it('is refused, for text and files, and also by someone who never wrote', async () => {
    const { alice, bob, mallory, group, send, read } = await setUp();
    const message = await send(mallory, 'I am in');
    await expect(read(bob, message)).rejects.toThrow(SessionError);
    await expect(read(alice, message)).rejects.toThrow(/not a member/);
    const file = await mallory.sdk.sendMediaMessage(await mallory.sdk.loadGroup(group.id), 'x', picture);
    await expect(bob.sdk.decryptMediaMessage(file, bob.profile)).rejects.toThrow(/not a member/);
  });

  it('can be read once they are added', async () => {
    const { alice, bob, mallory, group, send, read } = await setUp();
    const message = await send(mallory, 'hello');
    await expect(read(bob, message)).rejects.toThrow(/not a member/);
    await alice.sdk.addGroupMember(group.id, mallory.profile);
    expect(await read(bob, message)).toBe('hello');
  });

  it('uses the current members in a session that was opened before', async () => {
    const { alice, bob, mallory, group, send } = await setUp();
    const opened = await bob.sdk.loadGroup(group.id);
    await alice.sdk.addGroupMember(group.id, mallory.profile);
    expect(await opened.decrypt(await send(mallory, 'hello'), bob.profile)).toBe('hello');
  });

  it('can be read if they were a member when this device last wrote, or if it was read before', async () => {
    const server = newServer();
    const [alice, bob, carol] = [await newUser(server, 'alice'), await newUser(server, 'bob'), await newUser(server, 'carol')];
    const { group } = await alice.sdk.createGroup('Team', [alice, bob, carol].map((u) => u.profile));
    const first = await carol.sdk.sendMessage(await carol.sdk.loadGroup(group.id), 'one');
    expect(await bob.sdk.decryptMessage(first, bob.profile)).toBe('one');
    await alice.sdk.removeGroupMember(group.id, carol.profile.id);
    expect(await bob.sdk.decryptMessage(first, bob.profile)).toBe('one');

    const [dave, erin] = [await newUser(server, 'dave'), await newUser(server, 'erin')];
    const other = await dave.sdk.createGroup('Other', [dave, erin, alice].map((u) => u.profile));
    await alice.sdk.sendMessage(await alice.sdk.loadGroup(other.group.id), 'hi');
    const late = await erin.sdk.sendMessage(await erin.sdk.loadGroup(other.group.id), 'bye');
    await dave.sdk.removeGroupMember(other.group.id, erin.profile.id);
    expect(await alice.sdk.decryptMessage(late, alice.profile)).toBe('bye');
  });
});

describe('LocalStorageProvider', () => {
  let root: string;
  let storage: LocalStorageProvider;
  const outside = () => path.join(root, 'secret.txt');
  beforeEach(async () => {
    root = await mkdtemp(path.join(tmpdir(), 'chatly-storage-'));
    await writeFile(outside(), 'secret');
    storage = new LocalStorageProvider(path.join(root, 'files'));
    await storage.upload(btoa('content'), 'chat/file', '');
  });
  afterEach(() => rm(root, { recursive: true }));

  it('stores, returns and deletes files', async () => {
    expect(await storage.download('chat/file')).toBe(btoa('content'));
    expect(await storage.download('chat/../chat/file')).toBe(btoa('content'));
    await storage.upload(btoa('dots'), 'chat/..file', '');
    expect(await storage.download('chat/..file')).toBe(btoa('dots'));
    await storage.delete('chat/file');
    await expect(storage.download('chat/file')).rejects.toThrow();
    await storage.delete('chat/file');
  });

  it.each(['../secret.txt', 'chat/../../secret.txt', '/../secret.txt', '../files-2/x', '..', '.', '', 'a\0b', { path: 'x' }, undefined])(
    'refuses %j',
    async (given) => {
      const key = given as string;
      for (const attempt of [storage.download(key), storage.upload(btoa('x'), key, ''), storage.delete(key)]) {
        await expect(attempt).rejects.toThrow(StorageError);
      }
      expect(await readFile(outside(), 'utf8')).toBe('secret');
    }
  );

  it('does not open a file outside the folder because a message names it', async () => {
    const server = newServer();
    const mallory = await newUser(server, 'mallory');
    const bob = await newUser(server, 'bob', { storageProvider: storage });
    const session = await mallory.sdk.startSession(mallory.profile, bob.profile);
    const message = await session.encryptMedia('', picture, mallory.profile.id);
    message.media = { ...message.media!, data: undefined, storage: 'local', storageKey: '../secret.txt' };
    await expect(bob.sdk.decryptMediaMessage(message, bob.profile)).rejects.toThrow('outside the storage folder');
  });

  it('is not described in messages: they do not say where the files are on disk', async () => {
    const server = newServer();
    const alice = await newUser(server, 'alice', { storageProvider: storage });
    const bob = await newUser(server, 'bob', { storageProvider: storage });
    const session = await alice.sdk.startSession(alice.profile, bob.profile);
    const message = await alice.sdk.sendMediaMessage(session, '', picture);
    expect(JSON.stringify(message)).not.toContain(root);
    expect((await bob.sdk.decryptMediaMessage(message, bob.profile)).media.data).toBe(picture.data);
  });
});
