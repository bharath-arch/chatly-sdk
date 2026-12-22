import {
  EncryptionError,
  EVENTS,
  GroupSession,
  IdentityChangedError,
  InMemoryTransport,
  MediaType,
  SessionError,
  ValidationError,
} from '../src/index.js';
import type { ChatSDKConfig, MediaAttachment, Message } from '../src/index.js';
import { encryptMessage } from '../src/crypto/e2e.js';
import { deriveGroupKey } from '../src/crypto/group.js';
import { OlmMessenger } from '../src/crypto/olmMessenger.js';
import { MegolmOutboundSession } from '../src/crypto/vodozemac/index.js';
import { memoryStorage, newServer, newUser, reinstall } from './helpers/devices.js';

type User = Awaited<ReturnType<typeof newUser>>;
const DAY = 24 * 60 * 60 * 1000;

async function team(options: Partial<ChatSDKConfig> = {}) {
  const server = newServer();
  const [alice, bob, carol] = [
    await newUser(server, 'alice', options),
    await newUser(server, 'bob', options),
    await newUser(server, 'carol', options),
  ];
  const { group } = await alice.sdk.createGroup('Team', [alice, bob, carol].map((u) => u.profile));
  const send = async (user: User, text: string) =>
    user.sdk.sendMessage(await user.sdk.loadGroup(group.id), text);
  const read = (user: User, message: Message) => user.sdk.decryptMessage(message, user.profile);
  return { server, alice, bob, carol, group, send, read };
}

interface Wire {
  sessionId: string;
  message: string;
  keyShare: { id: string; timestamp: number };
  keys?: Record<string, string>;
  keyMessageId?: string;
}
const open = (message: Message): Wire =>
  JSON.parse(Buffer.from(message.ciphertext.slice('chatly3g.'.length), 'base64').toString());
const close = (message: Message, wire: unknown): Message => ({
  ...message,
  ciphertext: `chatly3g.${Buffer.from(JSON.stringify(wire)).toString('base64')}`,
});

afterEach(() => jest.restoreAllMocks());

describe('group messages', () => {
  it('reach every member, including the sender, and can be reread', async () => {
    const { alice, bob, carol, send, read } = await team();
    const messages = [await send(alice, 'hi 👋'), await send(bob, 'hello'), await send(alice, 'how are you?')];
    for (const user of [alice, bob, carol, alice]) {
      expect(await Promise.all(messages.map((m) => read(user, m)))).toEqual(['hi 👋', 'hello', 'how are you?']);
      const restarted = user.restart();
      expect(await restarted.decryptMessage(messages[0]!, user.profile)).toBe('hi 👋');
    }
  });

  it('cannot be read with the group ID, or by anyone outside the group', async () => {
    const { server, alice, group, send, read } = await team();
    const mallory = await newUser(server, 'mallory');
    const message = await send(alice, 'TOP SECRET');

    await expect(read(mallory, message)).rejects.toThrow(SessionError);
    const key = deriveGroupKey(group.id).key;
    const stored = JSON.stringify([message, open(message), await server.messageStore.listByGroup(group.id)]);
    expect(stored).not.toContain('SECRET');
    expect(stored).not.toContain(key);
    expect(message.iv).toBe('');
  });

  it('uses a different random key per sender and per group', async () => {
    const { alice, bob, carol, send } = await team();
    const other = await alice.sdk.createGroup('Other', [alice, bob, carol].map((u) => u.profile));
    const ids = [
      open(await send(alice, 'same')).sessionId,
      open(await send(bob, 'same')).sessionId,
      open(await alice.sdk.sendMessage(other, 'same')).sessionId,
    ];
    expect(new Set(ids).size).toBe(3);
  });

  it('can be read in any order, as long as the first one can be found', async () => {
    const { alice, bob, send, read } = await team();
    const messages = [];
    for (let i = 0; i < 4; i++) messages.push(await send(alice, String(i)));
    for (const i of [3, 1, 0, 2]) expect(await read(bob, messages[i]!)).toBe(String(i));
  });

  it('handles many messages sent and read at the same time', async () => {
    const { alice, bob, carol, group, read } = await team();
    const session = await alice.sdk.loadGroup(group.id);
    const texts = Array.from({ length: 15 }, (_, i) => `message ${i}`);
    const messages = await Promise.all(texts.map((t) => alice.sdk.sendMessage(session, t)));
    for (const user of [bob, carol]) {
      expect(await Promise.all(messages.map((m) => read(user, m)))).toEqual(texts);
    }
  });

  it('mixes with 1:1 chats between the same people', async () => {
    const { alice, bob, send, read } = await team();
    const direct = async (from: User, to: User, text: string) =>
      from.sdk.sendMessage(await from.sdk.startSession(from.profile, to.profile), text);
    const messages = [
      await send(alice, 'g1'), await direct(alice, bob, 'd1'), await direct(bob, alice, 'd2'), await send(bob, 'g2'),
    ];
    for (const i of [1, 0, 3]) expect(await read(bob, messages[i]!)).toBe(['g1', 'd1', 'd2', 'g2'][i]);
    for (const i of [3, 2]) expect(await read(alice, messages[i]!)).toBe(['g1', 'd1', 'd2', 'g2'][i]);
  });

  it('survive a store that drops the type and returns the time as text', async () => {
    const { alice, bob, send, read } = await team();
    const { type: _type, ...row } = await send(alice, 'from a database');
    const loaded = { ...row, receiverId: null, timestamp: String(row.timestamp) } as unknown as Message;
    expect(await read(bob, loaded)).toBe('from a database');
  });
});

describe('delivering the group key', () => {
  it('is done once, in the first message', async () => {
    const { alice, bob, carol, send } = await team();
    const [first, second] = [open(await send(alice, '1')), open(await send(alice, '2'))];
    expect(Object.keys(first.keys!).sort()).toEqual([bob.profile.id, carol.profile.id].sort());
    expect(second.keys).toBeUndefined();
    expect(second.keyMessageId).toBeDefined();
    expect(second.sessionId).toBe(first.sessionId);
  });

  it('is repeated if the first message could not be stored', async () => {
    const { server, alice, bob, send, read } = await team();
    jest.spyOn(server.messageStore, 'create').mockRejectedValueOnce(new Error('offline'));
    await expect(send(alice, 'lost')).rejects.toThrow('offline');
    expect(await read(bob, await send(alice, 'arrives'))).toBe('arrives');
  });

  it('is repeated while the sender is offline', async () => {
    const transport = new InMemoryTransport();
    const { alice, bob, send, read } = await team({ transport });
    await transport.disconnect();
    const queued = [await send(alice, '1'), await send(alice, '2')];
    expect(queued.map((m) => open(m).keys !== undefined)).toEqual([true, true]);
    expect(await read(bob, queued[1]!)).toBe('2'); // Without ever seeing the first
    await transport.connect(alice.profile.id);
    await send(alice, '3');
    expect(open(await send(alice, '4')).keys).toBeUndefined();
  });

  it('is explained when the message that holds it is missing', async () => {
    const { server, alice, bob, send, read } = await team();
    const [first, second] = [await send(alice, '1'), await send(alice, '2')];
    await server.messageStore.delete(first.id);
    await expect(read(bob, second)).rejects.toThrow(/an earlier message is missing/);
    expect(await read(bob, first)).toBe('1');
    expect(await read(bob, second)).toBe('2');
  });

  it('works without ChatSDK, by repeating the key', async () => {
    const { server, alice, bob, group } = await team();
    const session = (user: User) =>
      new GroupSession(group, { keyStore: user.keyStore, keyDirectory: server.keyDirectory });
    const [, second] = [
      await session(alice).encrypt('1', alice.profile.id),
      await session(alice).encrypt('2', alice.profile.id),
    ];
    expect(await session(bob).decrypt(second!, bob.profile)).toBe('2');
  });

  it.each([1, 2])('does not lose it if save %i of reading it fails', async (failing) => {
    const { alice, bob, send, read } = await team();
    const message = await send(alice, 'hi');
    const save = bob.keyStore.saveSecret.bind(bob.keyStore);
    let calls = 0;
    jest.spyOn(bob.keyStore, 'saveSecret').mockImplementation(async (...args) => {
      if (++calls === failing) throw new Error('disk full');
      return save(...args);
    });
    await expect(read(bob, message)).rejects.toThrow('disk full');
    expect(await read(bob, message)).toBe('hi');
  });

  it.each([1, 2, 3, 4, 5])('recovers if save %i of sending it fails', async (failing) => {
    const { alice, bob, carol, send, read } = await team();
    const save = alice.keyStore.saveSecret.bind(alice.keyStore);
    let calls = 0;
    jest.spyOn(alice.keyStore, 'saveSecret').mockImplementation(async (...args) => {
      if (++calls === failing) throw new Error('disk full');
      return save(...args);
    });
    await send(alice, 'may fail').catch(() => {});
    const message = await send(alice, 'works');
    expect(calls).toBeGreaterThanOrEqual(failing);
    for (const user of [bob, carol, alice]) expect(await read(user, message)).toBe('works');
  });
});

describe('replacing the group key', () => {
  it('keeps new messages from someone who was removed', async () => {
    const { alice, bob, carol, group, send, read } = await team();
    const before = await send(alice, 'before');
    expect(await read(bob, before)).toBe('before');
    await alice.sdk.removeGroupMember(group.id, bob.profile.id);

    const after = await send(alice, 'after');
    expect(open(after).sessionId).not.toBe(open(before).sessionId);
    expect(Object.keys(open(after).keys!)).toEqual([carol.profile.id]);
    await expect(read(bob, after)).rejects.toThrow(SessionError);
    expect(await read(carol, after)).toBe('after');
    expect(await read(bob, before)).toBe('before'); // What they had, they keep
    await expect(send(bob, 'still here')).rejects.toThrow(/not a member/);
  });

  it('keeps earlier messages from someone who joins', async () => {
    const { server, alice, group, send, read } = await team();
    const before = await send(alice, 'before');
    const dave = await newUser(server, 'dave');
    await alice.sdk.addGroupMember(group.id, dave.profile);

    const after = await send(alice, 'after');
    await expect(read(dave, before)).rejects.toThrow(SessionError);
    expect(await read(dave, after)).toBe('after');
    expect(await read(alice, await send(dave, 'thanks'))).toBe('thanks');
  });

  it('happens when one member is swapped for another', async () => {
    const { server, alice, bob, group, send, read } = await team();
    await send(alice, '1');
    const dave = await newUser(server, 'dave');
    await alice.sdk.removeGroupMember(group.id, bob.profile.id);
    await alice.sdk.addGroupMember(group.id, dave.profile);
    const message = await send(alice, '2');
    expect(await read(dave, message)).toBe('2');
    await expect(read(bob, message)).rejects.toThrow(SessionError);
  });

  it('applies to a session object that was opened before the change', async () => {
    const { alice, bob, group, read } = await team();
    const session = await alice.sdk.loadGroup(group.id);
    await alice.sdk.sendMessage(session, '1');
    await alice.sdk.removeGroupMember(group.id, bob.profile.id);
    await expect(read(bob, await alice.sdk.sendMessage(session, '2'))).rejects.toThrow(SessionError);
  });

  it('happens after 100 messages', async () => {
    const { alice, bob, send, read } = await team();
    const messages = [];
    for (let i = 0; i < 101; i++) messages.push(await send(alice, String(i)));
    const ids = messages.map((m) => open(m).sessionId);
    expect(new Set(ids.slice(0, 100)).size).toBe(1);
    expect(ids[100]).not.toBe(ids[0]);
    expect(await read(bob, messages[100]!)).toBe('100');
    expect(await read(bob, messages[99]!)).toBe('99');
  });

  it('happens after a week, or if the clock goes back', async () => {
    const { alice, send } = await team();
    const start = Date.now();
    const now = jest.spyOn(Date, 'now');
    const id = async () => open(await send(alice, 'x')).sessionId;
    const first = await id();
    now.mockReturnValue(start + 6 * DAY);
    expect(await id()).toBe(first);
    now.mockReturnValue(start + 8 * DAY);
    const second = await id();
    expect(second).not.toBe(first);
    now.mockReturnValue(start);
    expect(await id()).not.toBe(second);
  });

  it('happens when a member has a new identity, once that is accepted', async () => {
    const { server, alice, bob, send, read } = await team();
    const before = await send(alice, 'before');
    const bob2 = await reinstall(server, bob.profile, bob.keyStore);

    const fromBob = await bob2.sdk.sendMessage(await bob2.sdk.loadGroup(before.groupId!), 'new phone');
    await expect(read(alice, fromBob)).rejects.toThrow(IdentityChangedError);
    await alice.sdk.trustNewIdentity(bob.profile.id);
    expect(await read(alice, fromBob)).toBe('new phone');

    const after = await send(alice, 'after');
    expect(await read(bob2, after)).toBe('after');
    await expect(read(bob2, before)).rejects.toThrow(EncryptionError);
  });

  it('stops if a member has an identity nobody accepted', async () => {
    const { server, alice, bob, carol, group, send } = await team();
    await send(alice, '1');
    await reinstall(server, bob.profile, bob.keyStore);
    await alice.sdk.removeGroupMember(group.id, carol.profile.id); // Forces a new key
    await expect(send(alice, '2')).rejects.toMatchObject({
      code: 'IDENTITY_CHANGED',
      details: { userId: bob.profile.id },
    });
  });
});

describe('a dishonest server or member', () => {
  it('cannot alter, redirect or relabel a message, and the original still works', async () => {
    const { alice, bob, carol, send, read } = await team();
    const other = await alice.sdk.createGroup('Other', [alice, bob, carol].map((u) => u.profile));
    const message = await send(alice, 'pay 10');
    const wire = open(message);
    const fromCarol = open(await send(carol, 'mine'));
    const elsewhere = open(await alice.sdk.sendMessage(other, 'other group'));
    const body = Buffer.from(wire.message, 'base64');
    body[body.length - 1]! ^= 1;

    // Routing data is not authenticated. Changing it can block the key...
    const rerouted = [
      close(message, { ...wire, keyShare: { ...wire.keyShare, id: 'x' } }),
      close(message, { ...wire, keys: {} }),
      close(message, { ...wire, keys: { [bob.profile.id]: wire.keys![carol.profile.id] } }),
    ];
    for (const changed of rerouted) await expect(read(bob, changed)).rejects.toThrow(/./);

    const changes: Message[] = [
      { ...message, id: 'other' },
      { ...message, timestamp: message.timestamp + 1 },
      { ...message, type: 'media' },
      { ...message, senderId: carol.profile.id },
      { ...message, groupId: other.group.id },
      close(message, { ...wire, message: body.toString('base64') }),
      close(message, { ...wire, message: fromCarol.message }),
      close(message, { ...wire, sessionId: fromCarol.sessionId }),
      close(message, { ...elsewhere }),
      close(message, {}),
      close(message, null),
      { ...message, ciphertext: 'chatly3g.' },
      { ...message, ciphertext: message.ciphertext.replace('chatly3g', 'chatly9g') },
      { ...message, ciphertext: '' },
    ];
    for (const changed of changes) {
      await expect(read(bob, changed)).rejects.toThrow(/./);
    }
    expect(await read(bob, message)).toBe('pay 10');
    for (const changed of changes) {
      await expect(read(bob, changed)).rejects.toThrow(/./);
    }
    // ...but never changes what a member reads
    for (const changed of rerouted) expect(await read(bob, changed)).toBe('pay 10');
  });

  it('cannot make one member write as another', async () => {
    const { server, alice, bob, carol, send, read } = await team();
    const sessionKeyOf = async (user: User, groupId: string) => {
      const secret = await user.keyStore.loadSecret(user.profile.id, JSON.stringify(['megolm-out', groupId]));
      const record = JSON.parse(new TextDecoder().decode(secret));
      const outbound = MegolmOutboundSession.fromSecretState(new TextEncoder().encode(record.session));
      return outbound.exportSessionKey();
    };
    const groupId = (await send(alice, 'first')).groupId!;
    const sessionKey = await sessionKeyOf(alice, groupId); // Covers the next message
    const real = await send(alice, 'I agree');
    await read(carol, real);
    // Carol holds Alice's group key, and offers it to Bob as her own
    const { sessionId } = open(real);
    const keyShare = { id: 'share', timestamp: 1 };
    const key = await new OlmMessenger(carol.keyStore, server.keyDirectory).encryptSystem(
      { ...keyShare, senderId: carol.profile.id, receiverId: bob.profile.id, type: 'system' },
      { type: 'system', kind: 'group-key', groupId: real.groupId!, sessionId, sessionKey }
    );
    const forged = close(
      { ...real, senderId: carol.profile.id },
      { ...open(real), keyShare, keys: { [bob.profile.id]: key } }
    );
    await expect(read(bob, forged)).rejects.toThrow(/does not match its envelope/);
    expect(await read(bob, real)).toBe('I agree');
  });

  it('cannot move a message or a key to another group', async () => {
    const { server, alice, bob, carol, send, read } = await team();
    const other = await alice.sdk.createGroup('Other', [alice, bob, carol].map((u) => u.profile));
    const groupId = (await send(alice, 'first')).groupId!;
    const outbound = JSON.parse(new TextDecoder().decode(
      (await alice.keyStore.loadSecret(alice.profile.id, JSON.stringify(['megolm-out', groupId])))!
    ));
    const state = new TextEncoder().encode(outbound.session);
    const sessionKey = MegolmOutboundSession.fromSecretState(state).exportSessionKey();
    const real = await send(alice, 'for the team only');
    // Even with Alice's own help: a key that names one group, and a message from another
    const withKeyFor = async (keyGroupId: string, message: Message) => {
      const keyShare = { id: `share-${keyGroupId}`, timestamp: 1 };
      const key = await new OlmMessenger(alice.keyStore, server.keyDirectory).encryptSystem(
        { ...keyShare, senderId: alice.profile.id, receiverId: bob.profile.id, type: 'system' },
        { type: 'system', kind: 'group-key', groupId: keyGroupId, sessionId: open(real).sessionId, sessionKey }
      );
      return close(message, { ...open(real), keyShare, keys: { [bob.profile.id]: key } });
    };
    await expect(read(bob, await withKeyFor(other.group.id, real))).rejects.toThrow(/another group/);
    const moved = await withKeyFor(other.group.id, { ...real, groupId: other.group.id });
    await expect(read(bob, moved)).rejects.toThrow(/does not match its envelope/);
    expect(await read(bob, real)).toBe('for the team only');
  });

  it('cannot get a group key shown, or used up, as a 1:1 message', async () => {
    const { alice, bob, send, read } = await team();
    const message = await send(alice, 'hi');
    const { keys, keyShare } = open(message);
    const share: Message = {
      ...keyShare,
      senderId: alice.profile.id,
      receiverId: bob.profile.id,
      type: 'system',
      ciphertext: keys![bob.profile.id]!,
      iv: '',
    };
    await expect(read(bob, share)).rejects.toThrow(EncryptionError);
    await expect(read(bob, { ...share, type: 'text' })).rejects.toThrow(EncryptionError);
    expect(await read(bob, message)).toBe('hi');
  });
});

describe('managing members', () => {
  it('reports changes and rejects invalid ones', async () => {
    const { alice, bob, group } = await team();
    const updated = jest.fn();
    alice.sdk.on(EVENTS.GROUP_UPDATED, updated);
    await expect(alice.sdk.addGroupMember(group.id, bob.profile)).rejects.toThrow(ValidationError);
    await expect(alice.sdk.removeGroupMember(group.id, 'nobody')).rejects.toThrow(ValidationError);
    await expect(alice.sdk.removeGroupMember('nowhere', bob.profile.id)).rejects.toThrow(SessionError);
    expect(updated).not.toHaveBeenCalled();

    const session = await alice.sdk.removeGroupMember(group.id, bob.profile.id);
    expect(updated).toHaveBeenCalledWith(session);
    expect(session.group.members.map(({ id }) => id)).not.toContain(bob.profile.id);
  });

  it('names a member who has no keys', async () => {
    const { server, alice, bob, send } = await team();
    const claim = server.keyDirectory.claimKeys.bind(server.keyDirectory);
    jest.spyOn(server.keyDirectory, 'claimKeys').mockImplementation(async (id) =>
      id === bob.profile.id ? undefined : claim(id)
    );
    await expect(send(alice, 'hi')).rejects.toMatchObject({ details: { userId: bob.profile.id } });
  });
});

describe('group media', () => {
  const media: MediaAttachment = {
    type: MediaType.IMAGE,
    data: Buffer.from('image bytes').toString('base64'),
    metadata: { filename: 'holiday.png', mimeType: 'image/png', size: 11, thumbnail: 'dGh1bWI=' },
  };

  it('reaches every member and hides its details from the server', async () => {
    const storage = memoryStorage();
    const { alice, bob, carol, group } = await team({ storageProvider: storage.provider });
    const message = await alice.sdk.sendMediaMessage(await alice.sdk.loadGroup(group.id), 'look', media);
    for (const user of [bob, carol, alice]) {
      const result = await user.sdk.decryptMediaMessage(message, user.profile);
      expect(result).toMatchObject({ text: 'look', media: { data: media.data, metadata: media.metadata } });
    }
    const visible = JSON.stringify([message, ...storage.files]);
    for (const secret of ['holiday', 'image/png', 'dGh1bWI', media.data!]) expect(visible).not.toContain(secret);

    const [path, file] = [...storage.files][0]!;
    storage.files.set(path, { ...file, data: file.data.replace(/^./, (c) => (c === 'A' ? 'B' : 'A')) });
    await expect(bob.sdk.decryptMediaMessage(message, bob.profile)).rejects.toThrow(EncryptionError);
  });
});

describe('2.x group messages', () => {
  const legacy = (groupId: string, senderId: string): Message => ({
    id: 'old', senderId, groupId, timestamp: 1, type: 'text',
    ...encryptMessage('old message', Buffer.from(deriveGroupKey(groupId).key, 'base64')),
  });

  it('are refused by default, and readable when allowed', async () => {
    const strict = await team();
    await expect(strict.read(strict.bob, legacy(strict.group.id, strict.alice.profile.id))).rejects.toThrow(
      /readLegacyMessages/
    );
    const lenient = await team({ readLegacyMessages: true });
    const message = legacy(lenient.group.id, lenient.alice.profile.id);
    expect(await lenient.read(lenient.bob, message)).toBe('old message');
    await expect(lenient.read(lenient.bob, { ...message, ciphertext: 'AAAA' })).rejects.toThrow(EncryptionError);
  });
});
