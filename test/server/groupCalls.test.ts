import { createHmac } from 'node:crypto';
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { ChatServer, LiveKitRooms } from '../../src/server/index.js';
import type { CallRooms, ChatServerOptions } from '../../src/server/index.js';
import { NetworkError, serverGroupCalls, WebSocketClient } from '../../src/index.js';

const cleanUps: Array<() => Promise<void> | void> = [];
afterEach(async () => {
  for (const cleanUp of cleanUps.splice(0).reverse()) await cleanUp();
});

/** A media server that only remembers who is where */
class FakeRooms implements CallRooms {
  readonly people = new Map<string, Set<string>>();
  fails = false;
  enter(room: string, ...ids: string[]) { this.people.set(room, new Set(ids)); }
  createAccess(room: string, userId: string) { return { url: 'wss://media.example.com', token: `${userId} in ${room}` }; }
  async participants(room: string) {
    if (this.fails) throw new Error('media server down');
    return [...(this.people.get(room) ?? [])];
  }
  async remove(room: string, userId: string) { this.people.get(room)?.delete(userId); }
  readonly muted: string[] = [];
  async mute(_room: string, userId: string, source: string) { this.muted.push(`${userId} ${source}`); }
  readonly notes = new Map<string, string>();
  async note(room: string) {
    const note = this.notes.get(room);
    await new Promise((resolve) => setTimeout(resolve, 5));
    return note;
  }
  async setNote(room: string, note: string) { this.notes.set(room, note); }
  async close(room: string) { this.people.delete(room); this.notes.delete(room); }
}

async function setUp(options: Partial<ChatServerOptions> = {}) {
  const rooms = new FakeRooms();
  const groups = new Map([['family', ['alice', 'bob']]]);
  const errors: unknown[] = [];
  const server = await ChatServer.start({
    port: 0, host: '127.0.0.1', authenticate: (token) => ({ userId: token }), onError: (error) => errors.push(error),
    groupCalls: rooms, getGroupMembers: async (id) => groups.get(id), ...options,
  } as ChatServerOptions);
  cleanUps.push(() => server.close());
  const connect = async (userId: string) => {
    const client = new WebSocketClient(`ws://127.0.0.1:${server.port}`, { getToken: (id) => id });
    await client.connect(userId);
    cleanUps.push(() => client.disconnect());
    return serverGroupCalls(client);
  };
  return { rooms, groups, errors, server, connect };
}
const until = async (condition: () => boolean) => {
  for (let i = 0; i < 200 && !condition(); i++) await new Promise((resolve) => setTimeout(resolve, 10));
  expect(condition()).toBe(true);
};

describe('the call of a group', () => {
  it('can be joined by its members only', async () => {
    const { connect } = await setUp();
    const [alice, carol] = [await connect('alice'), await connect('carol')];
    expect(await alice.join('family')).toEqual({ url: 'wss://media.example.com', token: 'alice in chatly:family', isHost: false, serverTime: expect.any(Number) });
    const refused = { details: { code: 'forbidden' } };
    await expect(carol.join('family')).rejects.toMatchObject(refused);
    await expect(carol.participants('family')).rejects.toMatchObject(refused);
    // The same for a group that does not exist, so that carol cannot tell
    const [there, notThere] = await Promise.all(['family', 'nothing'].map((id) => carol.join(id).catch((error: Error) => error.message)));
    expect(there).toBe(notThere);
  });

  it('shows who is in it, but only members', async () => {
    const { rooms, connect } = await setUp();
    const alice = await connect('alice');
    expect(await alice.participants('family')).toEqual([]);
    rooms.enter('chatly:family', 'bob', 'stranger');
    expect(await alice.participants('family')).toEqual(['bob']);
  });

  it('loses a member who was removed from the group', async () => {
    const { rooms, groups, server, connect } = await setUp();
    await (await connect('bob')).join('family');
    rooms.enter('chatly:family', 'alice', 'bob');
    groups.set('family', ['alice']);
    await server.checkGroupCall('family');
    expect([...rooms.people.get('chatly:family')!]).toEqual(['alice']);
  });

  it('is looked at regularly, also when someone comes back with an old token', async () => {
    const { rooms, groups, connect } = await setUp({ heartbeatInterval: 30 });
    await (await connect('bob')).join('family');
    groups.set('family', ['alice']);
    rooms.enter('chatly:family', 'alice', 'bob');
    await until(() => !rooms.people.get('chatly:family')!.has('bob'));
    rooms.enter('chatly:family', 'alice', 'bob');
    await until(() => !rooms.people.get('chatly:family')!.has('bob'));
  });

  it('keeps everyone while the app or the media server fails', async () => {
    let fails = false;
    const { rooms, errors, connect } = await setUp({
      heartbeatInterval: 20,
      getGroupMembers: async () => {
        if (fails) throw new Error('database down');
        return ['alice', 'bob'];
      },
    });
    await (await connect('alice')).join('family');
    rooms.enter('chatly:family', 'alice', 'bob');
    fails = true;
    await until(() => errors.length >= 2);
    expect(rooms.people.get('chatly:family')!.size).toBe(2);
    fails = false;
    rooms.fails = true;
    const before = errors.length;
    await until(() => errors.length > before);
  });

  it('has limits, and does not say why something failed', async () => {
    const { rooms, connect } = await setUp();
    const alice = await connect('alice');
    rooms.fails = true;
    await expect(alice.participants('family')).rejects.toThrow('The request failed');
    for (let i = 0; i < 29; i++) await alice.join('family');
    await expect(alice.join('family')).rejects.toMatchObject({ details: { code: 'rate-limited' } });
  });
});

describe('a host of a call', () => {
  const withHost = async () => {
    const all = await setUp({ isCallHost: async (groupId, userId) => groupId === 'family' && ['alice', 'hannah'].includes(userId) });
    all.groups.set('family', ['alice', 'hannah', 'bob', 'carol']);
    all.rooms.enter('chatly:family', 'alice', 'hannah', 'bob', 'carol');
    const [alice, bob] = [await all.connect('alice'), await all.connect('bob')];
    return { ...all, alice, bob, people: () => [...(all.rooms.people.get('chatly:family') ?? [])] };
  };
  const forbidden = { details: { code: 'forbidden' } };

  it('is told so, and the server refuses everyone else', async () => {
    const { alice, bob, rooms, people } = await withHost();
    expect([(await alice.join('family')).isHost, (await bob.join('family')).isHost]).toEqual([true, false]);
    for (const control of [
      { type: 'mute', userId: 'alice', source: 'microphone' }, { type: 'mute', source: 'microphone' },
      { type: 'remove', userId: 'alice' }, { type: 'lock', isLocked: true }, { type: 'end' },
    ] as const) await expect(bob.control('family', control)).rejects.toMatchObject(forbidden);
    expect([rooms.muted, rooms.notes.size, people().length]).toEqual([[], 0, 4]);
  });

  it('has to be a member too', async () => {
    const { alice, groups } = await withHost();
    groups.set('family', ['bob']);
    await expect(alice.control('family', { type: 'end' })).rejects.toMatchObject(forbidden);
  });

  it('is nobody, unless the app says who', async () => {
    const { connect } = await setUp();
    await expect((await connect('alice')).control('family', { type: 'end' })).rejects.toMatchObject(forbidden);
  });

  it('mutes one, or all who are not hosts', async () => {
    const { alice, rooms } = await withHost();
    await alice.control('family', { type: 'mute', userId: 'bob', source: 'camera' });
    await alice.control('family', { type: 'mute', source: 'microphone' });
    expect(rooms.muted).toEqual(['bob camera', 'bob microphone', 'carol microphone']);
  });

  it('removes someone, who cannot come back, not even with an old token', async () => {
    const { alice, bob, rooms, server, people } = await withHost();
    await alice.control('family', { type: 'remove', userId: 'bob' });
    expect(people()).toEqual(['alice', 'hannah', 'carol']);
    await expect(bob.join('family')).rejects.toMatchObject(forbidden);
    rooms.enter('chatly:family', 'alice', 'bob');
    await server.checkGroupCall('family');
    expect(people()).toEqual(['alice']);
    // Until the call is over
    await alice.control('family', { type: 'end' });
    await bob.join('family');
  });

  it('locks a call for all but hosts', async () => {
    const { alice, bob, connect } = await withHost();
    await alice.control('family', { type: 'lock', isLocked: true });
    await expect(bob.join('family')).rejects.toMatchObject({ details: { code: 'locked' } });
    await (await connect('hannah')).join('family');
    await alice.control('family', { type: 'lock', isLocked: false });
    await bob.join('family');
  });

  it('says whether others may record, which is saved for those who come later', async () => {
    const { alice, bob, rooms } = await withHost();
    const isForbidden = () => JSON.parse(rooms.notes.get('chatly:family')!).isRecordingForbidden;
    await alice.control('family', { type: 'recording', isAllowed: false });
    expect(isForbidden()).toBe(true);
    await alice.control('family', { type: 'lock', isLocked: true });
    expect(isForbidden()).toBe(true);
    await expect(bob.control('family', { type: 'recording', isAllowed: true })).rejects.toMatchObject(forbidden);
    await expect(alice.control('family', { type: 'recording' } as never)).rejects.toMatchObject({ details: { code: 'invalid' } });
    await alice.control('family', { type: 'recording', isAllowed: true });
    expect(isForbidden()).toBe(false);
  });

  it('can only split a call in ways that make sense', async () => {
    const { alice, rooms } = await withHost();
    const open = (value: unknown) => alice.control('family', { type: 'open-breakouts', rooms: value } as never);
    const room = { name: 'Red', userIds: ['bob'] };
    for (const bad of [
      undefined, [], 'x', [null], [{ name: '', userIds: [] }], [{ name: 'x'.repeat(81), userIds: [] }], [{ name: 'Red' }], [{ name: 'Red', userIds: [5] }],
      [room, { name: 'Blue', userIds: ['bob'] }], // He cannot be in two
      Array(51).fill({ name: 'Red', userIds: [] }), [{ name: 'Red', userIds: Array.from({ length: 501 }, (_, i) => `u${i}`) }],
    ]) await expect(open(bad)).rejects.toMatchObject({ details: { code: 'invalid' } });
    for (const delay of [-1, 3600_001, '5', undefined]) await expect(alice.control('family', { type: 'close-breakouts', delay } as never)).rejects.toMatchObject({ details: { code: 'invalid' } });
    expect(rooms.notes.size).toBe(0);
    await open([room]);
    const { breakouts } = JSON.parse(rooms.notes.get('chatly:family')!);
    expect(breakouts).toEqual({ rooms: [{ ...room, id: expect.stringMatching(/^[\w-]{36}$/) }] });
    await expect(alice.control('family', { type: 'mute', source: 'microphone', roomId: 'other' })).rejects.toThrow('no such room');
  });

  it('gives access to a breakout room only to those who belong there', async () => {
    const { alice, bob, connect, rooms } = await withHost();
    await alice.control('family', { type: 'open-breakouts', rooms: [{ name: 'Red', userIds: ['bob', 'stranger'] }] });
    const { id } = (JSON.parse(rooms.notes.get('chatly:family')!) as { breakouts: { rooms: [{ id: string }] } }).breakouts.rooms[0];
    expect(await bob.joinBreakout('family', id)).toEqual({ url: 'wss://media.example.com', token: `bob in chatly-breakout:${id}` });
    await alice.joinBreakout('family', id);
    for (const name of ['carol', 'stranger']) await expect((await connect(name)).joinBreakout('family', id)).rejects.toMatchObject(forbidden);
    await alice.control('family', { type: 'remove', userId: 'bob' });
    await expect(bob.joinBreakout('family', id)).rejects.toMatchObject(forbidden);
  });

  it('does not undo what another host does at the same time', async () => {
    const { alice, rooms, connect } = await withHost();
    const hannah = await connect('hannah');
    await Promise.all([
      alice.control('family', { type: 'remove', userId: 'bob' }), hannah.control('family', { type: 'remove', userId: 'carol' }),
      hannah.control('family', { type: 'lock', isLocked: true }),
    ]);
    const { isLocked, removed } = JSON.parse(rooms.notes.get('chatly:family')!);
    expect([isLocked, removed.sort()]).toEqual([true, ['bob', 'carol']]);
  });

  it('can only do what there is', async () => {
    const { alice, rooms, people } = await withHost();
    for (const control of [
      undefined, null, 'end', {}, { type: 'unmute', userId: 'bob', source: 'microphone' }, { type: 'mute', userId: 'bob' },
      { type: 'mute', userId: 5, source: 'camera' }, { type: 'mute', source: 'speakers' }, { type: 'remove' }, { type: 'lock', isLocked: 'yes' },
    ]) await expect(alice.control('family', control as never)).rejects.toMatchObject({ details: { code: 'invalid' } });
    expect([rooms.muted, people().length]).toEqual([[], 4]);
  });

  it('a note that was damaged locks nobody out', async () => {
    const { bob, rooms } = await withHost();
    for (const note of ['x', 'null', '{"removed":"bob","isLocked":1}']) {
      rooms.notes.set('chatly:family', note);
      await bob.join('family');
    }
  });
});

describe('guests', () => {
  const withGuest = async (options: Partial<ChatServerOptions> = {}) => {
    const all = await setUp({ isCallHost: (_, userId) => userId === 'alice', ...options });
    all.rooms.enter('chatly:family', 'alice', 'bob');
    const [alice, bob, gina] = [await all.connect('alice'), await all.connect('bob'), await all.connect('gina')];
    const link = await alice.createLink('family');
    return { ...all, alice, bob, gina, link };
  };

  it('get access only after a host let them in, and nobody else in their name', async () => {
    const { alice, bob, gina, link, rooms } = await withGuest();
    expect(await gina.knock(link.id, 'Gina')).toEqual({ status: 'waiting' });
    await expect(gina.join('family')).rejects.toMatchObject({ details: { code: 'forbidden' } });
    await expect(gina.participants('family')).rejects.toMatchObject({ details: { code: 'forbidden' } });
    await expect(bob.control('family', { type: 'admit', userId: 'gina' })).rejects.toThrow('Only a host');
    await expect(alice.control('family', { type: 'admit', userId: 'stranger' })).rejects.toThrow('not waiting');
    await alice.control('family', { type: 'admit', userId: 'gina' });
    expect(await gina.knock(link.id, 'Gina')).toEqual({
      status: 'admitted', groupId: 'family', introducerId: 'alice', url: 'wss://media.example.com', token: 'gina in chatly:family', serverTime: expect.any(Number),
    });
    rooms.enter('chatly:family', 'bob'); // The host left
    expect(await gina.knock(link.id, 'Gina')).toMatchObject({ introducerId: 'bob' });
  });

  it('are put out when they are alone, or were removed', async () => {
    const { alice, gina, link, rooms, server } = await withGuest();
    await gina.knock(link.id, 'Gina');
    await alice.control('family', { type: 'admit', userId: 'gina' });
    const left = async (...people: string[]) => {
      rooms.enter('chatly:family', ...people);
      await server.checkGroupCall('family');
      return [...rooms.people.get('chatly:family')!];
    };
    expect(await left('bob', 'gina', 'stranger')).toEqual(['bob', 'gina']);
    expect(await left('gina')).toEqual([]);
    rooms.enter('chatly:family', 'alice', 'gina');
    await alice.control('family', { type: 'remove', userId: 'gina' });
    expect(await left('bob', 'gina')).toEqual(['bob']);
    await expect(gina.knock(link.id, 'Gina')).rejects.toThrow('did not let you in');
  });

  it('exchange keys with those in the call, and nothing else, if canSend does not allow it', async () => {
    const { alice, gina, link, server } = await withGuest({ canSend: async (from, to) => from !== 'gina' && to !== 'gina' });
    const client = async (userId: string) => {
      const one = new WebSocketClient(`ws://127.0.0.1:${server.port}`, { getToken: (id) => id });
      await one.connect(userId);
      cleanUps.push(() => one.disconnect());
      return one;
    };
    const [a, g] = [await client('alice'), await client('gina')];
    let number = 0;
    const send = (from: string, to: string, type: 'system' | 'text' = 'system') => (from === 'gina' ? g : a)
      .send({ id: `m${number++}`, senderId: from, receiverId: to, ciphertext: 'chatly3.x', iv: '', timestamp: 1, type });
    const refused = { details: { code: 'forbidden' } };
    await gina.knock(link.id, 'Gina');
    await alice.join('family');
    await expect(send('gina', 'alice')).rejects.toMatchObject(refused);
    await expect(send('alice', 'gina')).rejects.toMatchObject(refused);
    await alice.control('family', { type: 'admit', userId: 'gina' });
    await gina.knock(link.id, 'Gina');
    await send('gina', 'alice');
    await send('alice', 'gina');
    await expect(send('gina', 'alice', 'text')).rejects.toMatchObject(refused);
    await expect(send('gina', 'stranger')).rejects.toMatchObject(refused);
    await alice.control('family', { type: 'remove', userId: 'gina' });
    await expect(send('gina', 'alice')).rejects.toMatchObject(refused);
  });

  it('have a name of one line that does not trick anyone', async () => {
    const { gina, link } = await withGuest();
    for (const name of ['', ' ', 'x'.repeat(81), 'a\nb', 'a\u202Eb', 5]) {
      await expect(gina.knock(link.id, name as string)).rejects.toMatchObject({ details: { code: 'invalid' } });
    }
    await gina.knock(link.id, 'Ĝiná 👩‍👧 می‌خواهم');
  });

  it('cannot fill the waiting room, or make links that never end', async () => {
    const { alice, gina, link, rooms } = await withGuest();
    const waiting = Array.from({ length: 50 }, (_, i) => ({ userId: `u${i}`, name: 'x', at: Date.now() }));
    rooms.notes.set('chatly:family', JSON.stringify({ waiting }));
    await expect(gina.knock(link.id, 'Gina')).rejects.toMatchObject({ details: { code: 'rate-limited' } });
    rooms.notes.set('chatly:family', JSON.stringify({ waiting: waiting.map((one) => ({ ...one, at: one.at - 60_000 })) }));
    await gina.knock(link.id, 'Gina');
    for (const lifetime of [0, -1, Infinity, 1e12, 'x']) {
      await expect(alice.createLink('family', { lifetime: lifetime as number })).rejects.toMatchObject({ details: { code: 'invalid' } });
    }
  });

  it('cannot use a link of another group, or revoke it', async () => {
    const { alice, connect, groups, link } = await withGuest();
    groups.set('work', ['alice', 'carol']);
    await alice.revokeLink('work', link.id);
    expect(await alice.links('family')).toHaveLength(1);
    expect(await alice.links('work')).toEqual([]);
    groups.delete('family'); // The group is gone, and so is its link
    await expect((await connect('gina2')).knock(link.id, 'Gina')).rejects.toThrow('not valid');
  });
});

it('the client does not accept a nonsensical answer to a guest', async () => {
  for (const answer of [undefined, {}, { status: 'x' }, { status: 'member' }, { status: 'admitted', groupId: 'g', introducerId: 'a', url: 'http://x', token: 't' }, { status: 'admitted', groupId: 'g', url: 'wss://x', token: 't' }]) {
    await expect(serverGroupCalls({ request: async () => answer }).knock('id', 'Gina')).rejects.toThrow(NetworkError);
  }
});

it('group calls need to know the members, and are off by default', async () => {
  await expect(ChatServer.start({ port: 0, authenticate: () => undefined, groupCalls: new FakeRooms() })).rejects.toThrow('getGroupMembers');
  const { connect } = await setUp({ groupCalls: undefined } as unknown as Partial<ChatServerOptions>);
  await expect((await connect('alice')).join('family')).rejects.toMatchObject({ details: { code: 'invalid' } });
});

it('the client does not accept nonsense from the server', async () => {
  for (const answer of [undefined, null, {}, { url: 'javascript:x', token: 't' }, { url: 'wss://x' }, { url: 5, token: 5 }]) {
    await expect(serverGroupCalls({ request: async () => answer }).join('family')).rejects.toThrow(NetworkError);
  }
  for (const [answer, expected] of [[null, []], [{ participants: 'x' }, []], [{ participants: ['a', 5, null] }, ['a']]]) {
    expect(await serverGroupCalls({ request: async () => answer }).participants('family')).toEqual(expected);
  }
});

describe('LiveKitRooms', () => {
  const read = (token: string) => {
    const [head, claims, signature] = token.split('.') as [string, string, string];
    expect(signature).toBe(createHmac('sha256', 'secret').update(`${head}.${claims}`).digest('base64url'));
    expect(JSON.parse(Buffer.from(head, 'base64url').toString())).toEqual({ alg: 'HS256', typ: 'JWT' });
    return JSON.parse(Buffer.from(claims, 'base64url').toString());
  };
  /** Answers like the API of LiveKit */
  const start = async (answer: (method: string, body: Record<string, unknown>) => [number, unknown]) => {
    const requests: Array<{ url: string; body: Record<string, unknown>; claims: Record<string, any> }> = [];
    const http = createServer(async (request, response) => {
      let text = '';
      for await (const chunk of request) text += chunk;
      const body = JSON.parse(text);
      requests.push({ url: request.url!, body, claims: read(request.headers.authorization!.replace('Bearer ', '')) });
      const [status, result] = answer(request.url!.split('/').pop()!, body);
      response.writeHead(status, { 'Content-Type': 'application/json' }).end(JSON.stringify(result));
    });
    await new Promise<void>((resolve) => http.listen(0, '127.0.0.1', resolve));
    cleanUps.push(() => new Promise<void>((resolve) => http.close(() => resolve())));
    const url = `ws://127.0.0.1:${(http.address() as AddressInfo).port}`;
    return { requests, rooms: new LiveKitRooms({ url, apiKey: 'key', apiSecret: 'secret' }) };
  };

  it('gives a token for one user and one room, for a minute', () => {
    const { url, token } = new LiveKitRooms({ url: 'wss://live.example.com', apiKey: 'key', apiSecret: 'secret' }).createAccess('room', 'alice');
    const { exp, nbf, ...claims } = read(token);
    expect(url).toBe('wss://live.example.com');
    expect(exp - Date.now() / 1000).toBeLessThanOrEqual(60);
    expect(nbf).toBeLessThan(Date.now() / 1000);
    expect(claims).toEqual({
      iss: 'key', sub: 'alice',
      video: { room: 'room', roomJoin: true, canPublish: true, canSubscribe: true, canPublishData: true, canUpdateOwnMetadata: false },
    });
  });

  it('lists and removes people with a token for that room only', async () => {
    const { requests, rooms } = await start((method) => method === 'ListParticipants'
      ? [200, { participants: [{ identity: 'alice', state: 'ACTIVE' }, { identity: 'bob', state: 'DISCONNECTED' }] }]
      : [200, {}]);
    expect(await rooms.participants('room')).toEqual(['alice']);
    await rooms.remove('room', 'alice');
    expect(requests.map(({ url, body }) => [url, body])).toEqual([
      ['/twirp/livekit.RoomService/ListParticipants', { room: 'room' }],
      ['/twirp/livekit.RoomService/RemoveParticipant', { room: 'room', identity: 'alice' }],
    ]);
    expect(requests[0]!.claims).toMatchObject({ video: { room: 'room', roomAdmin: true } });
    expect(requests[0]!.claims.video.roomJoin).toBeUndefined();
  });

  it('mutes only what is meant, and cannot turn anything on', async () => {
    const tracks = [
      { sid: 'mic', source: 'MICROPHONE' }, { sid: 'cam', source: 'CAMERA', muted: true },
      { sid: 'screen', source: 'SCREEN_SHARE' }, { sid: 'sound', source: 'SCREEN_SHARE_AUDIO', muted: false },
    ];
    const { requests, rooms } = await start((method) => method === 'ListParticipants' ? [200, { participants: [{ identity: 'bob', tracks }] }] : [200, {}]);
    const muted = async (userId: string, source: 'microphone' | 'camera' | 'screen') => {
      requests.length = 0;
      await rooms.mute('room', userId, source);
      return requests.slice(1).map(({ body }) => body);
    };
    const request = (sid: string) => ({ room: 'room', identity: 'bob', track_sid: sid, muted: true });
    expect(await muted('bob', 'microphone')).toEqual([request('mic')]);
    expect(await muted('bob', 'camera')).toEqual([]);
    expect(await muted('bob', 'screen')).toEqual([request('screen'), request('sound')]);
    expect(await muted('nobody', 'screen')).toEqual([]);
  });

  it('keeps a note with a room, and closes it', async () => {
    const { requests, rooms } = await start((method, body) => method === 'ListRooms'
      ? [200, { rooms: (body as unknown as { names: string[] }).names[0] === 'room' ? [{ metadata: 'note' }] : [] }] : [200, {}]);
    expect([await rooms.note('room'), await rooms.note('gone')]).toEqual(['note', undefined]);
    await rooms.setNote('room', 'new');
    await rooms.close('room');
    expect(requests.slice(2).map(({ url, body, claims }) => [url.split('/').at(-1), body, claims.video])).toEqual([
      ['UpdateRoomMetadata', { room: 'room', metadata: 'new' }, { room: 'room', roomAdmin: true }],
      ['DeleteRoom', { room: 'room' }, { roomCreate: true }],
    ]);
  });

  it('treats a room that is not there as empty, and reports other failures without the secret', async () => {
    const { rooms } = await start((_method, { room }) => room === 'gone' ? [404, { code: 'not_found' }] : [401, { code: 'unauthenticated' }]);
    expect(await rooms.participants('gone')).toEqual([]);
    await rooms.remove('gone', 'alice');
    const error = await rooms.participants('room').catch((failed: Error) => failed);
    expect(String(error)).toBe('Error: LiveKit refused ListParticipants with status 401');
  });

  it('refuses options that cannot work', () => {
    expect(() => new LiveKitRooms({ url: 'https://x', apiKey: 'k', apiSecret: 's' })).toThrow('wss://');
    expect(() => new LiveKitRooms({ url: 'wss://x', apiKey: 'k', apiSecret: '' })).toThrow('apiSecret');
  });
});
