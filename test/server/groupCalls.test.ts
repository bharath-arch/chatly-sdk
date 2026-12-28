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
    expect(await alice.join('family')).toEqual({ url: 'wss://media.example.com', token: 'alice in chatly:family' });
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
      video: { room: 'room', roomJoin: true, canPublish: true, canSubscribe: true, canPublishData: false, canUpdateOwnMetadata: false },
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
