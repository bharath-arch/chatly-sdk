import { createHmac } from 'node:crypto';
import { ChatServer, createTurnServer } from '../../src/server/index.js';
import type { ChatServerOptions } from '../../src/server/index.js';
import { serverIceServers, WebSocketClient } from '../../src/index.js';

let server: ChatServer;
let client: WebSocketClient;
const errors: unknown[] = [];
async function connect(options: Partial<ChatServerOptions>) {
  server = await ChatServer.start({
    port: 0, host: '127.0.0.1', authenticate: (token) => ({ userId: token }), onError: (error) => errors.push(error), ...options,
  } as ChatServerOptions);
  client = new WebSocketClient(`ws://127.0.0.1:${server.port}`, { getToken: (id) => id });
  await client.connect('alice');
  return serverIceServers(client);
}
afterEach(async () => {
  await client.disconnect();
  await server.close();
  errors.length = 0;
});

describe('STUN and TURN servers', () => {
  it('are chosen by the app for each user', async () => {
    const getIceServers = jest.fn((userId: string) => [{ urls: `stun:${userId}.example.com` }]);
    const ask = await connect({ getIceServers });
    expect(await ask()).toEqual([{ urls: 'stun:alice.example.com' }]);
    expect(getIceServers).toHaveBeenCalledWith('alice');
  });

  it('are empty if the server has none', async () => {
    expect(await (await connect({}))()).toEqual([]);
  });

  it('are limited, so that nobody collects passwords', async () => {
    const ask = await connect({ getIceServers: () => [] });
    for (let i = 0; i < 20; i++) await ask();
    await expect(ask()).rejects.toMatchObject({ details: { code: 'rate-limited', retryAfter: expect.any(Number) } });
  });

  it('do not tell the client why the app failed', async () => {
    const ask = await connect({ getIceServers: () => { throw new Error('secret detail'); } });
    await expect(ask()).rejects.toThrow('The request failed');
    expect(errors).toHaveLength(1);
  });

  it('get a password that expires, and does not name the user', async () => {
    const ask = await connect({ getIceServers: () => [createTurnServer({ urls: 'turn:example.com', secret: 'shared', lifetime: 60 })] });
    const [turn] = (await ask()) as [{ urls: string; username: string; credential: string }];
    const [expires, name] = turn.username.split(':') as [string, string];
    expect(Number(expires) - Date.now() / 1000).toBeGreaterThan(55);
    expect(Number(expires) - Date.now() / 1000).toBeLessThanOrEqual(60);
    expect(name).not.toContain('alice');
    expect(turn.credential).toBe(createHmac('sha1', 'shared').update(turn.username).digest('base64'));
    expect(JSON.stringify(turn)).not.toContain('shared');
    expect((await ask())[0]).not.toEqual(turn);
  });

  it('refuse options that would make calls unsafe', async () => {
    await connect({});
    expect(() => createTurnServer({ urls: 'turn:x', secret: '' })).toThrow('secret');
    expect(() => createTurnServer({ urls: 'turn:x', secret: 'x', lifetime: NaN })).toThrow('lifetime');
  });
});
