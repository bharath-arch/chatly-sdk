import { GroupData } from '../src/calls/groupData.js';

const key = (byte: number) => new Uint8Array(32).fill(byte);
const settle = () => new Promise((resolve) => setTimeout(resolve, 60));

function setUp() {
  const wire: Uint8Array[] = [];
  const user = (userId: string, groupId = 'group') => {
    const seen: Array<[string, unknown]> = [];
    const data = new GroupData({
      groupId, userId, send: async (bytes) => void wire.push(bytes), received: (id, content) => seen.push([id, content]),
    });
    return { data, seen };
  };
  return { wire, user, alice: user('alice'), bob: user('bob') };
}

describe('messages in a group call', () => {
  it('arrive in order, and look different each time', async () => {
    const { wire, alice, bob } = setUp();
    alice.data.setKey('alice', 3, key(1));
    bob.data.setKey('alice', 3, key(1));
    for (const text of ['secret', 'secret', 'last']) await alice.data.send({ text });
    for (const bytes of wire) bob.data.receive('alice', bytes);
    await settle();
    expect(bob.seen).toEqual(['secret', 'secret', 'last'].map((text) => ['alice', { text }]));
    expect(Buffer.from(wire[0]!).toString('hex')).not.toBe(Buffer.from(wire[1]!).toString('hex'));
    expect(Buffer.concat(wire).toString()).not.toContain('secret');
  });

  it('are refused if any part was changed', async () => {
    const { wire, alice, bob } = setUp();
    alice.data.setKey('alice', 0, key(1));
    for (let i = 0; i < 16; i++) bob.data.setKey('alice', i, key(i === 0 ? 1 : 9));
    await alice.data.send({ text: 'x' });
    const [bytes] = wire as [Uint8Array];
    for (let i = 0; i < bytes.length; i++) bob.data.receive('alice', bytes.map((byte, at) => (at === i ? byte ^ 1 : byte)));
    for (const length of [0, 1, 2, 13, 14, 20]) bob.data.receive('alice', bytes.slice(0, length));
    await settle();
    expect(bob.seen).toEqual([]);
    bob.data.receive('alice', bytes);
    await settle();
    expect(bob.seen).toHaveLength(1);
  });

  it('cannot be passed off as from someone else, from another group, or as new', async () => {
    const { wire, user, alice, bob } = setUp();
    const elsewhere = user('bob', 'other group');
    alice.data.setKey('alice', 0, key(1));
    for (const { data } of [bob, elsewhere]) for (const id of ['alice', 'carol']) data.setKey(id, 0, key(1));
    await alice.data.send({ text: 'one' });
    await alice.data.send({ text: 'two' });
    const [one, two] = wire as [Uint8Array, Uint8Array];
    bob.data.receive('carol', one);
    elsewhere.data.receive('alice', one);
    for (const bytes of [two, two, one]) bob.data.receive('alice', bytes);
    await settle();
    expect(elsewhere.seen).toEqual([]);
    expect(bob.seen).toEqual([['alice', { text: 'two' }]]);
  });

  it('are not accepted without encryption, which is what the media server could send', async () => {
    const { bob } = setUp();
    bob.data.setKey('alice', 0, key(1));
    const plain = new TextEncoder().encode(JSON.stringify({ number: 1, content: { text: 'fake' } }));
    bob.data.receive('alice', plain);
    bob.data.receive('alice', new Uint8Array([1, 0, ...new Uint8Array(12), ...plain]));
    await settle();
    expect(bob.seen).toEqual([]);
  });

  it('wait for a key that comes a little later, but not for long and not many', async () => {
    const { wire, alice, bob } = setUp();
    alice.data.setKey('alice', 0, key(1));
    for (let i = 0; i < 30; i++) await alice.data.send({ i });
    for (const bytes of wire) bob.data.receive('alice', bytes);
    await settle();
    bob.data.setKey('alice', 0, key(1));
    await settle();
    expect(bob.seen.map(([, content]) => (content as { i: number }).i)).toEqual(Array.from({ length: 20 }, (_, i) => i + 10));
  });

  it('need a key, and have a limit', async () => {
    const { alice } = setUp();
    await expect(alice.data.send({})).rejects.toThrow('no key');
    alice.data.setKey('alice', 0, key(1));
    await expect(alice.data.send({ text: 'x'.repeat(20_000) })).rejects.toThrow('too long');
    await alice.data.send({ text: 'still works' });
  });

  it('use another key than the media', async () => {
    const { wire, alice } = setUp();
    alice.data.setKey('alice', 0, key(1));
    await alice.data.send({ text: 'x' });
    const direct = await crypto.subtle.importKey('raw', key(1), 'AES-GCM', false, ['decrypt']);
    const [bytes] = wire as [Uint8Array];
    await expect(crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: bytes.slice(2, 14), additionalData: new TextEncoder().encode('["chatly-call-data","group","alice"]') }, direct, bytes.slice(14)
    )).rejects.toThrow();
  });
});
