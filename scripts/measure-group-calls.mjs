// Measures how long the keys of a group call take, with the real server, its limits and the
// real encryption. Only the media server is replaced, by one that carries no media.
// Everyone runs in this one process, so separate devices are faster. Build first.
//
//   node scripts/measure-group-calls.mjs [people ...]
import { CallManager } from '../dist/calls/index.js';
import {
  ChatSDK, InMemoryGroupStore, InMemoryKeyDirectory, InMemoryKeyStore, InMemoryMessageStore, InMemoryUserStore,
  LogLevel, serverGroupCalls, ServerKeyDirectory, WebSocketClient,
} from '../dist/index.js';
import { ChatServer } from '../dist/server/index.js';

globalThis.RTCPeerConnection = class {};
globalThis.MediaStream = class { getTracks() { return []; } };
const sizes = process.argv.length > 2 ? process.argv.slice(2).map(Number) : [10, 25, 50];
const wait = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

/** Knows who is there and which keys they have, and nothing else */
class Rooms {
  people = new Map();
  createAccess(_room, userId) { return { url: 'ws://media', token: userId }; }
  async participants() { return [...this.people.keys()]; }
  async remove() {}
  async note() {}
  isSupported() { return true; }
  async join({ userId, handlers }) {
    const person = { handlers, keys: new Map(), own: undefined };
    for (const [id, other] of this.people) {
      other.handlers.joined(userId);
      handlers.joined(id);
    }
    this.people.set(userId, person);
    handlers.connected(true);
    return {
      setTrack: async () => {},
      setQuality() {},
      sendData: async () => {},
      setKey: async (id, index, key) => {
        const text = Buffer.from(key).toString('hex');
        person.keys.set(id, (person.keys.get(id) ?? new Set()).add(text));
        if (id === userId) person.own = text;
      },
      leave: async () => {
        this.people.delete(userId);
        for (const other of this.people.values()) other.handlers.left(userId);
      },
    };
  }
  /** Whether everyone can decrypt what everyone sends now */
  get isComplete() {
    const all = [...this.people];
    return all.every(([, listener]) => all.every(([id, { own }]) => listener.keys.get(id)?.has(own)));
  }
}

async function measure(size) {
  const rooms = new Rooms();
  const members = [];
  const server = await ChatServer.start({
    port: 0, host: '127.0.0.1', keyDirectory: new InMemoryKeyDirectory(), authenticate: (token) => ({ userId: token }),
    getGroupMembers: async () => members, groupCalls: rooms,
  });
  let signals = 0;
  const groupStore = new InMemoryGroupStore();
  const users = [];
  for (let i = 0; i < size; i++) {
    const transport = new WebSocketClient(`ws://127.0.0.1:${server.port}`, { getToken: (id) => id });
    const send = transport.send.bind(transport);
    transport.send = (message) => { signals++; return send(message); };
    const sdk = new ChatSDK({
      transport, keyStore: new InMemoryKeyStore(), keyDirectory: new ServerKeyDirectory(transport), groupStore,
      userStore: new InMemoryUserStore(), messageStore: new InMemoryMessageStore(), logLevel: LogLevel.NONE,
    });
    sdk.on('error', () => {});
    const profile = await sdk.createUser(`user${i}`);
    await sdk.setCurrentUser(profile);
    await sdk.publishKeys();
    members.push(profile.id);
    users.push({ sdk, profile, calls: new CallManager(sdk, { mediaServer: rooms, groupCalls: serverGroupCalls(transport) }) });
  }
  const { group } = await users[0].sdk.createGroup('group', users.map(({ profile }) => profile));
  /** Until everyone has all keys, which must be new ones, and it stays that way */
  const complete = async (action) => {
    const before = new Set([...rooms.people.values()].map(({ own }) => own));
    const isNew = () => [...rooms.people.values()].every(({ own }) => !before.has(own));
    const start = performance.now();
    signals = 0;
    await action();
    let since;
    for (;;) {
      if (rooms.isComplete && isNew()) since ??= performance.now();
      else since = undefined;
      if (since && performance.now() - since > 4000) break;
      if (performance.now() - start > 180_000) return 'never';
      await wait(20);
    }
    return `${((since - start) / 1000).toFixed(1)} s, ${signals} signals`;
  };
  const late = users.at(-1);
  const all = await complete(() => Promise.all(users.slice(0, -1).map(({ calls }) => calls.joinGroupCall(group.id))));
  await wait(12_000); // So that the limits do not count what was before
  const one = await complete(() => late.calls.joinGroupCall(group.id));
  await wait(12_000);
  const left = await complete(async () => late.calls.activeGroupCall.leave());
  console.log(`${size} people: all at once ${all} | one more comes ${one} | one leaves ${left}`);
  await Promise.all(users.map(async ({ calls, sdk }) => { await calls.close(); await sdk.disconnect(); }));
  await server.close();
}

for (const size of sizes) await measure(size);
process.exit(0);
