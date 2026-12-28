import { CallManager } from '../src/calls/callManager.js';
import type { CallManagerOptions } from '../src/calls/callManager.js';
import type { Call } from '../src/calls/call.js';
import type { GroupCall } from '../src/calls/groupCall.js';
import { parseCallSignal } from '../src/calls/signals.js';
import { ConfigError, IdentityChangedError, NetworkError } from '../src/index.js';
import type { ChatSDKConfig, Message } from '../src/index.js';
import { newServer, newUser, reinstall } from './helpers/devices.js';
import { FakeMediaServer } from './helpers/mediaServer.js';
import { Network } from './helpers/network.js';
import { closeAll, fakeTimers, pass, until } from './helpers/time.js';
import { FakePeer, installDevices, installWebRTC } from './helpers/webrtc.js';

const open: Array<{ close(): Promise<void> }> = [];
beforeEach(() => {
  installWebRTC();
  FakePeer.network = false;
  fakeTimers();
});
afterEach(() => closeAll(open));

async function setUp(names: string[], config: Record<string, Partial<ChatSDKConfig>> = {}) {
  const network = new Network();
  const server = newServer();
  const media = new FakeMediaServer();
  const user = async (name: string, options: Partial<CallManagerOptions> = {}) => {
    const device = await newUser(server, name, { transport: network.transport(), deliveryReceipts: false, ...config[name] });
    const { id } = device.profile;
    const calls = new CallManager(device.sdk, { mediaServer: media, groupCalls: media.directory(id), ...options });
    open.push({ close: async () => { await calls.close(); await device.sdk.disconnect(); } });
    const unreachable: Array<[string, unknown]> = [];
    const join = async () => {
      const call = await calls.joinGroupCall(groupId);
      call.on('unreachable', (contactId: string, error: unknown) => unreachable.push([contactId, error]));
      return call;
    };
    return { ...device, id, calls, join, unreachable };
  };
  const users = await Promise.all(names.map((name) => user(name)));
  const session = await users[0]!.sdk.createGroup('group', users.map(({ profile }) => profile));
  const groupId = session.group.id;
  const roomOf = ({ id }: { id: string }) => media.find(groupId, id)!;
  const hears = (listener: { id: string }, speaker: { id: string }) => media.canHear(roomOf(listener), roomOf(speaker));
  return { network, server, media, user, users, groupId, roomOf, hears };
}
type User = Awaited<ReturnType<Awaited<ReturnType<typeof setUp>>['user']>>;
const everyoneHears = (users: User[], hears: (a: User, b: User) => boolean) =>
  users.every((a) => users.every((b) => a === b || hears(a, b)));

describe('a group call', () => {
  it('lets everyone hear and see everyone', async () => {
    installDevices();
    const { users, hears } = await setUp(['alice', 'bob', 'carol']);
    const calls: GroupCall[] = [];
    for (const { join } of users) calls.push(await join());
    await until(() => everyoneHears(users as User[], hears));
    await until(() => calls.every(({ participants }) => participants.length === 2 && participants.every(({ hasKey }) => hasKey)));
    const [alice, bob] = users as [User, User];
    const bobSeen = calls[0]!.participants.find(({ userId }) => userId === bob.id)!;
    const changes: unknown[] = [];
    calls[0]!.on('participant', (participant) => changes.push(participant));
    await calls[1]!.local.turnOnMicrophone();
    await calls[1]!.screen.start();
    expect(bobSeen.media).toEqual({ microphone: true, camera: false, screen: true, screenAudio: true });
    expect(bobSeen.streams.microphone.getTracks()).toEqual([calls[1]!.local.microphoneTrack]);
    expect(bobSeen.streams.screen.getTracks()).toHaveLength(2);
    expect(changes).toContain(bobSeen);
    await calls[1]!.screen.stop();
    expect(bobSeen.streams.screen.getTracks()).toEqual([]);
    expect(alice.calls.activeGroupCall).toBe(calls[0]);
  });

  it('gives everyone a key of their own, and never shows one to the server', async () => {
    const { network, users, hears, roomOf } = await setUp(['alice', 'bob']);
    for (const { join } of users) await join();
    await until(() => everyoneHears(users as User[], hears));
    const used = users.flatMap((user) => roomOf(user).used);
    expect(new Set(used).size).toBe(used.length);
    const seen = JSON.stringify(network.sent);
    for (const key of used) {
      expect(seen).not.toContain(key);
      expect(seen).not.toContain(Buffer.from(key, 'hex').toString('base64'));
    }
  });

  it('gives those who come later nothing to decrypt what was said before', async () => {
    const { users, hears, roomOf } = await setUp(['alice', 'bob', 'carol']);
    const [alice, bob, carol] = users as [User, User, User];
    for (const { join } of [alice, bob]) await join();
    await until(() => hears(bob, alice) && hears(alice, bob));
    const before = [...roomOf(alice).used, ...roomOf(bob).used];
    await carol.join();
    await until(() => everyoneHears([alice, bob, carol], hears));
    const known = [...roomOf(carol).keysOf.values()].flatMap((keys) => [...keys.values()]);
    expect(known.filter((key) => before.includes(key))).toEqual([]);
  });

  it('changes the keys when someone leaves', async () => {
    const { media, users, hears, roomOf } = await setUp(['alice', 'bob', 'carol']);
    const [alice, bob, carol] = users as [User, User, User];
    const calls = [await alice.join(), await bob.join(), await carol.join()];
    await until(() => everyoneHears([alice, bob, carol], hears));
    const carolsRoom = roomOf(carol); // She keeps all she knows
    calls[2]!.leave();
    expect(calls[2]!.endReason).toBe('left');
    await until(() => !media.canHear(carolsRoom, roomOf(alice)) && !media.canHear(carolsRoom, roomOf(bob)));
    await until(() => hears(alice, bob) && hears(bob, alice));
    expect(calls[0]!.participants.map(({ userId }) => userId)).toEqual([bob.id]);
  });

  it('changes the keys when someone is removed from the group, even if the media server keeps them', async () => {
    const { media, users, hears, roomOf, groupId } = await setUp(['alice', 'bob', 'carol']);
    const [alice, bob, carol] = users as [User, User, User];
    const call = await alice.join();
    for (const { join } of [bob, carol]) await join();
    await until(() => everyoneHears([alice, bob, carol], hears));
    await alice.sdk.removeGroupMember(groupId, carol.id);
    await until(() => !media.canHear(roomOf(carol), roomOf(alice)));
    expect(call.participants.map(({ userId }) => userId)).toEqual([bob.id]);
    await pass(35); // Bob's app was not told, and notices by itself
    expect(hears(carol, bob)).toBe(false);
    expect(hears(alice, bob)).toBe(true);
  });

  it('makes one new key when many people come at once', async () => {
    const { users, hears, roomOf } = await setUp(['alice', 'bob', 'carol', 'dave', 'erin']);
    await (users[0] as User).join();
    await Promise.all(users.slice(1).map(({ join }) => join()));
    await until(() => everyoneHears(users as User[], hears));
    expect(roomOf(users[0]!).used).toHaveLength(2); // The first one, and one for all
  });
});

describe('people who are not supposed to be there', () => {
  it('get no key and are not shown, whatever the media server says', async () => {
    const { media, network, users, groupId, roomOf, user } = await setUp(['alice', 'bob']);
    const [alice] = users as [User, User];
    const call = await alice.join();
    const mallory = await user('mallory');
    await media.join({
      url: `wss://media/${groupId}`, token: `token for ${mallory.id}`, userId: mallory.id, iceServers: [], relayOnly: false,
      handlers: { joined() {}, left() {}, media() {}, connected() {}, ended() {} },
    });
    // And she offers a key, to be heard
    await mallory.sdk.sendCallSignal(mallory.id, alice.id, 'call', { action: 'group-key', groupId, index: 0, key: Buffer.alloc(32, 7).toString('base64') });
    await pass(5);
    expect(call.participants).toEqual([]);
    expect(roomOf(alice).keysOf.has(mallory.id)).toBe(false);
    expect(network.sent.filter(({ receiverId }) => receiverId === mallory.id)).toEqual([]);
  });

  it('are those that confirmNewMembers refuses, and it is asked once', async () => {
    const confirmNewMembers = jest.fn(() => false);
    const { users, user, hears, groupId, server } = await setUp(['alice', 'bob'], { alice: { confirmNewMembers } });
    const [alice, bob] = users as [User, User];
    const call = await alice.join();
    await bob.join();
    // The server adds someone
    const eve = await user('eve');
    const group = (await server.groupStore.findById(groupId))!;
    await server.groupStore.save({ ...group, members: [...group.members, eve.profile] });
    await eve.join();
    await until(() => hears(eve, bob)); // Bob accepts everyone
    await pass(70);
    expect(hears(eve, alice)).toBe(false);
    expect(hears(bob, alice)).toBe(true);
    expect(call.participants.map(({ userId }) => userId)).toEqual([bob.id]);
    expect(confirmNewMembers).toHaveBeenCalledTimes(1);
  });

  it('include the user, if they are not a member', async () => {
    const { user, media, groupId } = await setUp(['alice', 'bob']);
    const mallory = await user('mallory');
    await expect(mallory.join()).rejects.toThrow('not a member');
    expect(media.find(groupId, mallory.id)).toBeUndefined();
    expect(mallory.calls.activeGroupCall).toBeUndefined();
  });
});

describe('someone who cannot be reached', () => {
  it('gets the key later, and does not hold up the others', async () => {
    const { network, users, hears } = await setUp(['alice', 'bob', 'carol']);
    const [alice, bob, carol] = users as [User, User, User];
    network.refuse = ({ senderId, receiverId }: Message) => senderId === alice.id && receiverId === carol.id;
    for (const { join } of [alice, bob, carol]) await join();
    await until(() => hears(bob, alice));
    expect(hears(carol, alice)).toBe(false);
    await pass(20);
    expect(alice.unreachable[0]).toEqual([carol.id, expect.any(NetworkError)]);
    network.refuse = () => false;
    await pass(35);
    expect(hears(carol, alice)).toBe(true);
  });

  it('gets no key with a new identity, until the user accepts it', async () => {
    const { network, server, media, users, hears } = await setUp(['alice', 'bob']);
    const [alice, bob] = users as [User, User];
    await alice.sdk.sendCallSignal(alice.id, bob.id, 'before', { action: 'ring' }); // Alice knows him now
    await bob.calls.close();
    await bob.sdk.disconnect();
    const again = await reinstall(server, bob.profile, bob.keyStore);
    void again;
    await alice.join();
    await media.join({
      ...(await media.directory(bob.id).join((await server.groupStore.list())[0]!.id)), userId: bob.id, iceServers: [], relayOnly: false,
      handlers: { joined() {}, left() {}, media() {}, connected() {}, ended() {} },
    });
    const before = network.sent.length;
    await until(() => alice.unreachable.length > 0);
    expect(alice.unreachable[0]).toEqual([bob.id, expect.any(IdentityChangedError)]);
    expect(network.sent.length).toBe(before);
    expect(hears(bob, alice)).toBe(false);
    await alice.sdk.trustNewIdentity(bob.id);
    await pass(35);
    expect(network.sent.filter(({ receiverId }) => receiverId === bob.id).length).toBeGreaterThan(1);
  });
});

describe('joining', () => {
  it('fails if the browser cannot encrypt, and there is no way around it', async () => {
    const { media, users, groupId } = await setUp(['alice', 'bob']);
    media.supported = false;
    await expect(users[0]!.join()).rejects.toMatchObject({ reason: 'not-supported' });
    expect(media.rooms.size).toBe(0);
    expect(users[0]!.calls.activeGroupCall).toBeUndefined();
    media.supported = true;
    await users[0]!.calls.joinGroupCall(groupId);
  });

  it('needs the options for it, and fails if the media server refuses', async () => {
    const { user, users, groupId } = await setUp(['alice', 'bob']);
    const without = await user('without', { mediaServer: undefined } as never);
    await expect(without.join()).rejects.toThrow(ConfigError);
    await users[0]!.calls.close();
    const denied = new CallManager(users[0]!.sdk, {
      mediaServer: new FakeMediaServer(), groupCalls: { join: async () => ({ url: 'x', token: 'wrong' }), participants: async () => [] },
    });
    open.push({ close: () => denied.close() });
    await expect(denied.joinGroupCall(groupId)).rejects.toThrow('Wrong token');
    expect(denied.activeGroupCall).toBeUndefined();
  });

  it('is not possible during another call, and others hear that the user is busy', async () => {
    const { users, groupId } = await setUp(['alice', 'bob']);
    const [alice, bob] = users as [User, User];
    const call = await alice.join();
    await expect(alice.calls.joinGroupCall(groupId)).rejects.toThrow('already a call');
    await expect(alice.calls.call(bob.id)).rejects.toThrow('already a call');
    const incoming: Call[] = [];
    alice.calls.on('incoming', (one: Call) => incoming.push(one));
    const direct = await bob.calls.call(alice.id);
    await until(() => direct.endReason === 'busy');
    expect(incoming).toEqual([]);
    call.leave();
    await bob.calls.call(alice.id);
    await until(() => incoming.length === 1);
  });

  it('again from elsewhere ends the first one, and the new one gets the keys', async () => {
    const { media, users, hears, groupId } = await setUp(['alice', 'bob']);
    const [alice, bob] = users as [User, User];
    const call = await alice.join();
    const old = await bob.join();
    await until(() => hears(bob, alice) && hears(alice, bob));
    media.end(media.find(groupId, bob.id)!, 'replaced');
    expect(old.endReason).toBe('replaced');
    await bob.join();
    await until(() => hears(bob, alice) && hears(alice, bob));
    expect(call.participants).toHaveLength(1);
  });
});

it('releases everything at the end, also if the server puts the user out', async () => {
  const devices = installDevices();
  const { media, users, groupId, roomOf } = await setUp(['alice', 'bob']);
  const [alice] = users as [User, User];
  const call = await alice.join();
  await call.local.turnOnCamera();
  await call.screen.start();
  const states: string[] = [];
  call.on('state', (state) => states.push(state));
  media.end(roomOf(alice), 'removed');
  expect([call.state, call.endReason, states]).toEqual(['ended', 'removed', ['ended']]);
  expect(devices.live()).toEqual([]);
  expect(media.find(groupId, alice.id)).toBeUndefined();
  expect(alice.calls.activeGroupCall).toBeUndefined();
});

describe('a key from changed software', () => {
  const key = Buffer.alloc(32, 1).toString('base64');
  const good = { action: 'group-key', groupId: 'g', index: 0, key };
  it('is checked', () => {
    expect(parseCallSignal({ ...good, extra: 1 })).toEqual(good);
    for (const bad of [
      { groupId: 5 }, { groupId: 'x'.repeat(257) }, { index: -1 }, { index: 16 }, { index: 0.5 }, { index: '0' },
      { key: 5 }, { key: '' }, { key: '***' }, { key: Buffer.alloc(16).toString('base64') }, { key: 'A'.repeat(1000) },
    ]) expect(parseCallSignal({ ...good, ...bad })).toBeUndefined();
  });
});
