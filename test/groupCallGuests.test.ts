import { CallManager } from '../src/calls/callManager.js';
import type { LinkOptions } from '../src/calls/callManager.js';
import type { GroupCall } from '../src/calls/groupCall.js';
import { parseCallSignal } from '../src/calls/signals.js';
import type { CallSignal } from '../src/calls/signals.js';
import { SessionError } from '../src/index.js';
import { newServer, newUser, reinstall } from './helpers/devices.js';
import { FakeMediaServer } from './helpers/mediaServer.js';
import { Network } from './helpers/network.js';
import { closeAll, fakeTimers, pass, until } from './helpers/time.js';
import { FakePeer, installDevices, installWebRTC } from './helpers/webrtc.js';

const open: Array<{ close(): Promise<void> }> = [];
beforeEach(() => {
  installWebRTC();
  installDevices();
  FakePeer.network = false;
  fakeTimers();
});
afterEach(() => closeAll(open));

/** A group whose call is asked for at the real service of the server. Alice is its host. */
async function setUp(names: string[]) {
  const network = new Network();
  const server = newServer();
  const media = new FakeMediaServer();
  const { service, directoryOf } = media.service(async (id) => (await server.groupStore.findById(id))?.members.map((member) => member.id));
  const user = async (name: string) => {
    // A guest has nothing of the group
    const isGuest = !names.includes(name);
    const device = await newUser(server, name, { transport: network.transport(), deliveryReceipts: false, ...(isGuest && { groupStore: newServer().groupStore }) });
    const { id } = device.profile;
    const groupCalls = directoryOf(id);
    const calls = new CallManager(device.sdk, { mediaServer: media, groupCalls });
    open.push({ close: async () => { await calls.close(); await device.sdk.disconnect(); } });
    return { ...device, name, id, calls, groupCalls };
  };
  const users = [];
  for (const name of names) users.push(await user(name));
  const session = await users[0]!.sdk.createGroup('group', users.map(({ profile }) => profile));
  const groupId = session.group.id;
  media.hosts.add(users[0]!.id);
  const link = await users[0]!.groupCalls.createLink(groupId);
  const roomOf = ({ id }: { id: string }) => media.find(groupId, id)!;
  const hears = (listener: { id: string }, speaker: { id: string }) => media.canHear(roomOf(listener), roomOf(speaker));
  const allHear = (all: Array<{ id: string }>) => all.every((a) => all.every((b) => a === b || hears(a, b)));
  const knock = ({ calls, name }: Awaited<ReturnType<typeof user>>, options: Partial<LinkOptions> = {}) => {
    const joining = calls.joinWithLink(link.id, { name: `${name} (guest)`, ...options });
    joining.catch(() => {});
    return joining;
  };
  const admit = async (host: GroupCall, guest: Awaited<ReturnType<typeof user>>) => {
    const joining = knock(guest);
    await until(() => host.waitingGuests.some(({ userId }) => userId === guest.id));
    await host.admit(guest.id);
    await until(() => guest.calls.activeGroupCall?.state === 'connected');
    return joining;
  };
  const tell = (from: Awaited<ReturnType<typeof user>>, to: { id: string }, signal: CallSignal) => from.sdk.sendCallSignal(from.id, to.id, 'forged', signal);
  return { network, server, media, service, user, users, groupId, link, roomOf, hears, allHear, knock, admit, tell };
}
const people = (call: GroupCall) => call.participants.map(({ userId, isGuest, name }) => [userId, isGuest, name]).sort();

describe('a guest', () => {
  it('waits until a host lets them in, and gets nothing before', async () => {
    const { users: [alice, bob], user, knock, media, groupId, allHear, hears, network } = await setUp(['alice', 'bob']) as unknown as Fixed;
    const gina = await user('gina');
    const statuses: string[] = [];
    const joining = knock(gina, { onStatus: (status) => statuses.push(status) });
    await until(() => statuses.length === 1);
    const [a, b] = [await alice.calls.joinGroupCall(groupId), await bob.calls.joinGroupCall(groupId)];
    await until(() => a.waitingGuests.length === 1);
    expect(statuses).toEqual(['not-started', 'waiting']);
    expect(a.waitingGuests).toEqual([{ userId: gina.id, name: 'gina (guest)' }]);
    expect(b.waitingGuests).toEqual([]); // Not a host
    await expect(b.admit(gina.id)).rejects.toThrow('not waiting');
    await pass(60);
    expect(a.waitingGuests.length).toBe(1); // They still ask
    expect(media.find(groupId, gina.id)).toBeUndefined();
    expect(network.sent.filter(({ receiverId }) => receiverId === gina.id)).toEqual([]);

    await a.admit(gina.id);
    await until(() => gina.calls.activeGroupCall?.state === 'connected');
    const g = await joining;
    await until(() => allHear([alice, bob, gina]));
    expect(a.waitingGuests).toEqual([]);
    expect([a.isGuest, g.isGuest, g.isHost]).toEqual([false, true, false]);
    for (const call of [a, b]) expect(call.participants.find(({ userId }) => userId === gina.id)).toMatchObject({ isGuest: true, name: 'gina (guest)' });
    expect(people(g)).toEqual([[alice.id, false, 'alice'], [bob.id, false, 'bob']].sort());
    g.raiseHand();
    await until(() => b.raisedHands.length === 1);

    // When they leave, everyone gets new keys
    const old = media.find(groupId, gina.id)!;
    g.leave();
    await until(() => !media.canHear(old, media.find(groupId, alice.id)!) && hears(bob, alice));
  });

  it('meets other guests, and members who come later, also when the host has left', async () => {
    const { users: [alice, bob, carol], user, admit, groupId, allHear } = await setUp(['alice', 'bob', 'carol']) as unknown as Fixed;
    const [gina, gus] = [await user('gina'), await user('gus')];
    const a = await alice.calls.joinGroupCall(groupId);
    await bob.calls.joinGroupCall(groupId);
    const g = await admit(a, gina);
    await admit(a, gus);
    await until(() => allHear([alice, bob, gina, gus]));
    a.leave();
    const c = await carol.calls.joinGroupCall(groupId);
    await until(() => allHear([bob, carol, gina, gus]));
    expect(people(g)).toEqual([[bob.id, false, 'bob'], [carol.id, false, 'carol'], [gus.id, true, 'gus (guest)']].sort());
    expect(people(c)).toEqual([[bob.id, false, undefined], [gina.id, true, 'gina (guest)'], [gus.id, true, 'gus (guest)']].sort());
  });

  it('meets everyone even if the first signals get lost', async () => {
    const { users: [alice, bob], user, admit, groupId, allHear, network } = await setUp(['alice', 'bob']) as unknown as Fixed;
    const a = await alice.calls.joinGroupCall(groupId);
    await bob.calls.joinGroupCall(groupId);
    await until(() => allHear([alice, bob]));
    const gina = await user('gina');
    let lost = 0;
    const end = Date.now() + 25_000; // Longer than a signal is tried again
    network.refuse = ({ senderId, receiverId }) => senderId === alice.id && receiverId === bob.id && Date.now() < end && ++lost > 0;
    await admit(a, gina);
    await pass(65);
    await until(() => allHear([alice, bob, gina]));
    expect(lost).toBeGreaterThan(0);
  });

  it('is put out by a host, and gets no keys even if the media server keeps them', async () => {
    const { users: [alice, bob], user, admit, knock, tell, groupId, allHear, media } = await setUp(['alice', 'bob']) as unknown as Fixed;
    const gina = await user('gina');
    const a = await alice.calls.joinGroupCall(groupId);
    const b = await bob.calls.joinGroupCall(groupId);
    const g = await admit(a, gina);
    await until(() => allHear([alice, bob, gina]));
    const old = media.find(groupId, gina.id)!;
    media.end = () => {}; // Does not do what it should
    await a.remove(gina.id);
    await until(() => [a, b].every((call) => call.participants.length === 1));
    await until(() => ![alice, bob].some(({ id }) => media.canHear(old, media.find(groupId, id)!)));
    // Someone who did not hear of it yet says that she belongs here
    const identityKey = (await alice.sdk.callIdentity(alice.id, gina.id))!;
    await tell(bob, alice, { action: 'group-people', groupId, people: [{ userId: gina.id, name: 'g', isGuest: true, identityKey }], removed: [] });
    await pass(35);
    expect([a, b].map((call) => call.participants.length)).toEqual([1, 1]);
    g.leave();
    await expect(knock(gina)).rejects.toThrow('did not let you in');
  });

  it('gets no keys of someone who was put out of the group', async () => {
    const { users: [alice, bob, carol], user, admit, groupId, allHear, media, roomOf } = await setUp(['alice', 'bob', 'carol']) as unknown as Fixed;
    const gina = await user('gina');
    const a = await alice.calls.joinGroupCall(groupId);
    await bob.calls.joinGroupCall(groupId);
    await carol.calls.joinGroupCall(groupId);
    const g = await admit(a, gina);
    await until(() => allHear([alice, bob, carol, gina]));
    await alice.sdk.removeGroupMember(groupId, carol.id); // The media server does not know
    await until(() => g.participants.length === 2);
    await until(() => !media.canHear(roomOf(carol), roomOf(gina)));
  });
});

describe('someone whom no host let in', () => {
  it('is not shown and gets no key, whatever the servers do', async () => {
    const { users: [alice, bob], user, knock, tell, groupId, media, roomOf, allHear } = await setUp(['alice', 'bob']) as unknown as Fixed;
    const a = await alice.calls.joinGroupCall(groupId);
    await bob.calls.joinGroupCall(groupId);
    const mallory = await user('mallory');
    void knock(mallory);
    await until(() => a.waitingGuests.length === 1);
    await media.join({
      url: `wss://media/${groupId}`, token: `token for ${mallory.id}`, userId: mallory.id, iceServers: [], relayOnly: false,
      handlers: { joined() {}, left() {}, media() {}, connected() {}, muted() {}, note() {}, data() {}, speaking() {}, connection() {}, ended() {} },
    });
    // She asks who is there, and says that she belongs here
    const identityKey = (await alice.sdk.callIdentity(alice.id, mallory.id))!;
    await tell(mallory, alice, { action: 'group-who', groupId });
    await tell(mallory, alice, { action: 'group-people', groupId, people: [{ userId: mallory.id, name: 'M', isGuest: true, identityKey }], removed: [bob.id] });
    await until(() => allHear([alice, bob]));
    await pass(35);
    expect(people(a)).toEqual([[bob.id, false, undefined]]);
    expect([...roomOf(mallory).keysOf.keys()]).toEqual([]);
    // The answer to her question would name everyone
    expect(mallory.calls.activeGroupCall).toBeUndefined();
  });

  it('cannot be brought by a guest', async () => {
    const { users: [alice, bob], user, admit, tell, groupId, media, allHear } = await setUp(['alice', 'bob']) as unknown as Fixed;
    const a = await alice.calls.joinGroupCall(groupId);
    await bob.calls.joinGroupCall(groupId);
    const [gina, gus, mallory] = [await user('gina'), await user('gus'), await user('mallory')];
    await admit(a, gina);
    const g = await admit(a, gus);
    await until(() => allHear([alice, bob, gina, gus]));
    await media.join({
      url: `wss://media/${groupId}`, token: `token for ${mallory.id}`, userId: mallory.id, iceServers: [], relayOnly: false,
      handlers: { joined() {}, left() {}, media() {}, connected() {}, muted() {}, note() {}, data() {}, speaking() {}, connection() {}, ended() {} },
    });
    const identityKey = (await alice.sdk.callIdentity(alice.id, mallory.id))!;
    for (const to of [alice, bob, gus]) {
      await tell(gina, to, { action: 'group-people', groupId, people: [{ userId: mallory.id, name: 'M', isGuest: false, identityKey }], removed: [bob.id] });
    }
    await pass(35);
    for (const call of [a, g]) expect(call.participants.length).toBe(3);
    await until(() => allHear([alice, bob, gina, gus]));
  });

  it('cannot take the place of a guest, with other keys from the server', async () => {
    const { users: [alice, bob], user, admit, groupId, roomOf, server, network, allHear, hears } = await setUp(['alice', 'bob']) as unknown as Fixed;
    const a = await alice.calls.joinGroupCall(groupId);
    const gina = await user('gina');
    await admit(a, gina);
    await until(() => allHear([alice, gina]));
    // From now on, the server gives out keys for her that belong to someone else
    const fake = await reinstall(server, gina.profile, gina.keyStore, { transport: network.transport(), deliveryReceipts: false });
    open.push({ close: () => fake.sdk.disconnect() });
    const b = await bob.calls.joinGroupCall(groupId);
    const unreachable: unknown[] = [];
    b.on('unreachable', (id: string, error: unknown) => unreachable.push([id, error]));
    await until(() => unreachable.length > 0);
    expect(unreachable[0]).toEqual([gina.id, expect.any(SessionError)]);
    expect(hears(gina, bob)).toBe(false);
    // And the other way: what she sends is not played as if it came from Gina
    await fake.sdk.sendCallSignal(gina.id, bob.id, 'fake', { action: 'group-key', groupId, index: 3, key: Buffer.alloc(32, 7).toString('base64') });
    await pass(5);
    expect(b.participants.find(({ userId }) => userId === gina.id)?.hasKey).toBe(false);
    expect(roomOf(bob).keysOf.get(gina.id)).toBeUndefined();
  });
});

describe('a link', () => {
  it('works until it is revoked or expires, and only hosts make and see them', async () => {
    const { users: [alice, bob], user, knock, groupId, link } = await setUp(['alice', 'bob']) as unknown as Fixed;
    await alice.calls.joinGroupCall(groupId);
    for (const attempt of [() => bob.groupCalls.createLink(groupId), () => bob.groupCalls.links(groupId), () => bob.groupCalls.revokeLink(groupId, link.id)]) {
      await expect(attempt()).rejects.toThrow('Only a host');
    }
    const short = await alice.groupCalls.createLink(groupId, { lifetime: 60_000 });
    expect(short.expiresAt - short.createdAt).toBe(60_000);
    expect(link.id).toMatch(/^[\w-]{32}$/);
    expect((await alice.groupCalls.links(groupId)).map(({ id }) => id)).toEqual([link.id, short.id]);
    const gina = await user('gina');
    expect(await gina.groupCalls.knock(short.id, 'Gina')).toEqual({ status: 'waiting' });
    jest.advanceTimersByTime(60_000);
    await expect(gina.groupCalls.knock(short.id, 'Gina')).rejects.toThrow('not valid');
    expect(await alice.groupCalls.links(groupId)).toHaveLength(1);
    const waiting = knock(gina);
    await alice.groupCalls.revokeLink(groupId, link.id);
    await until(() => gina.calls.activeGroupCall === undefined);
    await expect(knock(gina)).rejects.toThrow('not valid');
    await Promise.race([expect(waiting).rejects.toThrow('not valid'), pass(10)]);
    await expect(gina.groupCalls.knock('made-up', 'Gina')).rejects.toThrow('not valid');
  });

  it('is not needed by members', async () => {
    const { users: [alice, bob], knock, groupId } = await setUp(['alice', 'bob']) as unknown as Fixed;
    await alice.calls.joinGroupCall(groupId);
    const b = await knock(bob);
    expect([b.isGuest, b.groupId]).toEqual([false, groupId]);
  });

  it('does not help if a host refuses, or the call is locked', async () => {
    const { users: [alice], user, knock, groupId } = await setUp(['alice', 'bob']) as unknown as Fixed;
    const a = await alice.calls.joinGroupCall(groupId);
    const [gina, gus] = [await user('gina'), await user('gus')];
    const joining = knock(gina);
    await until(() => a.waitingGuests.length === 1);
    await a.refuse(gina.id);
    expect(a.waitingGuests).toEqual([]);
    const [result] = await Promise.all([joining.catch((error: unknown) => error), pass(10)]);
    expect(String(result)).toContain('did not let you in');
    await a.lock();
    await expect(knock(gus)).rejects.toThrow('locked');
  });

  it('can be given up, and those who are gone are not shown for long', async () => {
    const { users: [alice], user, knock, groupId } = await setUp(['alice', 'bob']) as unknown as Fixed;
    const a = await alice.calls.joinGroupCall(groupId);
    const [gina, gus] = [await user('gina'), await user('gus')];
    const controller = new AbortController();
    const joining = knock(gina, { signal: controller.signal });
    await until(() => a.waitingGuests.length === 1);
    controller.abort();
    await expect(joining).rejects.toThrow('does not want');
    await pass(50);
    void knock(gus);
    await until(() => a.waitingGuests[0]?.userId === gus.id);
    expect(a.waitingGuests).toHaveLength(1);
  });
});

it('what people say about each other is checked', () => {
  const person = { userId: 'u', name: 'n', isGuest: true, identityKey: Buffer.alloc(32).toString('base64').replace('=', '') };
  const good = { action: 'group-people', groupId: 'g', people: [person], removed: ['x'] };
  expect(parseCallSignal({ ...good, more: 1, people: [{ ...person, more: 1 }] })).toEqual(good);
  for (const bad of [
    { people: undefined }, { removed: undefined }, { removed: [5] }, { groupId: 5 }, { people: Array(51).fill(person) }, { people: [null] },
    { people: [{ ...person, identityKey: 'short' }] }, { people: [{ ...person, isGuest: 1 }] }, { people: [{ ...person, userId: '' }] }, { people: [{ ...person, name: 'x'.repeat(201) }] },
  ]) expect(parseCallSignal({ ...good, ...bad })).toBeUndefined();
  expect(parseCallSignal({ action: 'group-who' })).toBeUndefined();
  // A name that would turn around the text after it, or fill the screen
  const named = parseCallSignal({ ...good, people: [{ ...person, name: 'Eve\u202E(host)\n\n\u0007x' }] }) as unknown as { people: [{ name: string }] };
  expect(named.people[0].name).toBe('Eve(host)x');
});

type All = Awaited<ReturnType<typeof setUp>>;
type One = All['users'][number];
type Fixed = Omit<All, 'users'> & { users: [One, One, One] };
