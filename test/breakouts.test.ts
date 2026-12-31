import { CallManager } from '../src/calls/callManager.js';
import type { Captioner } from '../src/calls/captions.js';
import type { GroupCall } from '../src/calls/groupCall.js';
import { parseGroupCallMessage } from '../src/calls/groupMessages.js';
import { newServer, newUser } from './helpers/devices.js';
import { FakeMediaServer } from './helpers/mediaServer.js';
import { Network } from './helpers/network.js';
import { installRecorder } from './helpers/recorder.js';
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

/** Everyone is in the call. Alice is its host. With the real service of the server */
async function setUp(names: string[], guests: string[] = []) {
  const network = new Network();
  const server = newServer();
  const media = new FakeMediaServer();
  const { service, directoryOf } = media.service(async (id) => (await server.groupStore.findById(id))?.members.map((member) => member.id));
  const user = async (name: string, isGuest: boolean) => {
    const device = await newUser(server, name, { transport: network.transport(), deliveryReceipts: false, ...(isGuest && { groupStore: newServer().groupStore }) });
    const { id } = device.profile;
    const groupCalls = directoryOf(id);
    const calls = new CallManager(device.sdk, { mediaServer: media, groupCalls });
    open.push({ close: async () => { await calls.close(); await device.sdk.disconnect(); } });
    return { ...device, name, id, calls, groupCalls };
  };
  const users: Array<Awaited<ReturnType<typeof user>>> = [];
  for (const name of names) users.push(await user(name, false));
  const session = await users[0]!.sdk.createGroup('group', users.map(({ profile }) => profile));
  const groupId = session.group.id;
  media.hosts.add(users[0]!.id);
  const calls: GroupCall[] = [];
  for (const one of users) calls.push(await one.calls.joinGroupCall(groupId));
  const link = await users[0]!.groupCalls.createLink(groupId);
  for (const name of guests) {
    const guest = await user(name, true);
    void guest.calls.joinWithLink(link.id, { name });
    await until(() => calls[0]!.waitingGuests.length === 1);
    await calls[0]!.admit(guest.id);
    await until(() => guest.calls.activeGroupCall?.state === 'connected');
    users.push(guest);
    calls.push(guest.calls.activeGroupCall!);
  }
  await until(() => calls.every(({ participants }) => participants.length === users.length - 1 && participants.every(({ hasKey }) => hasKey)));
  const hears = (room: string, listener: { id: string }, speaker: { id: string }) => media.canHear(media.find(room, listener.id)!, media.find(room, speaker.id)!);
  const inRoom = (room: string) => (media.rooms.get(`wss://media/${room}`) ?? []).map(({ options }) => options.userId).sort();
  /** Two rooms: Bob and the third in one, and the others in the other */
  const split = async () => {
    const [, bob, carol, ...others] = users;
    await calls[0]!.breakouts.open([{ name: 'Red', userIds: [bob!.id, carol!.id] }, { name: 'Blue', userIds: others.map(({ id }) => id) }]);
    await until(() => calls.every(({ breakouts }) => breakouts.rooms.length === 2));
    return calls[0]!.breakouts.rooms.map(({ id }) => id) as [string, string];
  };
  return { media, service, users, calls, groupId, hears, inRoom, split };
}
type All = Awaited<ReturnType<typeof setUp>>;
type One = All['users'][number];
type Fixed = Omit<All, 'users' | 'calls'> & { users: [One, One, One, One, One]; calls: [GroupCall, GroupCall, GroupCall, GroupCall, GroupCall] };

it('people go to their rooms, which have keys of their own, and come back', async () => {
  const { media, users: [alice, bob, carol, dave, erin], calls: [a, b, c, d, e], hears, inRoom, split, groupId } =
    await setUp(['alice', 'bob', 'carol', 'dave', 'erin']) as unknown as Fixed;
  await b.local.turnOnMicrophone();
  const [red, blue] = await split();
  // Rooms can change while an app goes to one, and it then asks again
  const [first, second] = await Promise.all([b.breakouts.enter(), b.breakouts.enter()]);
  expect(first).toBe(second);
  b.breakouts.leave();
  expect(b.breakouts.ownRoom).toEqual({ id: red, name: 'Red', userIds: [bob.id, carol.id] });
  expect([a.breakouts.ownRoom, b.breakouts.current]).toEqual([undefined, undefined]);
  const rooms = await Promise.all([b.breakouts.enter(), c.breakouts.enter(), d.breakouts.enter(), e.breakouts.enter()]);
  await until(() => rooms.every(({ participants }) => participants.length === 1 && participants[0]!.hasKey));
  await until(() => hears(red, bob, carol) && hears(red, carol, bob) && hears(blue, dave, erin));
  expect([inRoom(red), inRoom(blue)]).toEqual([[bob.id, carol.id].sort(), [dave.id, erin.id].sort()]);

  // Nobody has a key of the other room
  const used = (room: string, ids: One[]) => ids.flatMap(({ id }) => media.find(room, id)!.used);
  const known = (ids: One[]) => ids.flatMap(({ id }) => [groupId, red, blue].flatMap((room) => [...(media.find(room, id)?.keysOf.values() ?? [])].flatMap((keys) => [...keys.values()])));
  for (const key of used(red, [bob, carol])) expect(known([alice, dave, erin])).not.toContain(key);
  for (const key of used(blue, [dave, erin])) expect(known([alice, bob, carol])).not.toContain(key);

  // The microphone went along
  expect([media.find(groupId, bob.id)!.media.state.microphone, media.find(red, bob.id)!.media.state.microphone]).toEqual([false, true]);
  expect(rooms[0]!.local).toBe(b.local);

  b.breakouts.leave();
  await until(() => media.find(groupId, bob.id)!.media.state.microphone);
  expect([b.breakouts.current, b.local.isMicrophoneOn, rooms[0]!.endReason, inRoom(red)]).toEqual([undefined, true, 'left', [carol.id]]);
  // Who stays gets a new key, so that he hears nothing more
  await until(() => a.participants.find(({ userId }) => userId === bob.id)!.media.microphone);
});

it('what the user says in a room does not get into the main call', async () => {
  installRecorder();
  const { media, users: [alice, bob], calls: [a, b], groupId, split } = await setUp(['alice', 'bob', 'carol']) as unknown as Fixed;
  await b.local.turnOnMicrophone();
  await b.local.turnOnCamera();
  await b.screen.start();
  await a.local.turnOnMicrophone();
  let say: (text: string, isFinal: boolean) => void = () => {};
  const captioner: Captioner = { start: (_, { caption }) => void (say = caption), stop() {} };
  await b.captions.start(captioner);
  const recording = await b.startRecording({ to: { write() {} } });
  const heard: string[] = [];
  a.captions.on('caption', ({ text }: { text: string }) => heard.push(text));
  const speaker = b.participants.find(({ userId }) => userId === alice.id)!;
  await until(() => speaker.streams.microphone.getTracks().length === 1);
  await split();
  await b.breakouts.enter();
  say('secret of the room', true);
  await pass(2);
  expect(heard).toEqual([]);
  expect([b.captions.isOn, b.screen.isOn, (await recording.finished).reason]).toEqual([false, false, 'stopped']);
  expect(Object.values(media.find(groupId, bob.id)!.media.state)).toEqual([false, false, false, false]);
  // And he does not hear the main call, although the app still plays its streams
  expect(speaker.streams.microphone.getTracks()).toEqual([]);
  // What he turns on now is for the room
  await b.local.turnOffCamera();
  await b.local.turnOnCamera();
  expect(media.find(groupId, bob.id)!.media.state.camera).toBe(false);
  b.breakouts.leave();
  await until(() => speaker.streams.microphone.getTracks().length === 1);
  await until(() => media.find(groupId, bob.id)!.media.state.camera);
});

it('people cannot go to a room that is not theirs, and hosts to all', async () => {
  const { service, users: [alice, bob, , dave], calls: [a, b], split, inRoom } = await setUp(['alice', 'bob', 'carol', 'dave']) as unknown as Fixed;
  await expect(b.breakouts.enter()).rejects.toThrow("not the user's room");
  const [red, blue] = await split();
  await expect(b.breakouts.enter(blue)).rejects.toThrow("not the user's room");
  // The server refuses too
  await expect(service.handle(bob.id, { action: 'join-breakout', groupId: a.groupId, roomId: blue })).rejects.toThrow('not your room');
  await expect(service.handle('stranger', { action: 'join-breakout', groupId: a.groupId, roomId: red })).rejects.toThrow('not your room');
  for (const attempt of [() => b.breakouts.open([]), () => b.breakouts.move(dave.id, red), () => b.breakouts.close()]) {
    await expect(attempt()).rejects.toThrow('Only a host');
  }
  expect(() => b.breakouts.announce('x')).toThrow('Only a host');
  await b.breakouts.enter();
  const visit = await a.breakouts.enter(red);
  await until(() => visit.participants.length === 1 && b.breakouts.current!.participants.length === 1);
  await a.breakouts.enter(blue); // From one to the other
  expect([inRoom(red), inRoom(blue)]).toEqual([[bob.id], [alice.id]]);
  expect(a.breakouts.current!.isHost).toBe(true);
});

it('someone who is moved leaves the room, whatever their app does', async () => {
  const { media, service, users: [, bob, carol], calls: [a, b, c], split, inRoom, hears, groupId } = await setUp(['alice', 'bob', 'carol', 'dave']) as unknown as Fixed;
  const [red, blue] = await split();
  await Promise.all([b.breakouts.enter(), c.breakouts.enter()]);
  await until(() => hears(red, bob, carol));
  const old = media.find(red, bob.id)!;
  await a.breakouts.move(bob.id, blue);
  await until(() => b.breakouts.current === undefined);
  expect([b.breakouts.ownRoom!.id, inRoom(red)]).toEqual([blue, [carol.id]]);
  await until(() => !media.canHear(old, media.find(red, carol.id)!));
  await b.breakouts.enter();
  await a.breakouts.move(bob.id, undefined);
  await until(() => b.breakouts.current === undefined);
  expect(b.breakouts.ownRoom).toBeUndefined();
  await expect(a.breakouts.move(bob.id, 'no such room')).rejects.toThrow('no such room');
  // With changed software, he comes back in the media server. The server notices
  media.rooms.set(`wss://media/${red}`, [...media.rooms.get(`wss://media/${red}`)!, old]);
  await service.check(groupId);
  expect(inRoom(red)).toEqual([carol.id]);
});

it('everyone comes back when the time is over', async () => {
  const { media, service, users: [, bob], calls: [a, b, c], split, inRoom, groupId } = await setUp(['alice', 'bob', 'carol', 'dave']) as unknown as Fixed;
  const [red] = await split();
  await expect(a.breakouts.open([{ name: 'More', userIds: [] }])).rejects.toThrow('already');
  await Promise.all([b.breakouts.enter(), c.breakouts.enter()]);
  const room = b.breakouts.current!;
  await a.breakouts.close(30);
  expect(Math.abs(b.breakouts.endsAt! - Date.now() - 30_000)).toBeLessThan(1000);
  await pass(25);
  expect(b.breakouts.current).toBe(room);
  await pass(6);
  expect([b.breakouts.current, c.breakouts.current, room.endReason]).toEqual([undefined, undefined, 'closed']);
  await expect(b.breakouts.enter()).rejects.toThrow('not the user');
  await service.check(groupId);
  expect([b.breakouts.rooms, a.breakouts.endsAt, inRoom(red)]).toEqual([[], undefined, []]);
  await a.breakouts.open([{ name: 'Again', userIds: [bob.id] }]);
  await b.breakouts.enter();
  expect(media.find(b.breakouts.ownRoom!.id, bob.id)).toBeDefined();
  // At once, without a countdown
  await a.breakouts.close(0);
  await until(() => b.breakouts.current === undefined);
  for (const seconds of [-1, 3601, NaN]) expect(() => a.breakouts.close(seconds)).toThrow('seconds');
});

it('the countdown does not depend on the clock of a device', async () => {
  const { users: [, bob], calls: [a, b], groupId } = await setUp(['alice', 'bob', 'carol']) as unknown as Fixed;
  b.leave();
  // His clock is 10 minutes ahead of the server's
  const join = bob.groupCalls.join.bind(bob.groupCalls);
  bob.groupCalls.join = async (id) => { const access = await join(id); return { ...access, serverTime: access.serverTime! - 600_000 }; };
  const again = await bob.calls.joinGroupCall(groupId);
  await until(() => a.participants.length === 2);
  await a.breakouts.open([{ name: 'Red', userIds: [bob.id] }]);
  await a.breakouts.close(60);
  await until(() => again.breakouts.endsAt !== undefined);
  expect(Math.round((again.breakouts.endsAt! - a.breakouts.endsAt!) / 1000)).toBe(600);
});

it('a host reaches everyone in all rooms', async () => {
  const { calls: [a, b, c, d], split, media } = await setUp(['alice', 'bob', 'carol', 'dave']) as unknown as Fixed;
  await split();
  await Promise.all([b.breakouts.enter(), c.breakouts.enter(), d.breakouts.enter()]);
  await a.breakouts.enter(a.breakouts.rooms[0]!.id); // He says it from a room
  const heard: string[][] = [[], [], [], []];
  for (const [i, call] of [a, b, c, d].entries()) call.breakouts.on('announcement', ({ text }: { text: string }) => heard[i]!.push(text));
  a.breakouts.announce('5 minutes left');
  await until(() => heard.every((one) => one.length === 1));
  await pass(20); // It is repeated, and shown once
  expect(heard).toEqual(Array(4).fill(['5 minutes left']));
  expect(Buffer.concat(media.data).toString()).not.toContain('minutes');
  expect(() => a.breakouts.announce(' ')).toThrow('characters');
  expect(() => a.breakouts.current!.breakouts.announce('x')).toThrow('Only a host');
});

it('guests go to rooms too, and are known there', async () => {
  const { users: [, bob, gina], calls: [a, b, g], hears } = await setUp(['alice', 'bob'], ['gina']) as unknown as Fixed;
  await a.breakouts.open([{ name: 'Red', userIds: [bob.id, gina.id] }]);
  await until(() => [b, g].every(({ breakouts }) => breakouts.ownRoom));
  const [bobs, ginas] = await Promise.all([b.breakouts.enter(), g.breakouts.enter()]);
  await until(() => hears(bobs.groupId, bob, gina) && hears(bobs.groupId, gina, bob));
  expect(bobs.participants[0]).toMatchObject({ userId: gina.id, isGuest: true, name: 'gina' });
  expect(ginas.participants[0]).toMatchObject({ userId: bob.id, isGuest: false, name: 'bob' });
  // Removed from the call is removed everywhere
  await a.remove(gina.id);
  await until(() => g.state === 'ended' && ginas.state === 'ended' && bobs.participants.length === 0);
});

it('hosts mute people in a room, and other controls are in the main call', async () => {
  const { media, users: [, bob, carol], calls: [a, b, c], split } = await setUp(['alice', 'bob', 'carol']) as unknown as Fixed;
  const [red] = await split();
  for (const call of [b, c]) {
    await call.local.turnOnMicrophone();
    await call.breakouts.enter();
  }
  const visit = await a.breakouts.enter(red);
  await visit.mute(bob.id);
  await until(() => !media.find(red, bob.id)!.media.state.microphone);
  expect(media.find(red, carol.id)!.media.state.microphone).toBe(true);
  await visit.muteEveryone();
  await until(() => !media.find(red, carol.id)!.media.state.microphone);
  for (const attempt of [() => visit.lock(), () => visit.endForEveryone(), () => visit.allowRecording(false), () => visit.breakouts.open([{ name: 'x', userIds: [] }])]) {
    await expect(attempt()).rejects.toThrow('main call');
  }
});

it('a host who forbids recording does it in all rooms', async () => {
  installRecorder();
  const { calls: [a, b], split } = await setUp(['alice', 'bob', 'carol']) as unknown as Fixed;
  await split();
  const room = await b.breakouts.enter();
  const recording = await room.startRecording({ to: { write() {} } });
  await a.allowRecording(false);
  expect((await recording.finished).reason).toBe('forbidden');
  expect(room.mayRecord).toBe(false);
  await expect(room.startRecording({ to: { write() {} } })).rejects.toThrow('does not allow');
});

it('rooms end with the main call, and a room that fails brings the user back', async () => {
  const { media, users: [, bob], calls: [a, b], split, groupId, inRoom } = await setUp(['alice', 'bob', 'carol']) as unknown as Fixed;
  await b.local.turnOnMicrophone();
  const [red] = await split();
  const join = media.join.bind(media);
  media.join = async () => { throw new Error('no connection'); };
  await expect(b.breakouts.enter()).rejects.toThrow('no connection');
  expect(b.breakouts.current).toBeUndefined();
  await until(() => media.find(groupId, bob.id)!.media.state.microphone);
  media.join = join;
  const room = await b.breakouts.enter();
  const microphone = b.local.microphoneTrack!;
  await a.endForEveryone();
  await until(() => b.state === 'ended');
  expect([room.state, microphone.readyState, inRoom(red), bob.calls.activeGroupCall]).toEqual(['ended', 'ended', [], undefined]);
});

it('what the server says about rooms is checked', async () => {
  const { calls: [, b], media, users: [, bob], groupId } = await setUp(['alice', 'bob']) as unknown as Fixed;
  const { note } = media.find(groupId, bob.id)!.options.handlers;
  for (const breakouts of [null, 5, [], { rooms: 5 }, { rooms: [null, {}, { id: 'a' }, { id: 'a', name: 'b', userIds: [5] }] }]) {
    note(JSON.stringify({ breakouts }));
    expect(b.breakouts.rooms).toEqual([]);
  }
  expect(parseGroupCallMessage({ type: 'announcement', id: 'a', text: 'b', more: 1 })).toEqual({ type: 'announcement', id: 'a', text: 'b' });
  for (const bad of [{ id: 'a/b', text: 'b' }, { id: 'a', text: '' }, { id: 'a', text: 'x'.repeat(1001) }]) expect(parseGroupCallMessage({ type: 'announcement', ...bad })).toBeUndefined();
});

describe('found in the security review', () => {
  it('a screen that the user is still choosing is not shared with the call they have left', async () => {
    const { media, users: [, bob], calls: [, b], split, groupId } = await setUp(['alice', 'bob', 'carol']) as unknown as Fixed;
    await split();
    const { mediaDevices } = navigator;
    const getDisplayMedia = mediaDevices.getDisplayMedia.bind(mediaDevices);
    let choose = () => {};
    let chosen: MediaStream | undefined;
    mediaDevices.getDisplayMedia = async (options) => {
      await new Promise<void>((resolve) => (choose = resolve));
      return (chosen = await getDisplayMedia(options));
    };
    const sharing = b.screen.start();
    const failed = expect(sharing).rejects.toThrow();
    await b.breakouts.enter();
    choose();
    await failed;
    expect(media.find(groupId, bob.id)!.media.state.screen).toBe(false);
    expect(chosen!.getTracks().every(({ readyState }) => readyState === 'ended')).toBe(true);
    // Nothing else can be started there either, until the user is back
    mediaDevices.getDisplayMedia = getDisplayMedia;
    installRecorder();
    await expect(b.screen.start()).rejects.toThrow();
    await expect(b.captions.start({ start() {}, stop() {} })).rejects.toThrow('breakout room');
    await expect(b.startRecording({ to: { write() {} } })).rejects.toThrow('breakout room');
    b.breakouts.leave();
    await until(() => !b.breakouts.current);
    await b.screen.start();
    expect(media.find(groupId, bob.id)!.media.state.screen).toBe(true);
    await b.captions.start({ start() {}, stop() {} });
  });

  it('the server cannot mix up the keys of a room and of the main call', async () => {
    const { calls: [, b], media, users: [, bob], groupId } = await setUp(['alice', 'bob']) as unknown as Fixed;
    const { note } = media.find(groupId, bob.id)!.options.handlers;
    const id = crypto.randomUUID();
    note(JSON.stringify({ breakouts: { rooms: [{ id: groupId, name: 'Main', userIds: [bob.id] }, { id, name: 'Red', userIds: [] }, { id, name: 'Red', userIds: [bob.id] }] } }));
    expect(b.breakouts.rooms.map(({ name, userIds }) => [name, userIds])).toEqual([['Red', []]]);
    await expect(b.breakouts.enter()).rejects.toThrow("not the user's room");
  });

  it('a nonsensical end does not keep the device busy', async () => {
    const { calls: [, b], media, users: [, bob], groupId } = await setUp(['alice', 'bob']) as unknown as Fixed;
    const { note } = media.find(groupId, bob.id)!.options.handlers;
    const timer = jest.spyOn(globalThis, 'setTimeout');
    note(JSON.stringify({ breakouts: { rooms: [{ id: crypto.randomUUID(), name: 'Red', userIds: [bob.id] }], endsAt: 1e300 } }));
    expect(b.breakouts.rooms).toHaveLength(1);
    // Browsers do not wait at all if it is more than this
    for (const [, delay] of timer.mock.calls) expect(delay ?? 0).toBeLessThan(2 ** 31);
    timer.mockRestore();
  });
});
