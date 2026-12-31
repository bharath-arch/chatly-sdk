import { CallManager } from '../src/calls/callManager.js';
import type { CallManagerOptions } from '../src/calls/callManager.js';
import type { Call } from '../src/calls/call.js';
import type { GroupCallInfo } from '../src/calls/groupCallWatcher.js';
import type { GroupCall } from '../src/calls/groupCall.js';
import { parseGroupCallMessage } from '../src/calls/groupMessages.js';
import { parseCallSignal } from '../src/calls/signals.js';
import { ConfigError, IdentityChangedError, NetworkError, ValidationError } from '../src/index.js';
import type { ChatSDKConfig, GroupCallDirectory, Message } from '../src/index.js';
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
    const seen: string[][] = [];
    calls.on('group-call', ({ participants }: GroupCallInfo) => seen.push(participants));
    const join = async () => {
      const call = await calls.joinGroupCall(groupId);
      call.on('unreachable', (contactId: string, error: unknown) => unreachable.push([contactId, error]));
      return call;
    };
    return { ...device, id, calls, join, unreachable, seen };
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
      handlers: { joined() {}, left() {}, media() {}, connected() {}, muted() {}, note() {}, data() {}, speaking() {}, connection() {}, ended() {} },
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
      handlers: { joined() {}, left() {}, media() {}, connected() {}, muted() {}, note() {}, data() {}, speaking() {}, connection() {}, ended() {} },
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

describe('a host', () => {
  const withHost = async () => {
    installDevices();
    const all = await setUp(['alice', 'bob', 'carol']);
    const [alice, bob, carol] = all.users as [User, User, User];
    all.media.hosts.add(alice.id);
    const calls = [await alice.join(), await bob.join(), await carol.join()] as [GroupCall, GroupCall, GroupCall];
    return { ...all, alice, bob, carol, calls };
  };

  it('is known, and nobody else can do what they can', async () => {
    const { alice, calls: [host, guest] } = await withHost();
    expect([host.isHost, guest.isHost]).toEqual([true, false]);
    for (const attempt of [() => guest.mute(alice.id), () => guest.muteEveryone(), () => guest.remove(alice.id), () => guest.lock(), () => guest.endForEveryone()]) {
      await expect(attempt()).rejects.toThrow('Only a host');
    }
    expect(host.endReason).toBeUndefined();
    expect(host.isLocked).toBe(false);
  });

  it('turns off what others send, and only they can turn it on again', async () => {
    const { bob, roomOf, calls: [host, guest] } = await withHost();
    await guest.local.turnOnMicrophone();
    await guest.local.turnOnCamera();
    await guest.screen.start();
    const muted: string[] = [];
    guest.on('muted', (source: string) => muted.push(source));
    await until(() => roomOf(bob).media.state.microphone && roomOf(bob).media.state.screen);
    for (const source of ['microphone', 'camera', 'screen'] as const) await host.mute(bob.id, source);
    await until(() => muted.length === 3);
    expect(muted.sort()).toEqual(['camera', 'microphone', 'screen']);
    await until(() => Object.values(roomOf(bob).media.state).every((isOn) => !isOn));
    // The app does not show a microphone as on that nobody hears
    expect([guest.local.isMicrophoneOn, guest.local.isCameraOn, guest.screen.isOn]).toEqual([false, false, false]);

    await guest.local.turnOnMicrophone();
    await until(() => roomOf(bob).media.state.microphone);
  });

  it('mutes everyone except the hosts', async () => {
    const { alice, bob, carol, roomOf, calls } = await withHost();
    for (const call of calls) await call.local.turnOnMicrophone();
    await until(() => [alice, bob, carol].every((user) => roomOf(user).media.state.microphone));
    await calls[0].muteEveryone();
    await until(() => !roomOf(bob).media.state.microphone && !roomOf(carol).media.state.microphone);
    expect(roomOf(alice).media.state.microphone).toBe(true);
  });

  it('puts someone out, who then hears nothing of what comes next', async () => {
    const { alice, bob, carol, roomOf, media, calls: [host, guest, other] } = await withHost();
    await until(() => host.participants.every(({ hasKey }) => hasKey));
    const old = roomOf(bob);
    await host.remove(bob.id);
    expect(guest.endReason).toBe('removed');
    await until(() => host.participants.length === 1 && media.canHear(roomOf(carol), roomOf(alice)));
    await until(() => !media.canHear(old, roomOf(alice)) && !media.canHear(old, roomOf(carol)));
    expect(other.endReason).toBeUndefined();
  });

  it('locks the call, which everyone sees, and ends it for everyone', async () => {
    const { calls } = await withHost();
    const [host, guest] = calls;
    const locked: boolean[] = [];
    guest.on('locked', (isLocked: boolean) => locked.push(isLocked));
    await host.lock();
    await host.lock();
    expect(guest.isLocked).toBe(true);
    await host.lock(false);
    expect(locked).toEqual([true, false]);
    await host.endForEveryone();
    expect(calls.map(({ endReason }) => endReason)).toEqual(['closed', 'closed', 'closed']);
  });

  it('a note of the media server that makes no sense changes nothing', async () => {
    const { bob, roomOf, calls: [, guest] } = await withHost();
    for (const note of ['', 'x', 'null', '5', '[]', '{"isLocked":"yes"}']) roomOf(bob).options.handlers.note(note);
    expect(guest.isLocked).toBe(false);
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
      mediaServer: new FakeMediaServer(), groupCalls: { join: async () => ({ url: 'x', token: 'wrong' }), participants: async () => [] } as unknown as GroupCallDirectory,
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

describe('who to show', () => {
  const threePeople = async () => {
    installDevices();
    const all = await setUp(['alice', 'bob', 'carol']);
    const [alice, bob, carol] = all.users as [User, User, User];
    const calls = [await alice.join(), await bob.join(), await carol.join()] as [GroupCall, GroupCall, GroupCall];
    await until(() => calls[0].participants.length === 2);
    const speak = (...ids: string[]) => all.roomOf(alice).options.handlers.speaking(ids);
    const seen = (id: string) => calls[0].participants.find(({ userId }) => userId === id)!;
    return { ...all, alice, bob, carol, calls, speak, seen };
  };

  it('the active speaker stays while they speak, and does not jump to someone louder', async () => {
    const { alice, bob, carol, calls, speak, seen } = await threePeople();
    const speakers: string[] = [];
    calls[0].on('speaker', ({ userId }) => speakers.push(userId));
    expect(calls[0].activeSpeaker).toBeUndefined();
    speak(alice.id, bob.id); // The user is not their own speaker
    expect(calls[0].activeSpeaker?.userId).toBe(bob.id);
    speak(carol.id, bob.id);
    expect(speakers).toEqual([bob.id]);
    expect([seen(bob.id).isSpeaking, seen(carol.id).isSpeaking]).toEqual([true, true]);
    speak(carol.id);
    expect(speakers).toEqual([bob.id, carol.id]);
    speak();
    expect(calls[0].activeSpeaker?.userId).toBe(carol.id); // Who spoke last
    speak('someone the server made up');
    expect(calls[0].activeSpeaker?.userId).toBe(carol.id);
    calls[2].leave();
    await until(() => calls[0].participants.length === 1);
    expect(calls[0].activeSpeaker).toBeUndefined();
  });

  it('a pinned video is always high, and is unpinned when it ends', async () => {
    const { alice, bob, calls, roomOf } = await threePeople();
    const pins: unknown[] = [];
    calls[0].on('pin', (pin) => pins.push(pin));
    const pin = { userId: bob.id, source: 'camera' as const };
    expect(() => calls[0].pin(pin)).toThrow('can be pinned'); // It is off
    await calls[1].local.turnOnCamera();
    calls[0].setQuality(bob.id, 'camera', 'low');
    calls[0].pin(pin);
    calls[0].pin(pin);
    calls[0].setQuality(bob.id, 'camera', 'off'); // Not visible in the grid, but it is pinned
    expect(roomOf(alice).qualities.at(-1)).toEqual([bob.id, 'camera', 'high']);
    expect(calls[1].pinned).toBeUndefined(); // Nobody else notices
    calls[0].pin(undefined);
    expect(roomOf(alice).qualities.at(-1)).toEqual([bob.id, 'camera', 'off']);
    calls[0].pin(pin);
    await calls[1].local.turnOffCamera();
    expect(calls[0].pinned).toBeUndefined();
    await calls[1].screen.start();
    calls[0].pin({ userId: bob.id, source: 'screen' });
    calls[1].leave();
    await until(() => calls[0].pinned === undefined);
    expect(pins).toEqual([pin, undefined, pin, undefined, { userId: bob.id, source: 'screen' }, undefined]);
  });

  it('the connection of everyone is known', async () => {
    const { alice, bob, calls, roomOf, seen } = await threePeople();
    const own: string[] = [];
    calls[0].on('connection', (quality) => own.push(quality));
    const { connection } = roomOf(alice).options.handlers;
    expect(seen(bob.id).connection).toBe('good');
    connection(bob.id, 'poor');
    connection(alice.id, 'lost');
    connection('nobody', 'lost');
    expect(seen(bob.id).connection).toBe('poor');
    expect(own).toEqual(['lost']);
  });
});

describe('hands and reactions', () => {
  const twoPeople = async () => {
    const all = await setUp(['alice', 'bob', 'carol']);
    const [alice, bob, carol] = all.users as [User, User, User];
    const calls = [await alice.join(), await bob.join()] as [GroupCall, GroupCall];
    await until(() => calls.every(({ participants: [other] }) => other?.hasKey));
    return { ...all, alice, bob, carol, calls };
  };

  it('are seen by the others in order, also by those who come later', async () => {
    const { media, alice, bob, carol, calls } = await twoPeople();
    const changed = jest.fn();
    calls[0].on('hands', changed);
    calls[1].raiseHand();
    await until(() => calls[0].raisedHands.length === 1);
    expect(calls[0].participants[0]!.isHandRaised).toBe(true);
    jest.advanceTimersByTime(1_000);
    calls[0].raiseHand();
    calls[0].raiseHand();
    const late = await carol.join();
    await until(() => late.raisedHands.length === 2);
    expect(late.raisedHands).toEqual([bob.id, alice.id]);
    expect(calls[0].raisedHands).toEqual([bob.id, alice.id]);
    calls[1].lowerHand();
    await until(() => late.raisedHands.length === 1 && calls[0].raisedHands.length === 1);
    expect(changed).toHaveBeenCalledTimes(3);
    calls[0].leave();
    await until(() => late.raisedHands.length === 0);
    expect(Buffer.concat(media.data).toString()).not.toMatch(/hand|raised/);
  });

  it('arrive in the end, also if the media server lost them at first', async () => {
    const { media, bob, calls } = await twoPeople();
    /** Until the media server got something, and lost it */
    const lost = async (action: () => void) => {
      const { length } = media.data;
      media.losesData = true;
      action();
      await until(() => media.data.length > length);
      await pass(1);
      media.losesData = false;
    };
    await lost(() => calls[1].raiseHand());
    expect(calls[0].raisedHands).toEqual([]);
    await until(() => calls[0].raisedHands.join() === bob.id);
    await lost(() => calls[1].lowerHand());
    expect(calls[0].raisedHands).toEqual([bob.id]);
    await until(() => calls[0].raisedHands.length === 0);
    // And nothing is sent anymore once the call is over
    calls[1].leave();
    await pass(1);
    const { length } = media.data;
    await pass(10);
    expect(media.data.length).toBe(length);
  });

  it('show an emoji to everyone, but not too often', async () => {
    const { alice, calls, roomOf } = await twoPeople();
    const seen: Array<[string, string]> = [];
    for (const call of calls) call.on('reaction', ({ userId, emoji }) => seen.push([userId, emoji]));
    expect(calls[0].react('👍')).toBe(true);
    expect(calls[0].react('🎉')).toBe(false);
    await until(() => seen.length === 2);
    expect(seen).toEqual([[alice.id, '👍'], [alice.id, '👍']]);
    for (const text of ['', 'a', '👍👍', '<b>', '👍 ', 'x'.repeat(100)]) expect(() => calls[0].react(text)).toThrow('one emoji');
    jest.advanceTimersByTime(300);
    expect(calls[0].react('👨‍👩‍👧‍👦')).toBe(true);
    // Changed software that does not wait
    const { data } = calls[0] as unknown as { data: { send(content: object): Promise<void> } };
    for (let i = 0; i < 50; i++) await data.send({ type: 'reaction', emoji: '💥' });
    await pass(1);
    expect(seen.filter(([, emoji]) => emoji === '💥').length).toBeLessThanOrEqual(20);
    expect(roomOf(alice)).toBeDefined();
  });

  it('are ignored if they are malformed', async () => {
    const { calls } = await twoPeople();
    const { data } = calls[0] as unknown as { data: { send(content: unknown): Promise<void> } };
    const seen = jest.fn();
    for (const event of ['reaction', 'hands']) calls[1].on(event, seen);
    for (const bad of [null, 5, {}, { type: 'hand' }, { type: 'hand', raisedAt: 'now' }, { type: 'reaction', emoji: '<img>' }, { type: 'later' }]) await data.send(bad);
    await pass(1);
    expect(seen).not.toHaveBeenCalled();
    await data.send({ type: 'hand', raisedAt: Date.now() + 1e9 }); // A clock that is wrong, or a cheater
    calls[1].raiseHand();
    await until(() => calls[1].raisedHands.length === 2);
  });
});

describe('polls', () => {
  const three = async () => {
    const all = await setUp(['alice', 'bob', 'carol']);
    const [alice, bob, carol] = all.users as [User, User, User];
    const calls = [await alice.join(), await bob.join()] as [GroupCall, GroupCall];
    await until(() => calls.every(({ participants: [other] }) => other?.hasKey));
    return { ...all, alice, bob, carol, calls, bobTells: (content: unknown) => (calls[1] as unknown as { data: { send(content: unknown): Promise<void> } }).data.send(content) };
  };
  const counts = (call: GroupCall) => call.polls.all.map(({ counts }) => counts.join());

  it('count one vote per person, which they can change until it is closed', async () => {
    const { alice, carol, calls: [a, b], media } = await three();
    const id = a.polls.create({ question: 'Lunch?', options: ['Pizza', 'Soup'] });
    await until(() => b.polls.all.length === 1);
    expect(b.polls.all[0]).toEqual({ id, userId: alice.id, question: 'Lunch?', options: ['Pizza', 'Soup'], isMultiple: false, isClosed: false, counts: [0, 0], ownVote: [] });
    b.polls.vote(id, 0);
    b.polls.vote(id, 1);
    a.polls.vote(id, 1);
    await until(() => [a, b].every((call) => counts(call)[0] === '0,2'));
    expect(b.polls.all[0]!.ownVote).toEqual([1]);
    a.polls.vote(id, []);
    await until(() => counts(b)[0] === '0,1');

    // Also for those who come later, and with their vote
    const c = await carol.join();
    await until(() => counts(c)[0] === '0,1');
    c.polls.vote(id, 0);
    await until(() => [a, b].every((call) => counts(call)[0] === '1,1'));

    expect(() => b.polls.close(id)).toThrow('Only the one who started');
    a.polls.close(id);
    await until(() => [b, c].every(({ polls }) => polls.all[0]!.isClosed));
    expect(() => b.polls.vote(id, 0)).toThrow('closed');
    // The vote of someone who leaves still counts
    b.leave();
    await pass(1);
    expect([counts(a), counts(c)]).toEqual([['1,1'], ['1,1']]);
    expect(Buffer.concat(media.data).toString()).not.toMatch(/Lunch|Pizza|poll|vote/);
  });

  it('can allow several options', async () => {
    const { calls: [a, b] } = await three();
    const [one, many] = [false, true].map((isMultiple) => a.polls.create({ question: 'When?', options: ['Mo', 'Tu', 'We'], isMultiple })) as [string, string];
    await until(() => b.polls.all.length === 2);
    b.polls.vote(many, [0, 2, 2]);
    expect(() => b.polls.vote(one, [0, 2])).toThrow('no such choice');
    for (const bad of [3, -1, 0.5, NaN]) expect(() => b.polls.vote(many, bad)).toThrow('no such choice');
    await until(() => counts(a).join('|') === '0,0,0|1,0,1');
  });

  it('cannot be cheated by one participant', async () => {
    const { bob, calls: [a, b], bobTells } = await three();
    const id = a.polls.create({ question: 'Red?', options: ['Yes', 'No'] });
    await until(() => b.polls.all.length === 1);
    // Several votes, in every way
    await bobTells({ type: 'votes', votes: [[id, [0, 1]]] });
    await bobTells({ type: 'votes', votes: [[id, [0, 0]]] });
    await bobTells({ type: 'votes', votes: [[id, [7]]] });
    await pass(1);
    expect(counts(a)).toEqual(['0,0']);
    await bobTells({ type: 'votes', votes: [[id, [0]], [id, [0]]] });
    await until(() => counts(a)[0] === '1,0');
    // To close someone else's poll with another result, he would need its ID. This makes one of his own
    await bobTells({ type: 'poll', id: id.split('/')[1], question: 'Red?', options: ['Yes', 'No'], isMultiple: false, result: [9, 0] });
    await until(() => a.polls.all.length === 2);
    expect(a.polls.all.map(({ userId, isClosed }) => [userId === bob.id, isClosed])).toEqual([[false, false], [true, true]]);
    // His own cannot change after people voted, or after it was closed
    const poll = { type: 'poll', id: 'x', question: 'Tea?', options: ['Yes', 'No'], isMultiple: false };
    await bobTells({ ...poll, result: null });
    await bobTells({ ...poll, question: 'Coffee?', options: ['No', 'Yes'], result: null });
    await bobTells({ ...poll, options: ['A', 'B', 'C'], result: [1, 1, 1] });
    await bobTells({ ...poll, result: [1, 0] });
    await bobTells({ ...poll, result: [0, 5] });
    await bobTells({ ...poll, result: null });
    await until(() => a.polls.all[2]?.isClosed === true);
    await pass(1);
    expect(a.polls.all[2]).toMatchObject({ question: 'Tea?', options: ['Yes', 'No'], counts: [1, 0] });
  });

  it('have limits', async () => {
    const { calls: [a, b], bobTells } = await three();
    const options = ['Yes', 'No'];
    for (const bad of [
      { question: ' ', options }, { question: 'x'.repeat(301), options }, { question: 'x', options: ['Yes'] }, { question: 'x', options: ['Yes', 'Yes'] },
      { question: 'x', options: ['Yes', ''] }, { question: 'x', options: [...'abcdefghijk'] },
    ]) expect(() => a.polls.create(bad)).toThrow(ValidationError);
    for (const action of [() => a.polls.vote('x', 0), () => a.polls.close('x')]) expect(action).toThrow('no such poll');
    // The largest one still fits into a message
    a.polls.create({ question: '\u0001'.repeat(300), options: [...'abcdefghij'].map((letter) => letter + '€'.repeat(99)) });
    for (let i = 1; i < 20; i++) a.polls.create({ question: 'x', options });
    expect(() => a.polls.create({ question: 'x', options })).toThrow('20 polls');
    await until(() => b.polls.all.length === 20);
    for (let i = 0; i < 70; i++) await bobTells({ type: 'poll', id: `${i}`, question: 'x', options, isMultiple: false, result: null });
    await until(() => a.polls.all.length === 80);
    await pass(1);
    expect(a.polls.all.length).toBe(80);
  });
});

describe('questions', () => {
  it('are asked, voted for and answered', async () => {
    const { users: [alice, bob, carol] } = await setUp(['alice', 'bob', 'carol']) as unknown as { users: [User, User, User] };
    const [a, b] = [await alice.join(), await bob.join()];
    await until(() => [a, b].every(({ participants: [other] }) => other?.hasKey));
    const all = (call: GroupCall) => call.questions.all.map(({ text, upvotes, answeredBy }) => `${text} ${upvotes}${answeredBy ? ' answered' : ''}`).join();
    const [why, how] = [a.questions.ask('Why?'), a.questions.ask('How?')];
    await until(() => all(b) === 'Why? 0,How? 0');
    b.questions.upvote(how);
    b.questions.upvote(how);
    await until(() => all(a) === 'How? 1,Why? 0'); // The one with more votes first
    expect(b.questions.all[0]).toEqual({ id: how, userId: alice.id, text: 'How?', upvotes: 1, isUpvoted: true, answeredBy: undefined });
    const c = await carol.join();
    await until(() => all(c) === 'How? 1,Why? 0');
    c.questions.upvote(how);
    b.questions.markAnswered(how);
    await until(() => [a, b, c].every((call) => all(call) === 'Why? 0,How? 2 answered'));
    expect(a.questions.all[1]!.answeredBy).toBe(bob.id);
    b.questions.markAnswered(how, false);
    b.questions.upvote(how, false);
    await until(() => all(a) === 'How? 1,Why? 0');
    expect(() => a.questions.upvote(why)).toThrow('own question');
    expect(() => a.questions.upvote('x')).toThrow('no such question');
    for (const bad of ['', '  ', 'x'.repeat(501)]) expect(() => a.questions.ask(bad)).toThrow(ValidationError);
  });

  it('do not believe someone who votes for their own, twice, or changes the text', async () => {
    const { users: [alice, bob] } = await setUp(['alice', 'bob']) as unknown as { users: [User, User] };
    const [a, b] = [await alice.join(), await bob.join()];
    await until(() => [a, b].every(({ participants: [other] }) => other?.hasKey));
    const tell = (content: unknown) => (b as unknown as { data: { send(content: unknown): Promise<void> } }).data.send(content);
    const id = a.questions.ask('Why?');
    await tell({ type: 'question', id: 'own', text: 'Me?' });
    await tell({ type: 'question', id: 'own', text: 'You?' });
    await tell({ type: 'marks', upvoted: [id, id], answered: [] });
    await tell({ type: 'marks', upvoted: [`${bob.id}/own`, id], answered: [] });
    await until(() => a.questions.all.some(({ upvotes }) => upvotes === 1));
    expect(a.questions.all.map(({ text, upvotes }) => [text, upvotes])).toEqual([['Why?', 1], ['Me?', 0]]);
  });
});

it('polls and questions that are malformed are ignored', () => {
  const poll = { type: 'poll', id: 'a', question: 'q', options: ['1', '2'], isMultiple: true, result: null };
  const good = [
    poll, { ...poll, result: [0, 3] }, { type: 'votes', votes: [['x/a', [0]]] }, { type: 'question', id: 'a', text: 't' },
    { type: 'marks', upvoted: ['x/a'], answered: [] },
  ];
  // What is not known is left out
  for (const message of good) expect(parseGroupCallMessage({ ...message, more: 1 })).toEqual(message);
  for (const bad of [
    { ...poll, id: 'a/b' }, { ...poll, id: 5 }, { ...poll, question: ' ' }, { ...poll, options: ['1'] }, { ...poll, options: 'ab' }, { ...poll, options: ['1', 2] },
    { ...poll, isMultiple: 1 }, { ...poll, result: [1] }, { ...poll, result: [1, -1] }, { ...poll, result: [1, 1.5] }, { ...poll, result: undefined },
    { type: 'votes', votes: {} }, { type: 'votes', votes: [['x']] }, { type: 'votes', votes: [['x', ['0']]] }, { type: 'votes', votes: Array(41).fill(['x', [0]]) },
    { type: 'question', id: 'a', text: '' }, { type: 'question', text: 't' }, { type: 'marks', upvoted: ['x'] }, { type: 'marks', upvoted: ['x', 'x'], answered: [] },
  ]) expect(parseGroupCallMessage(bad)).toBeUndefined();
});

describe('a call in progress', () => {
  it('is seen by the members, who can join late, and ends when the last one leaves', async () => {
    const { users } = await setUp(['alice', 'bob', 'carol']);
    const [alice, bob, carol] = users as [User, User, User];
    const first = await alice.join();
    await until(() => bob.seen.length === 1 && carol.seen.length === 1);
    expect(bob.seen).toEqual([[alice.id]]);
    const second = await bob.join();
    await until(() => carol.seen.length === 2);
    expect(carol.seen[1]).toEqual([alice.id, bob.id]);
    first.leave();
    await until(() => carol.seen.length === 3);
    await alice.join(); // Leave and join again
    second.leave();
    alice.calls.activeGroupCall!.leave();
    await until(() => carol.seen.at(-1)!.length === 0);
    const { length } = carol.seen;
    await pass(40);
    expect(carol.seen).toHaveLength(length); // Nobody is asked about a call that is over
  });

  it('ends when the last one crashes', async () => {
    const { media, users, roomOf } = await setUp(['alice', 'bob']);
    const [alice, bob] = users as [User, User];
    await alice.join();
    await until(() => bob.seen.length === 1);
    media.exit(roomOf(alice)); // The media server noticed, and nobody else
    await until(() => bob.seen.length === 2);
    expect(bob.seen[1]).toEqual([]);
  });

  it('is not shown if it was over before the user came online', async () => {
    const { network, users } = await setUp(['alice', 'bob']);
    const [alice, bob] = users as [User, User];
    await bob.sdk.disconnect();
    const call = await alice.join();
    await pass(1);
    call.leave();
    expect(network.sent.some(({ receiverId }) => receiverId === bob.id)).toBe(true);
    await bob.sdk.reconnect();
    await pass(3);
    expect(bob.seen).toEqual([]);
  });

  it('can be asked for when the app starts, and is then followed', async () => {
    const { users, user, groupId } = await setUp(['alice', 'bob']);
    const [alice, bob] = users as [User, User];
    expect(await bob.calls.groupCallParticipants(groupId)).toEqual([]);
    expect(bob.seen).toEqual([]);
    const call = await alice.join();
    expect(await bob.calls.groupCallParticipants(groupId)).toEqual([alice.id]);
    call.leave();
    await until(() => bob.seen.at(-1)?.length === 0);
    const without = await user('without', { groupCalls: undefined } as never);
    await expect(without.calls.groupCallParticipants(groupId)).rejects.toThrow(ConfigError);
  });

  it('is announced by the one who starts it, once', async () => {
    const { network, users } = await setUp(['alice', 'bob', 'carol']);
    const [alice, bob, carol] = users as [User, User, User];
    await alice.join();
    await pass(2);
    const toCarol = () => network.sent.filter(({ receiverId }) => receiverId === carol.id).length;
    expect(toCarol()).toBe(1);
    await bob.join();
    await pass(2);
    expect(toCarol()).toBe(1);
  });

  it('is not believed if someone else says so, or says it too often', async () => {
    const { media, users, user, groupId } = await setUp(['alice', 'bob']);
    const [alice, bob] = users as [User, User];
    const mallory = await user('mallory');
    const ask = jest.fn(media.directory(bob.id).participants);
    const watching = new CallManager(bob.sdk, { groupCalls: { ...media.directory(bob.id), participants: ask } });
    open.push({ close: () => watching.close() });
    await mallory.sdk.sendCallSignal(mallory.id, bob.id, 'x', { action: 'group-call', groupId });
    await mallory.sdk.sendCallSignal(mallory.id, bob.id, 'x', { action: 'group-call', groupId: 'unknown' });
    await pass(1);
    expect(ask).not.toHaveBeenCalled();
    await alice.join();
    await until(() => ask.mock.calls.length === 1);
    for (let i = 0; i < 20; i++) await alice.sdk.sendCallSignal(alice.id, bob.id, 'x', { action: 'group-call', groupId });
    await pass(1);
    expect(ask.mock.calls.length).toBeLessThanOrEqual(2);
  });

  it('stays known while the server cannot be asked', async () => {
    const { media, users, groupId } = await setUp(['alice', 'bob']);
    const [alice, bob] = users as [User, User];
    let fails = false;
    const directory = media.directory(bob.id);
    const watching = new CallManager(bob.sdk, {
      groupCalls: { ...directory, participants: async (id) => { if (fails) throw new NetworkError('offline'); return directory.participants(id); } },
    });
    open.push({ close: () => watching.close() });
    const seen: string[][] = [];
    watching.on('group-call', ({ participants }: GroupCallInfo) => seen.push(participants));
    const call = await alice.join();
    await watching.groupCallParticipants(groupId);
    fails = true;
    await pass(40);
    expect(seen).toEqual([[alice.id]]);
    fails = false;
    call.leave();
    await until(() => seen.length === 2);
  });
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
