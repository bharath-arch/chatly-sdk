import { CallManager } from '../src/calls/callManager.js';
import type { CallManagerOptions, MissedCall } from '../src/calls/callManager.js';
import { LocalMedia } from '../src/calls/localMedia.js';
import type { Call } from '../src/calls/call.js';
import { ChatSDK, ConfigError, EVENTS, InMemoryKeyStore, InMemoryMessageStore, LogLevel, NetworkError } from '../src/index.js';
import { newServer, newUser } from './helpers/devices.js';
import { Network } from './helpers/network.js';
import { FakePeer, FakeTrack, installDevices, installWebRTC } from './helpers/webrtc.js';

const tick = () => new Promise((resolve) => setImmediate(resolve));
/** Waits in real time, also while the timers of the calls are fake */
async function until(condition: () => boolean, what = String(condition)) {
  for (let i = 0; i < 10_000; i++) {
    if (condition()) return;
    await tick();
    if (i % 100 === 99) jest.advanceTimersByTime(100); // Tabs wait for each other a little
  }
  throw new Error(`Never happened: ${what}`);
}
const settle = async () => {
  for (let i = 0; i < 300; i++) {
    await tick();
    if (i === 100) jest.advanceTimersByTime(100);
  }
};

const open: Array<{ close(): Promise<void> }> = [];
beforeEach(() => {
  installWebRTC();
  FakePeer.network = false; // Calls stay at `connecting`, unless a test is about more
  // Only what the calls wait for, so that everything else runs normally
  jest.useFakeTimers({
    doNotFake: ['setImmediate', 'clearImmediate', 'nextTick', 'queueMicrotask', 'performance', 'setInterval', 'clearInterval'],
  });
});
afterEach(async () => {
  let isDone = false;
  const closing = Promise.all(open.splice(0).map(({ close }) => close())).then(() => (isDone = true));
  while (!isDone) {
    await tick();
    jest.advanceTimersByTime(100); // Signals that are being tried again
  }
  await closing;
  jest.useRealTimers();
});

function listen(sdk: ChatSDK, options?: CallManagerOptions) {
  const calls = new CallManager(sdk, options);
  const seen = { incoming: [] as Call[], missed: [] as MissedCall[] };
  calls.on('incoming', (call: Call) => seen.incoming.push(call));
  calls.on('missed', (missed: MissedCall) => seen.missed.push(missed));
  open.push({ close: async () => { await calls.close(); await sdk.disconnect(); } });
  return { sdk, calls, ...seen };
}

/** Several tabs share one key store. Node.js has no locks for them, but runs in one thread. */
class SharedKeyStore extends InMemoryKeyStore {
  readonly lockName = 'test';
}

async function setUp(bobOptions?: CallManagerOptions) {
  const network = new Network();
  const server = newServer();
  const user = async (name: string, options?: CallManagerOptions) => {
    const transport = network.transport();
    const keyStore = new SharedKeyStore();
    const device = await newUser(server, name, { transport, keyStore, messageStore: new InMemoryMessageStore(), deliveryReceipts: false });
    const tab = async () => {
      const sdk = new ChatSDK({ ...server, keyStore, transport: network.transport(), messageStore: new InMemoryMessageStore(), logLevel: LogLevel.NONE });
      sdk.on(EVENTS.ERROR, () => {});
      await sdk.setCurrentUser(device.profile);
      return listen(sdk, options);
    };
    return { id: device.profile.id, transport, tab, ...listen(device.sdk, options) };
  };
  return { network, server, user, alice: await user('alice'), bob: await user('bob', bobOptions) };
}

/** Alice calls Bob, and his device rings */
async function ringing(options?: CallManagerOptions) {
  const all = await setUp(options);
  const outgoing = await all.alice.calls.call(all.bob.id, { video: true });
  await until(() => all.bob.incoming.length === 1 && outgoing.state === 'ringing');
  return { ...all, outgoing, incoming: all.bob.incoming[0]! };
}
async function accepted() {
  const all = await ringing();
  await all.incoming.accept();
  await until(() => all.outgoing.state === 'connecting');
  return all;
}

describe('a call', () => {
  it('rings, is accepted, and ends for both when one hangs up', async () => {
    const { alice, bob, outgoing, incoming } = await ringing();
    expect(incoming).toMatchObject({ id: outgoing.id, contactId: alice.id, direction: 'incoming', video: true, state: 'ringing' });
    const states: string[] = [];
    outgoing.on('state', (state) => states.push(state));
    await incoming.accept();
    await until(() => outgoing.state === 'connecting');
    expect(bob.calls.activeCall).toBe(incoming);
    incoming.end();
    await until(() => outgoing.state === 'ended');
    expect([incoming.endReason, outgoing.endReason]).toEqual(['hung-up', 'hung-up']);
    expect(states).toEqual(['connecting', 'ended']);
    expect([alice.calls.activeCall, bob.calls.activeCall]).toEqual([undefined, undefined]);
    expect(bob.missed).toEqual([]);
  });

  it('can be declined, and another one can follow', async () => {
    const { alice, bob, outgoing, incoming } = await ringing();
    incoming.decline();
    await until(() => outgoing.state === 'ended');
    expect(outgoing.endReason).toBe('declined');
    expect(bob.missed).toEqual([]);
    await alice.calls.call(bob.id);
    await until(() => bob.incoming.length === 2);
  });

  it('is missed when the caller gives up', async () => {
    const { alice, bob, outgoing, incoming } = await ringing();
    outgoing.end();
    await until(() => incoming.state === 'ended');
    expect([outgoing.endReason, incoming.endReason]).toEqual(['cancelled', 'cancelled']);
    expect(bob.missed).toEqual([{ callId: outgoing.id, contactId: alice.id, video: true }]);
    await expect(incoming.accept()).rejects.toThrow('ringing');
  });

  it('is missed when nobody answers', async () => {
    const { bob, outgoing, incoming } = await ringing();
    jest.advanceTimersByTime(44_000);
    expect(outgoing.state).toBe('ringing');
    jest.advanceTimersByTime(2_000);
    await until(() => incoming.state === 'ended');
    expect(outgoing.endReason).toBe('no-answer');
    expect(bob.missed).toHaveLength(1);
  });

  it('stops ringing if the caller vanished', async () => {
    const { alice, bob, incoming } = await ringing();
    await alice.sdk.disconnect();
    jest.advanceTimersByTime(56_000);
    expect(incoming.endReason).toBe('no-answer');
    expect(bob.missed).toHaveLength(1);
  });

  it('is refused while the other person is in a call', async () => {
    const { bob, user } = await accepted();
    const carol = await user('carol');
    const third = await carol.calls.call(bob.id);
    await until(() => third.state === 'ended');
    expect(third.endReason).toBe('busy');
    expect(bob.incoming).toHaveLength(1);
    expect(bob.missed).toEqual([{ callId: third.id, contactId: carol.id, video: false }]);
    expect(bob.calls.activeCall?.state).toBe('connecting');
  });

  it('cannot be started or accepted while there is another one', async () => {
    const { alice, bob, user } = await setUp();
    const carol = await user('carol');
    await alice.calls.call(bob.id);
    await expect(alice.calls.call(carol.id)).rejects.toThrow('already a call');
    await until(() => bob.incoming.length === 1);
    await carol.calls.call(bob.id);
    await until(() => bob.incoming.length === 2); // Both ring
    await bob.incoming[0]!.accept();
    await expect(bob.incoming[1]!.accept()).rejects.toThrow('End the other call first');
    expect(bob.incoming[1]!.state).toBe('ringing');
    await expect(alice.calls.call(alice.id)).rejects.toThrow('yourself');
  });

  it('connects by itself when both call each other', async () => {
    const { alice, bob } = await setUp();
    const [first, second] = await Promise.all([alice.calls.call(bob.id), bob.calls.call(alice.id)]);
    await until(() => first.state === 'connecting' && second.state === 'connecting');
    expect(first.id).toBe(second.id);
    expect([...alice.incoming, ...bob.incoming, ...alice.missed, ...bob.missed]).toEqual([]);
    first.end();
    await until(() => second.state === 'ended');
  });

  it('replaces the old one when the same person calls again, such as after a crash', async () => {
    const { network, alice, bob, incoming } = await accepted();
    // Alice's app starts again and has forgotten the call. Bob does not know yet.
    network.refuse = () => true;
    alice.calls.activeCall!.end();
    jest.advanceTimersByTime(20_000);
    await settle();
    network.refuse = () => false;
    await alice.calls.call(bob.id);
    await until(() => bob.incoming.length === 2);
    expect(incoming.state).toBe('ended');
    expect(bob.incoming[1]!.state).toBe('ringing');
  });
});

describe('an old invite', () => {
  it('never rings, and is missed once', async () => {
    const { network, alice, bob } = await setUp();
    await bob.transport.disconnect();
    const call = await alice.calls.call(bob.id);
    call.end();
    await settle();
    await bob.transport.connect(bob.id);
    await until(() => bob.missed.length === 1);
    expect(bob.missed[0]).toMatchObject({ callId: call.id });
    // A dishonest server sends it once more
    await network.deliver(bob.id, network.sent[0]!);
    jest.advanceTimersByTime(60_000);
    await settle();
    expect(bob.missed).toHaveLength(1);
    expect(bob.incoming).toEqual([]);
  });

  it('is missed if the caller crashed and does not confirm it', async () => {
    const { alice, bob } = await setUp();
    await bob.transport.disconnect();
    await alice.calls.call(bob.id);
    alice.sdk.onCallSignal(undefined); // Gone, without saying so
    await bob.transport.connect(bob.id);
    await settle();
    expect(bob.missed).toEqual([]);
    jest.advanceTimersByTime(11_000);
    expect(bob.missed).toHaveLength(1);
    expect(bob.incoming).toEqual([]);
  });

  it('still rings if the caller is waiting, whatever the clocks say', async () => {
    const { alice, bob } = await setUp();
    await bob.transport.disconnect();
    const call = await alice.calls.call(bob.id);
    jest.advanceTimersByTime(30_000);
    jest.setSystemTime(Date.now() + 24 * 3600_000); // Bob's clock is a day ahead
    await bob.transport.connect(bob.id);
    await until(() => bob.incoming.length === 1);
    expect(call.state).toBe('ringing');
  });
});

describe('allowCall', () => {
  it('ignores callers, who hear nothing', async () => {
    const { alice, bob } = await setUp({ allowCall: async () => false });
    const call = await alice.calls.call(bob.id);
    await settle();
    expect(call.state).toBe('calling');
    expect([bob.incoming, bob.missed]).toEqual([[], []]);
  });

  it('refuses when it fails', async () => {
    const { alice, bob } = await setUp({ allowCall: () => { throw new Error('database down'); } });
    await alice.calls.call(bob.id);
    await settle();
    expect(bob.incoming).toEqual([]);
  });

  it('cannot be skipped by confirming too early', async () => {
    let answer!: (allowed: boolean) => void;
    const { alice, bob } = await setUp({ allowCall: () => new Promise((resolve) => (answer = resolve)) });
    await alice.sdk.sendCallSignal(alice.id, bob.id, 'call', { action: 'invite', video: false });
    await alice.sdk.sendCallSignal(alice.id, bob.id, 'call', { action: 'ring' });
    await settle();
    expect(bob.incoming).toEqual([]);
    answer(true);
    await until(() => bob.incoming.length === 1);
  });
});

describe('a bad connection', () => {
  it('tells the caller at once that calling is not possible', async () => {
    const { network, alice, bob } = await setUp();
    network.refuse = () => true;
    await expect(alice.calls.call(bob.id)).rejects.toThrow(NetworkError);
    expect(alice.calls.activeCall).toBeUndefined();
  });

  it('delays an answer, but does not lose it', async () => {
    const { network, outgoing, incoming } = await ringing();
    network.refuse = () => true;
    const answer = incoming.accept();
    await settle();
    network.refuse = () => false;
    jest.advanceTimersByTime(1_000);
    await answer;
    await until(() => outgoing.state === 'connecting');
  });

  it('ends the call if it stays bad', async () => {
    const { network, incoming } = await ringing();
    network.refuse = () => true;
    const answer = incoming.accept();
    const refused = expect(answer).rejects.toThrow(NetworkError);
    for (let i = 0; i < 17; i++) {
      await settle();
      jest.advanceTimersByTime(1_000);
    }
    await refused;
    expect(incoming.endReason).toBe('failed');
  });
});

describe('several tabs', () => {
  const twoTabs = async () => {
    const all = await setUp();
    const tab = await all.bob.tab();
    const outgoing = await all.alice.calls.call(all.bob.id);
    await until(() => all.bob.incoming.length === 1 && tab.incoming.length === 1);
    return { ...all, tab, outgoing };
  };

  it('all ring, and stop when one accepts', async () => {
    const { bob, tab, outgoing } = await twoTabs();
    await tab.incoming[0]!.accept();
    await until(() => bob.incoming[0]!.state === 'ended' && outgoing.state === 'connecting');
    expect(bob.incoming[0]!.endReason).toBe('answered-elsewhere');
    expect([bob.missed, tab.missed]).toEqual([[], []]);
    // The tab that has the call hears that it is over, whichever tab decrypts it
    outgoing.end();
    await until(() => tab.incoming[0]!.state === 'ended');
    expect(tab.incoming[0]!.endReason).toBe('hung-up');
  });

  it('stop when one declines', async () => {
    const { bob, tab, outgoing } = await twoTabs();
    bob.incoming[0]!.decline();
    await until(() => tab.incoming[0]!.state === 'ended' && outgoing.state === 'ended');
    expect(outgoing.endReason).toBe('declined');
  });

  it('are busy together', async () => {
    const { bob, tab, user } = await twoTabs();
    await tab.incoming[0]!.accept();
    const carol = await user('carol');
    const third = await carol.calls.call(bob.id);
    await until(() => third.state === 'ended' && bob.missed.length === 1 && tab.missed.length === 1);
    expect(third.endReason).toBe('busy');
    expect(bob.incoming).toHaveLength(1); // The free tab does not ring, not even for a moment
  });

  it('closing one does not decline for the others', async () => {
    const { bob, tab, outgoing } = await twoTabs();
    await bob.calls.close();
    await settle();
    expect(outgoing.state).toBe('ringing');
    await tab.incoming[0]!.accept();
    await until(() => outgoing.state === 'connecting');
  });

  it('do not ring in the second tab when both people call each other', async () => {
    const { alice, bob } = await setUp();
    const [aliceTab, bobTab] = [await alice.tab(), await bob.tab()];
    const [first, second] = await Promise.all([alice.calls.call(bob.id), bob.calls.call(alice.id)]);
    await until(() => first.state === 'connecting' && second.state === 'connecting');
    await settle();
    for (const { incoming } of [aliceTab, bobTab]) expect(incoming.filter(({ state }) => state === 'ringing')).toEqual([]);
  });
});

it('closing ends the call and forgets its keys', async () => {
  const { alice, bob, outgoing, incoming } = await accepted();
  await bob.calls.close();
  await until(() => outgoing.state === 'ended');
  expect(incoming.endReason).toBe('hung-up');
  await expect(bob.sdk.sendCallSignal(bob.id, alice.id, outgoing.id, { action: 'end' })).rejects.toThrow('over');
  await expect(bob.calls.call(alice.id)).rejects.toThrow('closed');
});

describe('the connection', () => {
  const connected = async () => {
    FakePeer.network = true;
    const all = await ringing();
    await all.incoming.accept();
    await until(() => all.outgoing.state === 'connected' && all.incoming.state === 'connected');
    const [first, second] = FakePeer.all as [FakePeer, FakePeer];
    // Bob gets ready before he answers
    return { ...all, bobPeer: first, alicePeer: second };
  };
  const control = (call: Call) => (call as unknown as { connection: { setTrack(source: string, track: unknown): Promise<void> } }).connection;

  it('sends candidates in batches, so that they fit the limits of the server', async () => {
    const { network, alicePeer, bobPeer } = await connected();
    await until(() => alicePeer.candidates.length === 3 && bobPeer.candidates.length === 3);
    // invite, received, ring, accept, two descriptions, two batches
    expect(network.sent).toHaveLength(8);
  });

  it('says what is turned on, and sends the tracks on the right lines', async () => {
    const { alicePeer, bobPeer, incoming, outgoing } = await connected();
    const seen: unknown[] = [];
    incoming.on('remote-media', (state) => seen.push(state));
    const [camera, screen] = [new FakeTrack('video'), new FakeTrack('video')];
    await control(outgoing).setTrack('camera', camera);
    await control(outgoing).setTrack('screen', screen);
    expect(alicePeer.transceivers.map(({ sender }) => sender.track)).toEqual([null, camera, screen, null]);
    expect(incoming.remoteMedia).toEqual({ microphone: false, camera: true, screen: true, screenAudio: false });
    await control(outgoing).setTrack('camera', null);
    expect(incoming.remoteMedia.camera).toBe(false);
    expect(seen).toHaveLength(3);
    // The other way, without a new offer
    await control(incoming).setTrack('microphone', new FakeTrack('audio'));
    expect(outgoing.remoteMedia.microphone).toBe(true);
    expect([alicePeer.offers, bobPeer.offers]).toEqual([[false], []]);
    expect(bobPeer.transceivers.map(({ direction }) => direction)).toEqual(Array(4).fill('sendrecv'));
  });

  it('ignores nonsense about media from the other side', async () => {
    const { alicePeer, incoming } = await connected();
    for (const data of ['', '{', 'null', '{"type":"media"}', '{"type":"media","state":5}', 'x'.repeat(2000), 5]) alicePeer.channel.send(data);
    alicePeer.channel.send('{"type":"media","state":{"camera":"yes","microphone":true,"other":true}}');
    expect(incoming.remoteMedia).toEqual({ microphone: true, camera: false, screen: false, screenAudio: false });
    expect(incoming.state).toBe('connected');
  });

  it('hangs up even if the chat server cannot be reached', async () => {
    const { network, incoming, outgoing } = await connected();
    network.refuse = () => true;
    outgoing.end();
    expect(incoming.endReason).toBe('hung-up');
  });

  it.each(['caller', 'recipient'])('is restored after a change of network, noticed by the %s', async (who) => {
    const { alicePeer, bobPeer, outgoing, incoming } = await connected();
    await settle();
    const [peer, call] = who === 'caller' ? [alicePeer, outgoing] : [bobPeer, incoming];
    peer.set('disconnected');
    expect(call.state).toBe('reconnecting');
    await settle();
    expect(alicePeer.offers).toEqual([false]); // It may come back by itself
    jest.advanceTimersByTime(3_000);
    await until(() => call.state === 'connected');
    expect(alicePeer.offers).toEqual([false, true]);
    jest.advanceTimersByTime(60_000);
    expect(call.state).toBe('connected');
  });

  it('ends the call if it cannot be restored', async () => {
    const { alicePeer, outgoing, incoming } = await connected();
    FakePeer.network = false;
    alicePeer.set('failed');
    for (let i = 0; i < 31; i++) {
      await settle();
      jest.advanceTimersByTime(1_000);
    }
    expect(outgoing.endReason).toBe('failed');
    await until(() => incoming.state === 'ended');
    expect(FakePeer.all.every(({ connectionState }) => connectionState === 'closed')).toBe(true);
  });

  it('ends the call if it is never made', async () => {
    const { outgoing } = await accepted();
    await settle();
    jest.advanceTimersByTime(31_000);
    expect(outgoing.endReason).toBe('failed');
  });

  it('fails if the caller sends an offer with other lines', async () => {
    const { alice, bob, incoming } = await ringing();
    alice.sdk.onCallSignal(undefined); // Her app is changed, and makes its own offer
    await incoming.accept();
    const other = new FakePeer({});
    await alice.sdk.sendCallSignal(alice.id, bob.id, incoming.id, { action: 'description', type: 'offer', sdp: JSON.stringify({ from: other.id, kinds: ['audio'] }) });
    await until(() => incoming.state === 'ended');
    expect(incoming.endReason).toBe('failed');
  });

  it('cannot be set up by someone who is not in the call', async () => {
    const { bob, user, incoming } = await ringing();
    await incoming.accept();
    const [peer] = FakePeer.all as [FakePeer];
    const carol = await user('carol');
    await carol.sdk.sendCallSignal(carol.id, bob.id, incoming.id, { action: 'candidates', candidates: [{ candidate: 'evil', sdpMid: null, sdpMLineIndex: null, usernameFragment: null }] });
    await carol.sdk.sendCallSignal(carol.id, bob.id, incoming.id, { action: 'end' });
    await settle();
    expect(JSON.stringify(peer.candidates)).not.toContain('evil');
    expect(incoming.isAccepted).toBe(true);
  });

  it('uses the STUN and TURN servers of the app, and asks once per call', async () => {
    const iceServers = jest.fn(async () => [{ urls: 'turn:turn.example.com', username: 'u', credential: 'c' }]);
    const { bob, alice, outgoing, incoming } = await ringing({ iceServers, relayOnly: true });
    await incoming.accept();
    await until(() => outgoing.isAccepted && FakePeer.all.length === 2);
    expect(FakePeer.all[0]!.configuration).toMatchObject({ iceServers: await iceServers.mock.results[0]!.value, iceTransportPolicy: 'relay' });
    expect(FakePeer.all[1]!.configuration).toMatchObject({ iceServers: [], iceTransportPolicy: 'all' });
    expect(iceServers).toHaveBeenCalledTimes(1);
    expect([alice.missed, bob.missed]).toEqual([[], []]);
  });

  it('tries a direct connection if the servers cannot be found', async () => {
    const { incoming } = await ringing({ iceServers: async () => { throw new Error('offline'); } });
    await incoming.accept();
    expect(incoming.isAccepted).toBe(true);
    expect(FakePeer.all[0]!.configuration).toMatchObject({ iceServers: [] });
  });

  it('never connects directly if only a relay is allowed', async () => {
    const { incoming, outgoing } = await ringing({ iceServers: [{ urls: ['stun:stun.example.com'] }], relayOnly: true });
    await expect(incoming.accept()).rejects.toThrow('The call ended');
    expect(incoming.endReason).toBe('failed');
    expect(FakePeer.all).toEqual([]);
    await until(() => outgoing.state === 'ended');
  });

  it('is not made if the call ended while the servers were looked up', async () => {
    let answer!: (servers: []) => void;
    const { incoming } = await ringing({ iceServers: () => new Promise((resolve) => (answer = resolve)) });
    const accepting = incoming.accept();
    expect(incoming.state).toBe('connecting');
    incoming.end();
    answer([]);
    await expect(accepting).rejects.toThrow('The call ended');
    expect(FakePeer.all).toEqual([]);
  });

  it('needs WebRTC', async () => {
    const { alice, bob } = await setUp();
    Object.assign(globalThis, { RTCPeerConnection: undefined });
    await expect(alice.calls.call(bob.id)).rejects.toThrow(ConfigError);
  });
});

describe('the microphone and camera in a call', () => {
  it('can be turned on while it rings, are sent once connected, and are released at the end', async () => {
    const devices = installDevices();
    FakePeer.network = true;
    const { outgoing, incoming } = await ringing();
    await outgoing.local.turnOnMicrophone();
    await incoming.accept();
    await until(() => incoming.remoteMedia.microphone);
    await incoming.local.turnOnCamera();
    expect(outgoing.remoteMedia).toMatchObject({ camera: true, microphone: false });
    await outgoing.local.mute();
    expect(incoming.remoteMedia.microphone).toBe(false);
    expect(devices.live()).toHaveLength(2);
    outgoing.end();
    expect(devices.live()).toEqual([]);
  });

  it('go on from a preview, which only one call can use', async () => {
    const devices = installDevices();
    const { alice, bob } = await setUp();
    const local = new LocalMedia();
    await local.turnOnCamera();
    const call = await alice.calls.call(bob.id, { local });
    expect(call.local).toBe(local);
    await until(() => bob.incoming.length === 1);
    await expect(bob.incoming[0]!.accept({ local })).rejects.toThrow('another call');
    expect(bob.incoming[0]!.state).toBe('ringing');
    call.end();
    expect(devices.live()).toEqual([]);
    await expect(alice.calls.call(bob.id, { local })).rejects.toThrow('stopped');
    expect(alice.calls.activeCall).toBeUndefined();
  });
});

describe('sharing a screen', () => {
  const inCall = async () => {
    const devices = installDevices();
    FakePeer.network = true;
    const all = await ringing();
    await all.incoming.accept();
    await until(() => all.outgoing.state === 'connected' && all.incoming.state === 'connected');
    return { ...all, devices };
  };

  it('happens next to the camera, and the other side can tell them apart', async () => {
    const { devices, outgoing, incoming } = await inCall();
    await outgoing.local.turnOnCamera();
    await outgoing.screen.start();
    expect(incoming.remoteMedia).toEqual({ microphone: false, camera: true, screen: true, screenAudio: true });
    const [, screen] = devices.opened;
    expect(screen!.contentHint).toBe('detail');
    await outgoing.screen.stop();
    expect(incoming.remoteMedia).toEqual({ microphone: false, camera: true, screen: false, screenAudio: false });
    expect(devices.live()).toEqual([devices.opened[0]]); // Only the camera
    await outgoing.screen.start({ audio: false, content: 'motion' });
    expect(outgoing.screen.hasAudio).toBe(false);
    expect(devices.opened.at(-1)!.contentHint).toBe('motion');
  });

  it('stops with the button of the browser', async () => {
    const { devices, outgoing, incoming } = await inCall();
    const changed = jest.fn();
    outgoing.screen.on('change', changed);
    await outgoing.screen.start();
    devices.opened[0]!.unplug();
    await until(() => !incoming.remoteMedia.screen);
    expect(outgoing.screen.isOn).toBe(false);
    expect(devices.live()).toEqual([]); // The sound stops too
    expect(changed).toHaveBeenCalledTimes(2);
  });

  it('works without sound where the browser has none', async () => {
    const { devices, outgoing, incoming } = await inCall();
    devices.hasScreenAudio = false;
    await outgoing.screen.start();
    expect(outgoing.screen.hasAudio).toBe(false);
    expect(incoming.remoteMedia).toMatchObject({ screen: true, screenAudio: false });
  });

  it('says why it did not start, and can be tried again', async () => {
    const { devices, outgoing } = await inCall();
    devices.next = async () => { throw new DOMException('', 'NotAllowedError'); };
    await expect(outgoing.screen.start()).rejects.toMatchObject({ reason: 'cancelled' });
    devices.next = async () => {};
    await outgoing.screen.start();
    await expect(outgoing.screen.start()).rejects.toThrow('already');
    delete (navigator.mediaDevices as Partial<MediaDevices>).getDisplayMedia; // A phone
    await outgoing.screen.stop();
    await expect(outgoing.screen.start()).rejects.toMatchObject({ reason: 'not-supported' });
  });

  it('ends with the call, also while the user still chooses', async () => {
    const { devices, outgoing, incoming } = await inCall();
    await incoming.screen.start();
    let choose!: () => void;
    devices.next = () => new Promise((resolve) => (choose = resolve));
    const starting = outgoing.screen.start();
    outgoing.end();
    choose();
    await expect(starting).rejects.toThrow('ended');
    await until(() => incoming.state === 'ended');
    expect(devices.live()).toEqual([]);
  });

  it('is not possible before the call was accepted', async () => {
    installDevices();
    const { outgoing } = await ringing();
    await expect(outgoing.screen.start()).rejects.toThrow('accepted');
  });
});
