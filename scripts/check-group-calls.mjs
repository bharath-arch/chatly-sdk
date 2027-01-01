// Checks the encryption of group calls in real browsers. With a LiveKit server, two people
// also meet in a room of it. Build first, and install the browsers:
// npx playwright install chromium firefox
//
//   docker run --rm --network host livekit/livekit-server --dev --bind 0.0.0.0 --node-ip <IP address of this computer>
//   LIVEKIT_URL=ws://127.0.0.1:7880 node scripts/check-group-calls.mjs [chromium|firefox ...]
import { readFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { join } from 'node:path';
import { build } from 'esbuild';
import * as playwright from 'playwright';
import { InMemoryKeyDirectory } from '../dist/index.js';
import { ChatServer, LiveKitRooms } from '../dist/server/index.js';

const root = join(import.meta.dirname, '..');
const browsers = process.argv.length > 2 ? process.argv.slice(2) : ['chromium', 'firefox'];
const { LIVEKIT_URL } = process.env;
if (!LIVEKIT_URL && process.env.CI) throw new Error('LIVEKIT_URL is not set');

const PAGE = `
import { createKeyMaterialFromBuffer } from 'livekit-client';
import * as sdk from 'chatly-sdk';
import { CallManager } from 'chatly-sdk/calls';
import { LiveKitMediaServer } from 'chatly-sdk/calls/livekit';
import { createGuardedPeerConnection } from './src/calls/livekit/guardedPeerConnection.ts';

const wait = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
/** A fake microphone, which makes a sound. Web Audio is silent on machines without a sound card */
async function tone() {
  const stream = await navigator.mediaDevices.getUserMedia({ audio: true });
  return stream.getAudioTracks()[0];
}
function picture() {
  const canvas = Object.assign(document.createElement('canvas'), { width: 320, height: 180 });
  const context = canvas.getContext('2d');
  setInterval(() => {
    context.fillStyle = 'hsl(' + performance.now() / 10 + ' 80% 50%)';
    context.fillRect(0, 0, 320, 180);
  }, 50);
  return canvas.captureStream(20).getVideoTracks()[0];
}
function play(track) {
  const element = document.createElement(track.kind);
  // Not muted: Chrome then measures silence
  Object.assign(element, { playsInline: true, srcObject: new MediaStream([track]) });
  document.body.append(element);
  void element.play().catch(() => {});
  return element;
}
const energy = async (receiver) =>
  [...(await receiver.getStats()).values()].find(({ type }) => type === 'inbound-rtp')?.totalAudioEnergy ?? 0;

const key = (byte) => createKeyMaterialFromBuffer(new Uint8Array(32).fill(byte).buffer);
async function workerFrom(url, keyByte) {
  const worker = new Worker(url);
  const keyProviderOptions = { sharedKey: false, ratchetSalt: 'LKFrameEncryptionKey', ratchetWindowSize: 0, failureTolerance: -1, keyringSize: 16, keySize: 256 };
  worker.postMessage({ kind: 'init', data: { keyProviderOptions, loglevel: 5 } });
  worker.postMessage({ kind: 'enable', data: { enabled: true, participantIdentity: 'alice', local: true } });
  worker.postMessage({ kind: 'setKey', data: { participantIdentity: 'alice', isPublisher: true, key: await key(keyByte), keyIndex: 0, updateCurrentKeyIndex: true } });
  return worker;
}
/** Sends a tone from one connection to another, and returns how much of it is heard */
/** What a track itself contains, before it is sent. -1 for video */
async function loudness(track) {
  if (track.kind !== 'audio') return -1;
  const [from, to] = [new RTCPeerConnection(), new RTCPeerConnection()];
  from.onicecandidate = ({ candidate }) => candidate && to.addIceCandidate(candidate);
  to.onicecandidate = ({ candidate }) => candidate && from.addIceCandidate(candidate);
  let receiver;
  to.ontrack = (event) => { ({ receiver } = event); play(event.track); };
  from.addTrack(track);
  await from.setLocalDescription(await from.createOffer());
  await to.setRemoteDescription(from.localDescription);
  await to.setLocalDescription(await to.createAnswer());
  await from.setRemoteDescription(to.localDescription);
  await wait(2500);
  const result = await energy(receiver);
  from.close();
  to.close();
  return result;
}
async function heard({ sendKey, receiveUrl, calledEncrypted, sayAgain }) {
  const worker = await workerFrom(receiveUrl, 1);
  // Not for LiveKit's worker, which does not know how to block
  const connect = receiveUrl === '/chatly.js' ? createGuardedPeerConnection : () => new RTCPeerConnection();
  const [from, to] = [new RTCPeerConnection(), connect({ guardWorker: worker })];
  from.onicecandidate = ({ candidate }) => candidate && to.addIceCandidate(candidate);
  to.onicecandidate = ({ candidate }) => candidate && from.addIceCandidate(candidate);
  const sender = from.addTrack(await tone());
  const about = { participantIdentity: 'alice', trackId: 'track', hasPacketTrailer: false };
  if (sendKey) sender.transform = new RTCRtpScriptTransform(await workerFrom('/chatly.js', sendKey), { ...about, kind: 'encode' });
  let receiver;
  to.ontrack = (event) => {
    ({ receiver } = event);
    receiver.transform = new RTCRtpScriptTransform(worker, { ...about, kind: 'decode', encrypted: calledEncrypted });
    if (sayAgain) worker.postMessage({ kind: 'setEncrypted', data: { ...about, encrypted: false } });
    play(event.track);
  };
  await from.setLocalDescription(await from.createOffer());
  await to.setRemoteDescription(from.localDescription);
  await to.setLocalDescription(await to.createAnswer());
  await from.setRemoteDescription(to.localDescription);
  await wait(3000);
  const result = await energy(receiver);
  from.close();
  to.close();
  return result > 0.001;
}

/** Sends unencrypted media, while the encryption is connected late. Returns what got through */
async function early(isGuarded, configuration = {}) {
  const worker = await workerFrom('/chatly.js', 1);
  const [from, to] = [new RTCPeerConnection(), isGuarded ? createGuardedPeerConnection({ ...configuration, guardWorker: worker }) : new RTCPeerConnection(configuration)];
  from.onicecandidate = ({ candidate }) => candidate && to.addIceCandidate(candidate);
  to.onicecandidate = ({ candidate }) => candidate && from.addIceCandidate(candidate);
  const elements = {};
  const receivers = {};
  to.ontrack = ({ track, receiver }) => {
    elements[track.kind] = play(track);
    receivers[track.kind] = receiver;
    setTimeout(() => {
      receiver.transform = new RTCRtpScriptTransform(worker, { participantIdentity: 'alice', trackId: track.kind, hasPacketTrailer: false, kind: 'decode', encrypted: false });
    }, 2000);
  };
  from.addTrack(await tone());
  from.addTrack(picture());
  await from.setLocalDescription(await from.createOffer());
  await to.setRemoteDescription(from.localDescription);
  await to.setLocalDescription(await to.createAnswer());
  await from.setRemoteDescription(to.localDescription);
  await wait(4000);
  const result = { sound: (await energy(receivers.audio)) > 0.001, picture: elements.video.videoWidth > 0 };
  from.close();
  to.close();
  return result;
}

Object.assign(window, {
  heard, early, picture, tone,
  room: undefined,
  events: [],
  people: {},
  async enter(options, ownKey) {
    const server = new LiveKitMediaServer();
    if (!server.isSupported()) throw new Error('This browser is not supported');
    room = await server.join({
      ...options, iceServers: [], relayOnly: false,
      handlers: {
        joined: (id) => events.push('joined ' + id), left: (id) => events.push('left ' + id),
        connected: (is) => events.push('connected ' + is), ended: (reason) => events.push('ended ' + reason),
        media: (id, media) => { people[id] = media; },
        speaking: (ids) => { if (ids.includes('alice')) window.aliceSpoke = true; }, data() {}, muted: (source) => events.push('muted ' + source), note: (note) => events.push('note ' + note), connection: (id, quality) => events.push('connection ' + id + ' ' + quality),
      },
    });
    await room.setKey(options.userId, 0, new Uint8Array(32).fill(ownKey));
  },
  /** Whether sound of someone can be heard within some seconds */
  async hears(id, seconds) {
    const { receiver, mediaStreamTrack } = room.room.remoteParticipants.get(id).getTrackPublication('microphone').track;
    const element = play(mediaStreamTrack);
    const before = await energy(receiver);
    await wait(seconds * 1000);
    element.remove();
    return (await energy(receiver)) - before > 0.001;
  },
  async sees(id, source, seconds) {
    const element = play(people[id].tracks[source]);
    for (let i = 0; i < seconds * 10; i++) {
      const start = element.currentTime;
      await wait(100);
      if (element.videoWidth > 0 && element.currentTime > start) return true;
    }
    return false;
  },
});
/** Everything together, as in an app */
Object.assign(window, {
  seen: [],
  async start(name, port) {
    window.cryptoErrors = [];
    const transport = new sdk.WebSocketClient('ws://127.0.0.1:' + port, { getToken: (id) => id });
    window.chat = new sdk.ChatSDK({
      transport, keyStore: new sdk.InMemoryKeyStore(), keyDirectory: new sdk.ServerKeyDirectory(transport),
      userStore: new sdk.InMemoryUserStore(), messageStore: new sdk.InMemoryMessageStore(), groupStore: window.groups = new sdk.InMemoryGroupStore(),
      logLevel: sdk.LogLevel.NONE,
    });
    chat.on('error', () => {});
    const user = await chat.createUser(name);
    await chat.setCurrentUser(user);
    await chat.publishKeys();
    window.calls = new CallManager(chat, { mediaServer: new LiveKitMediaServer(), groupCalls: window.directory = sdk.serverGroupCalls(transport) });
    calls.on('group-call', ({ participants }) => seen.push(participants));
    return user;
  },
  async joinCall(groupId) {
    window.call = await calls.joinGroupCall(groupId);
    await Promise.all([call.local.turnOnMicrophone(), call.local.turnOnCamera()]);
  },
  /** The people of whom a picture and sound arrives */
  async received(seconds) {
    window.missing = [];
    if (!call.room.room.isWatched) {
      call.room.room.isWatched = true;
      call.room.room.on('encryptionError', (error) => cryptoErrors.push(String(error)));
    }
    const arrived = await Promise.all(call.participants.map(async ({ userId, streams }) => {
      const participant = call.room.room.remoteParticipants.get(userId);
      const [sound, camera] = ['microphone', 'camera'].map((source) => participant.getTrackPublication(source));
      const element = play(sound.track.mediaStreamTrack);
      const video = play(streams.camera.getVideoTracks()[0]);
      const before = await energy(sound.track.receiver);
      const start = video.currentTime;
      const frames = async () => [...(await camera.track.receiver.getStats()).values()].filter(({ type }) => type === 'inbound-rtp')
        .map(({ packetsReceived, framesReceived, framesDecoded, keyFramesDecoded }) => ({ packetsReceived, framesReceived, framesDecoded, keyFramesDecoded }))[0];
      const framesBefore = await frames();
      await wait(seconds * 1000);
      element.remove();
      video.remove();
      const heardNow = (await energy(sound.track.receiver)) - before;
      if (heardNow > 0.001 && video.videoWidth > 0 && video.currentTime > start) return userId;
      window.missing.push({
        soundStats: [...(await sound.track.receiver.getStats()).values()].filter(({ type }) => type === 'inbound-rtp').map(({ packetsReceived, packetsLost, packetsDiscarded, totalSamplesReceived, concealedSamples, silentConcealedSamples, jitterBufferEmittedCount, audioLevel, totalAudioEnergy }) => ({ packetsReceived, packetsLost, packetsDiscarded, totalSamplesReceived, concealedSamples, silentConcealedSamples, jitterBufferEmittedCount, audioLevel, totalAudioEnergy })),
        track: [sound.track.mediaStreamTrack.readyState, sound.track.mediaStreamTrack.muted, sound.track.mediaStreamTrack.enabled, sound.track.mediaStreamTrack === sound.track.receiver.track], errors: window.cryptoErrors,
        energy: heardNow, width: video.videoWidth, moved: video.currentTime - start, framesBefore, framesAfter: await frames(),
        camera: { enabled: camera.isEnabled, subscribed: camera.isSubscribed, muted: camera.isMuted, state: camera.track.streamState }, sound: { subscribed: sound.isSubscribed, muted: sound.isMuted },
      });
      return '';
    }));
    return arrived.filter(Boolean).sort();
  },
  /** What this one sends */
  sending: async () => Promise.all([...call.room.published].map(async ([source, track]) => ({
    source, state: track.mediaStreamTrack.readyState, enabled: track.mediaStreamTrack.enabled, muted: track.isMuted,
    encodings: track.sender?.getParameters().encodings?.map(({ active, rid }) => [rid, active]),
    level: await loudness(track.mediaStreamTrack),
    stats: [...(await track.sender?.getStats() ?? new Map()).values()].filter(({ type }) => type === 'outbound-rtp').map(({ rid, packetsSent, framesEncoded }) => [rid, packetsSent, framesEncoded]),
  }))),
});
window.ready = true;
`;

const { outputFiles: [page] } = await build({
  stdin: { contents: PAGE, resolveDir: root, loader: 'ts' },
  bundle: true, write: false, format: 'esm', platform: 'browser', target: 'es2022',
});
const files = {
  '/page.js': page.contents,
  '/chatly.js': readFileSync(join(root, 'dist/calls/livekit-worker.js')),
  '/original.js': readFileSync(join(root, 'node_modules/livekit-client/dist/livekit-client.e2ee.worker.js')),
};
const web = createServer(({ url }, response) => {
  response.writeHead(200, { 'Content-Type': files[url] ? 'text/javascript' : 'text/html' });
  response.end(files[url] ?? '<!doctype html><link rel="icon" href="data:,"><script type="module" src="/page.js"></script>');
});
await new Promise((resolve) => web.listen(0, '127.0.0.1', resolve));

const OPTIONS = {
  chromium: { args: ['--use-fake-device-for-media-stream', '--use-fake-ui-for-media-stream', '--autoplay-policy=no-user-gesture-required'] },
  firefox: {
    firefoxUserPrefs: {
      'media.navigator.streams.fake': true, 'media.navigator.permission.disabled': true,
      'media.autoplay.default': 0, 'media.autoplay.block-webaudio': false,
      'media.peerconnection.ice.obfuscate_host_addresses': false, 'media.peerconnection.ice.loopback': true,
    },
  },
};

function equal(actual, expected, what) {
  if (JSON.stringify(actual) !== JSON.stringify(expected)) {
    throw new Error(`${what}: expected ${JSON.stringify(expected)}, got ${JSON.stringify(actual)}`);
  }
}

// The key and secret of `livekit-server --dev`
const rooms = LIVEKIT_URL && new LiveKitRooms({ url: LIVEKIT_URL, apiKey: 'devkey', apiSecret: 'secret' });

async function checkWorker(name, page) {
  const [own, original] = ['/chatly.js', '/original.js'];
  const heard = (options) => page.evaluate((options) => window.heard(options), options);
  equal(await heard({ sendKey: 1, receiveUrl: own, calledEncrypted: true }), true, 'encrypted sound arrives');
  equal(await heard({ sendKey: 2, receiveUrl: own, calledEncrypted: true }), false, 'sound with another key is heard');
  // What a dishonest server would do. The first line shows that this check notices it
  equal(await heard({ receiveUrl: original, calledEncrypted: false }), true, 'LiveKit plays unencrypted sound');
  equal(await heard({ receiveUrl: own, calledEncrypted: false }), false, 'unencrypted sound is heard');
  equal(await heard({ receiveUrl: own, calledEncrypted: true, sayAgain: true }), false, 'unencrypted sound is heard later');
  // The same before the encryption is connected. Again, the first line shows that it is possible
  equal((await page.evaluate(() => early(false))).picture, true, 'a picture passes without the guard');
  equal(await page.evaluate(() => early(true)), { sound: false, picture: false }, 'what passes with the guard');
  if (name === 'chromium') {
    // LiveKit uses this option in Chrome, which then holds everything back itself
    const held = await page.evaluate(() => early(true, { encodedInsertableStreams: true }));
    equal(held, { sound: false, picture: false }, 'what Chrome lets pass');
  }
}

async function checkRoom(name, open) {
  const roomName = `check ${name} ${process.pid}`;
  const until = (page, condition) => page.waitForFunction(condition, null, { timeout: 20_000 }).catch(async () => {
    throw new Error(`Never happened: ${condition}. State: ${await page.evaluate(() => JSON.stringify({ events, people }))}`);
  });
  const join = (page, userId, key) =>
    page.evaluate(([options, key]) => enter(options, key), [{ ...rooms.createAccess(roomName, userId), userId }, key]);
  const [a, b] = [await open(), await open()];
  await join(a, 'alice', 1);
  await a.evaluate(async () => {
    window.mic = await tone();
    await Promise.all([room.setTrack('microphone', mic), room.setTrack('camera', picture())]);
  });
  await join(b, 'bob', 2);
  await until(b, 'people.alice?.state.microphone && people.alice.state.camera');
  await until(a, 'events.includes("joined bob")');
  equal(await b.evaluate(() => events.filter((event) => event.startsWith('joined'))), ['joined alice'], 'who was there before');

  equal(await b.evaluate(() => hears('alice', 3)), false, 'heard without a key');
  equal(await b.evaluate(() => sees('alice', 'camera', 3)), false, 'seen without a key');
  await b.evaluate(() => room.setKey('alice', 0, new Uint8Array(32).fill(1)));
  equal(await b.evaluate(() => hears('alice', 3)), true, 'heard with the key');
  equal(await b.evaluate(() => sees('alice', 'camera', 10)), true, 'seen with the key');

  await until(b, 'window.aliceSpoke');
  // Of others, LiveKit tells only changes. They count as good until then
  await until(b, 'events.some((event) => event.startsWith("connection bob"))');
  // A video that is not visible is not downloaded
  const download = () => b.evaluate(async () => {
    const { track } = room.room.remoteParticipants.get('alice').getTrackPublication('camera');
    const bytes = async () => [...(await track.receiver.getStats()).values()].find(({ type }) => type === 'inbound-rtp').bytesReceived;
    const before = await bytes();
    await new Promise((resolve) => setTimeout(resolve, 2000));
    return (await bytes()) - before;
  });
  await b.evaluate(() => room.setQuality('alice', 'camera', 'off'));
  await new Promise((resolve) => setTimeout(resolve, 1500));
  const whenOff = await download();
  await b.evaluate(() => room.setQuality('alice', 'camera', 'high'));
  await new Promise((resolve) => setTimeout(resolve, 1500));
  const whenOn = await download();
  if (!(whenOff < whenOn / 10)) throw new Error(`A video that is off still uses ${whenOff} bytes, and ${whenOn} when it is on`);
  equal(await b.evaluate(() => people.alice.state.camera), true, 'that the camera is on is still known');

  // A new key that Bob does not get, such as after he left the group
  await a.evaluate(() => room.setKey('alice', 1, new Uint8Array(32).fill(9)));
  await new Promise((resolve) => setTimeout(resolve, 500));
  equal(await b.evaluate(() => hears('alice', 3)), false, 'heard after the key changed');
  await b.evaluate(() => room.setKey('alice', 1, new Uint8Array(32).fill(9)));
  equal(await b.evaluate(() => hears('alice', 3)), true, 'heard with the new key');

  await a.evaluate(() => { mic.enabled = false; return room.setTrack('microphone', mic); });
  await until(b, '!people.alice.state.microphone');
  await a.evaluate(() => { mic.enabled = true; return room.setTrack('microphone', mic); });
  await until(b, 'people.alice.state.microphone');
  // A host turns it off, and only the user can turn it on again
  await rooms.mute(roomName, 'alice', 'microphone');
  await until(a, 'events.includes("muted microphone")');
  await until(b, '!people.alice.state.microphone');
  await a.evaluate(() => room.room.engine.emit('remoteMute', room.published.get('microphone').sid, false)); // What a dishonest server would ask for
  await new Promise((resolve) => setTimeout(resolve, 1000));
  equal(await a.evaluate(() => mic.enabled), false, 'the server turned on the microphone');
  await a.evaluate(() => { mic.enabled = true; return room.setTrack('microphone', mic); });
  await until(b, 'people.alice.state.microphone');
  await rooms.setNote(roomName, 'hello');
  for (const page of [a, b]) await until(page, 'events.includes("note hello")');
  equal(await rooms.note(roomName), 'hello', 'the note of the room');
  await a.evaluate(() => Promise.all([room.setTrack('screen', picture()), room.setTrack('camera', null)]));
  await until(b, 'people.alice.state.screen && !people.alice.state.camera');
  equal(await b.evaluate(() => sees('alice', 'screen', 10)), true, 'the screen is seen');
  // Off and on again
  await a.evaluate(async () => { await room.setTrack('microphone', null); await room.setTrack('camera', picture()); await room.setTrack('microphone', mic); });
  await until(b, 'people.alice.state.camera && people.alice.state.microphone');
  equal(await b.evaluate(() => sees('alice', 'camera', 10)), true, 'the camera is seen again');
  equal(await b.evaluate(() => hears('alice', 3)), true, 'heard again');

  const again = await open();
  await join(again, 'alice', 1);
  await until(a, 'events.includes("ended replaced")');
  await again.evaluate(() => room.leave());
  await until(b, 'events.includes("left alice")');
  equal(await a.evaluate(() => mic.readyState), 'live', 'the track belongs to the app');

  equal(await rooms.participants(roomName), ['bob'], 'who the server sees');
  await rooms.remove(roomName, 'bob');
  await until(b, 'events.includes("ended removed")');
  await rooms.remove(roomName, 'nobody');
  equal(await rooms.participants('no such room'), [], 'people in a room that does not exist');
}

/** Three people in a call, through a chat server that knows who is in the group */
async function checkCall(name, open) {
  const members = new Map();
  const wereMembers = new Set();
  const server = await ChatServer.start({
    port: 0, host: '127.0.0.1', keyDirectory: new InMemoryKeyDirectory(), authenticate: (token) => ({ userId: token }),
    getGroupMembers: async (id) => members.get(id), groupCalls: rooms, isCallHost: (_, id) => id === members.values().next().value[0],
    // As an app would keep guests from writing to people
    canSend: (from, to) => [from, to].every((id) => wereMembers.has(id)),
  });
  try {
    const until = (page, condition, arg) => page.waitForFunction(condition, arg, { timeout: 30_000 }).catch(() => {
      throw new Error(`Never happened for user ${pages.indexOf(page)}: ${condition}`);
    });
    const pages = [await open(), await open(), await open()];
    const users = [];
    for (const [index, page] of pages.entries()) users.push(await page.evaluate(([name, port]) => start(name, port), [`user${index}`, server.port]));
    const [a, b, c] = pages;
    const ids = users.map(({ id }) => id);
    const group = { id: crypto.randomUUID(), name: 'Group', members: users, createdAt: Date.now() };
    members.set(group.id, ids);
    for (const id of ids) wereMembers.add(id);
    for (const page of pages) await page.evaluate((group) => groups.create(group), group);

    await a.evaluate((id) => joinCall(id), group.id);
    await until(b, (id) => seen.at(-1)?.includes(id), ids[0]); // Bob hears of it
    await a.evaluate(() => call.raiseHand());
    await b.evaluate((id) => joinCall(id), group.id);
    await c.evaluate((id) => joinCall(id), group.id);
    const hasAll = 'call.participants.length === 2 && call.participants.every(({ hasKey, media }) => hasKey && media.microphone && media.camera)';
    for (const page of pages) await until(page, hasAll);
    await new Promise((resolve) => setTimeout(resolve, 5000)); // The last keys are used, and pictures start again
    for (const [index, page] of pages.entries()) {
      equal(await page.evaluate(() => received(4)), ids.filter((id) => id !== ids[index]).sort(), `whom user ${index} hears and sees`);
    }

    // Alice raised her hand before the others came
    for (const page of pages) await until(page, (id) => call.raisedHands.join() === id, ids[0]);
    await c.evaluate(() => { window.reactions = []; call.on('reaction', ({ emoji }) => reactions.push(emoji)); });
    await b.evaluate(() => call.react('🎉'));
    await until(c, 'reactions.join() === "🎉"');
    await a.evaluate(() => { call.polls.create({ question: 'Lunch?', options: ['Pizza', 'Soup'] }); call.questions.ask('When?'); });
    for (const page of [b, c]) {
      await until(page, 'call.polls.all.length === 1 && call.questions.all.length === 1');
      await page.evaluate(() => { call.polls.vote(call.polls.all[0].id, 1); call.questions.upvote(call.questions.all[0].id); });
    }
    for (const page of pages) await until(page, 'call.polls.all[0].counts.join() === "0,2" && call.questions.all[0].upvotes === 2');

    // Carol is removed. She is put out, and the others go on
    members.set(group.id, ids.slice(0, 2));
    for (const page of [a, b]) await page.evaluate(([group, id]) => chat.removeGroupMember(group, id), [group.id, ids[2]]);
    await server.checkGroupCall(group.id);
    await until(c, () => call.endReason === 'removed');
    await c.evaluate((id) => calls.joinGroupCall(id).then(() => { throw new Error('She came back'); }, () => {}), group.id);
    for (const page of [a, b]) await until(page, 'call.participants.length === 1');
    await new Promise((resolve) => setTimeout(resolve, 5000));
    equal(await a.evaluate(() => received(4)), [ids[1]], 'whom the others hear afterwards');

    // A guest comes with a link, and Alice lets them in
    const d = await open();
    const guest = await d.evaluate(([name, port]) => start(name, port), ['guest', server.port]);
    const link = await a.evaluate((id) => directory.createLink(id), group.id);
    await d.evaluate((id) => {
      calls.joinWithLink(id, { name: 'Gina' }).then(async (joined) => {
        window.call = joined;
        await Promise.all([call.local.turnOnMicrophone(), call.local.turnOnCamera()]);
      });
    }, link.id);
    await until(a, 'call.waitingGuests[0]?.name === "Gina"');
    equal((await rooms.participants(`chatly:${group.id}`)).includes(guest.id), false, 'a guest is in the room before they were let in');
    await a.evaluate((id) => call.admit(id), guest.id);
    await until(d, 'window.call?.participants.length === 2 && call.participants.every(({ hasKey, media }) => hasKey && media.camera)');
    for (const page of [a, b]) await until(page, 'call.participants.some(({ isGuest, name, hasKey, media }) => isGuest && name === "Gina" && hasKey && media.microphone && media.camera)');
    await new Promise((resolve) => setTimeout(resolve, 5000));
    equal(await d.evaluate(() => received(4)), ids.slice(0, 2).sort(), 'whom the guest hears and sees');
    equal(await b.evaluate(() => received(4)), [ids[0], guest.id].sort(), 'whom Bob hears and sees with a guest');
    await a.evaluate((id) => call.remove(id), guest.id);
    await until(d, () => call.endReason === 'removed');
    for (const page of [a, b]) await until(page, 'call.participants.length === 1');

    // Bob is captioned, by something that knows what he says
    await a.evaluate(() => { window.captions = []; call.captions.on('caption', ({ userId, text, isFinal }) => captions.push([userId, text, isFinal])); });
    await b.evaluate(() => call.captions.start({ start: (_, { caption }) => { caption('Hello', false); caption('Hello Alice', true); }, stop() {} }));
    await until(a, (id) => JSON.stringify(captions) === JSON.stringify([[id, 'Hello', false], [id, 'Hello Alice', true]]), ids[1]);
    // Not the browser's own: the Chromium for tests has no speech recognition, and crashes when asked
    await b.evaluate(() => call.captions.stop());

    // Bob records, everyone hears of it, and Alice stops it. In Chrome: Firefox needs a sound output
    if (name === 'chromium') {
      await b.evaluate(async () => {
        window.recordings = [];
        const recording = await call.startRecording({ to: { write: (piece) => recordings.push(piece.size) } });
        recording.finished.then(({ reason }) => recordings.push(reason));
      });
      await until(a, (id) => call.recordedBy.join() === id, ids[1]);
      await until(b, 'recordings.length > 2');
      await a.evaluate(() => call.allowRecording(false));
      await until(b, 'recordings.at(-1) === "forbidden"');
      await until(a, 'call.recordedBy.length === 0');
    }

    // Bob goes to a breakout room, where Alice visits him, and both come back
    for (let trip = 1; trip <= 4; trip++) {
    await a.evaluate((id) => call.breakouts.open([{ name: 'Red', userIds: [id] }]), ids[1]);
    await until(b, 'call.breakouts.ownRoom?.name === "Red"');
    await b.evaluate(() => call.breakouts.enter().then(() => {}));
    await until(a, '!call.participants[0].media.microphone && !call.participants[0].media.camera');
    await a.evaluate(() => call.breakouts.enter(call.breakouts.rooms[0].id).then(() => {}));
    const inRoom = 'call.breakouts.current?.participants.length === 1 && call.breakouts.current.participants.every(({ hasKey, media }) => hasKey && media.microphone && media.camera)';
    for (const page of [a, b]) await until(page, inRoom);
    await new Promise((resolve) => setTimeout(resolve, 3000));
    for (const [page, other] of [[a, ids[1]], [b, ids[0]]]) {
      equal(await page.evaluate(() => { window.mainCall = call; window.call = call.breakouts.current; return received(4); }), [other], 'whom one hears and sees in a room');
      await page.evaluate(() => { window.call = mainCall; });
    }
    await a.evaluate(() => { call.breakouts.announce('Time is up'); return call.breakouts.close(3); });
    for (const page of [a, b]) await until(page, '!call.breakouts.current && call.participants[0].media.microphone && call.participants[0].media.camera');
    await new Promise((resolve) => setTimeout(resolve, 3000));
    for (const [page, other] of [[a, ids[1]], [b, ids[0]]]) {
      const got = await page.evaluate(() => received(4));
      if (got.length === 0) {
        const details = { trip, missing: await page.evaluate(() => missing), sender: await (page === a ? b : a).evaluate(() => sending()), later: await page.evaluate(() => received(8)) };
        throw new Error(`Not heard or seen after coming back: ${JSON.stringify(details)}`);
      }
      equal(got, [other], 'whom one hears and sees after coming back');
    }
    await until(b, '!call.breakouts.current');
    await server.checkGroupCall(group.id);
    await until(a, 'call.breakouts.rooms.length === 0');
    }

    // Alice is the host
    await a.evaluate(() => call.lock());
    await until(b, 'call.isLocked');
    await b.evaluate(() => call.leave());
    await b.evaluate((id) => calls.joinGroupCall(id).then(() => { throw new Error('He came into a locked call'); }, () => {}), group.id);
    await a.evaluate(() => call.lock(false));
    await b.evaluate((id) => joinCall(id), group.id);
    await until(a, 'call.participants[0]?.media.microphone');
    await a.evaluate(() => call.muteEveryone());
    await until(b, '!call.local.isMicrophoneOn');
    await until(a, '!call.participants[0].media.microphone && call.local.isMicrophoneOn');
    await a.evaluate(() => call.endForEveryone());
    for (const page of [a, b]) await until(page, () => call.endReason === 'closed');
    await until(b, 'seen.at(-1).length === 0');
  } finally {
    await server.close();
  }
}

async function check(name) {
  const executablePath = process.env[`${name.toUpperCase()}_PATH`];
  const browser = await playwright[name].launch({ ...OPTIONS[name], ...(executablePath && { executablePath }) });
  try {
    const problems = [];
    const open = async () => {
      const page = await (await browser.newContext()).newPage();
      page.on('pageerror', (error) => problems.push(String(error)));
      const evaluate = page.evaluate.bind(page);
      page.evaluate = (code, ...rest) => {
        let timer;
        const late = new Promise((_, reject) => {
          timer = setTimeout(() => reject(new Error(`Takes too long: ${code}`)), 40_000);
        });
        return Promise.race([evaluate(code, ...rest), late]).finally(() => clearTimeout(timer));
      };
      await page.goto(`http://127.0.0.1:${web.address().port}/`);
      await page.waitForFunction('window.ready');
      return page;
    };
    await checkWorker(name, await open());
    if (LIVEKIT_URL) {
      await checkRoom(name, open);
      await checkCall(name, open);
    }
    equal(problems, [], 'errors in the page');
    console.log(`OK: encryption of group calls in ${name} ${browser.version()}${LIVEKIT_URL ? ', also through LiveKit' : ''}`);
  } finally {
    await browser.close();
  }
}

try {
  for (const name of browsers) await check(name);
} finally {
  web.close();
}
