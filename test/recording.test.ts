import type { GroupCall } from '../src/calls/groupCall.js';
import { CallManager } from '../src/calls/callManager.js';
import type { RecordingTarget } from '../src/calls/recordingFile.js';
import { fit, layOut, MAX_TILES } from '../src/calls/recordingLayout.js';
import { parseGroupCallMessage } from '../src/calls/groupMessages.js';
import { newServer, newUser } from './helpers/devices.js';
import { FakeMediaServer } from './helpers/mediaServer.js';
import { Network } from './helpers/network.js';
import { FakeRecorder, installRecorder, recorded } from './helpers/recorder.js';
import { closeAll, fakeTimers, pass, until } from './helpers/time.js';
import { FakePeer, installDevices, installWebRTC } from './helpers/webrtc.js';

const open: Array<{ close(): Promise<void> }> = [];
beforeEach(() => {
  installWebRTC();
  installDevices();
  installRecorder();
  FakePeer.network = false;
  fakeTimers();
});
afterEach(() => closeAll(open));

/** Alice is the host, and everyone is in the call except the last one */
async function setUp(names = ['alice', 'bob', 'carol']) {
  const network = new Network();
  const server = newServer();
  const media = new FakeMediaServer();
  const users = await Promise.all(names.map(async (name) => {
    const device = await newUser(server, name, { transport: network.transport(), deliveryReceipts: false });
    const { id } = device.profile;
    const calls = new CallManager(device.sdk, { mediaServer: media, groupCalls: media.directory(id) });
    open.push({ close: async () => { await calls.close(); await device.sdk.disconnect(); } });
    return { ...device, id, calls };
  }));
  const { group } = await users[0]!.sdk.createGroup('group', users.map(({ profile }) => profile));
  media.hosts.add(users[0]!.id);
  const join = (index: number) => users[index]!.calls.joinGroupCall(group.id);
  const calls: GroupCall[] = [];
  for (let i = 0; i < names.length - 1; i++) calls.push(await join(i));
  await until(() => calls.every(({ participants }) => participants.length === names.length - 2 && participants.every(({ hasKey }) => hasKey)));
  return { media, users, ids: users.map(({ id }) => id), calls: calls as [GroupCall, GroupCall], join };
}

/** Remembers what was written */
class Target implements RecordingTarget {
  pieces: string[] = [];
  closed = 0;
  before: () => Promise<void> | void = () => {};
  async write(piece: Blob) {
    await this.before();
    this.pieces.push(await piece.text());
  }
  close() { this.closed++; }
}

describe('a recording', () => {
  it('is written piece by piece, and completely', async () => {
    const { calls: [call], ids } = await setUp();
    const to = new Target();
    const recording = await call.startRecording({ to });
    expect([recording.mimeType, recording.isRunning]).toEqual(['video/webm;codecs=vp8,opus', true]);
    const [recorder] = FakeRecorder.all as [FakeRecorder];
    expect(recorder.stream.getTracks().map(({ kind }) => kind)).toEqual(['video', 'audio']);
    recorder.piece('1');
    recorder.piece('2');
    await until(() => to.pieces.length === 2);
    expect(call.recordedBy).toEqual([ids[0]]);
    expect(await recording.stop()).toEqual({ reason: 'stopped' });
    expect([to.pieces, to.closed, recording.isRunning]).toEqual([['1', '2', 'end'], 1, false]);
    expect(await recording.stop()).toEqual({ reason: 'stopped' });
    await until(() => call.recordedBy.length === 0);
    await (await call.startRecording({ to: new Target() })).stop(); // Again
  });

  it('is announced to everyone, also those who come later, before it starts', async () => {
    const { media, calls: [a, b], ids, join } = await setUp();
    let changes = 0;
    b.on('recording', () => changes++);
    // The media server has the notice before the browser records anything
    const { length } = media.data;
    let sentBefore = 0;
    const start = jest.spyOn(FakeRecorder.prototype, 'start').mockImplementationOnce(function (this: FakeRecorder) {
      sentBefore = media.data.length - length;
      this.state = 'recording';
    });
    const recording = await a.startRecording({ to: new Target() });
    expect(start).toHaveBeenCalledTimes(1);
    expect(sentBefore).toBeGreaterThan(0);
    await until(() => b.recordedBy[0] === ids[0]);
    const c = await join(2);
    await until(() => c.recordedBy[0] === ids[0]);
    await recording.stop();
    await until(() => [a, b, c].every(({ recordedBy }) => recordedBy.length === 0));
    expect(changes).toBe(2);
    // Someone who records and leaves does not record anymore
    await b.startRecording({ to: new Target() });
    await until(() => a.recordedBy.length === 1);
    b.leave();
    await until(() => a.recordedBy.length === 0);
  });

  it('is announced in the end, also to someone who hears nothing for a long time', async () => {
    const { media, calls: [a, b], ids } = await setUp();
    media.losesData = true;
    const recording = await a.startRecording({ to: new Target() });
    await pass(25);
    expect(b.recordedBy).toEqual([]);
    media.losesData = false;
    await pass(35);
    await until(() => b.recordedBy[0] === ids[0]);
    await recording.stop();
  });

  it('does not start if the others cannot be told', async () => {
    const { media, calls: [a, b], users } = await setUp();
    media.find(a.groupId, users[0]!.id)!.sendData = async () => { throw new Error('not connected'); };
    const to = new Target();
    await expect(a.startRecording({ to })).rejects.toThrow('not connected');
    expect(FakeRecorder.all[0]!.state).toBe('inactive');
    await until(() => a.recordedBy.length === 0 && to.closed === 1);
    expect([to.pieces, b.recordedBy]).toEqual([[], []]);
  });

  it('is only allowed to hosts, if they say so', async () => {
    const { calls: [host, guest] } = await setUp();
    await expect(guest.allowRecording(true)).rejects.toThrow('Only a host');
    const allowed: boolean[] = [];
    guest.on('recording-allowed', (isAllowed: boolean) => allowed.push(isAllowed));
    const to = new Target();
    const recording = await guest.startRecording({ to });
    const hosts = await host.startRecording({ to: new Target() });
    await host.allowRecording(false);
    expect(await recording.finished).toEqual({ reason: 'forbidden' });
    expect(to.closed).toBe(1);
    expect([guest.mayRecord, host.mayRecord, hosts.isRunning]).toEqual([false, true, true]);
    await expect(guest.startRecording({ to })).rejects.toThrow('does not allow');
    await host.allowRecording(true);
    expect([guest.mayRecord, allowed]).toEqual([true, [false, true]]);
  });

  it('ends with the call, and keeps what there is', async () => {
    const { calls: [call] } = await setUp();
    const to = new Target();
    const recording = await call.startRecording({ to });
    FakeRecorder.all[0]!.piece('1');
    call.leave();
    expect(await recording.finished).toEqual({ reason: 'call-ended' });
    expect([to.pieces, to.closed]).toEqual([['1', 'end'], 1]);
    await expect(call.startRecording({ to })).rejects.toThrow('connected');
  });

  it('can run once at a time', async () => {
    const { calls: [call] } = await setUp();
    await call.startRecording({ to: new Target() });
    await expect(call.startRecording({ to: new Target() })).rejects.toThrow('already');
  });

  it('fails if it cannot be written, and leaves no gap', async () => {
    const { calls: [call, other] } = await setUp();
    const to = new Target();
    const recording = await call.startRecording({ to });
    let count = 0;
    to.before = () => { if (++count === 2) throw new Error('disk full'); };
    for (const text of ['1', '2', '3']) FakeRecorder.all[0]!.piece(text);
    expect(await recording.finished).toEqual({ reason: 'failed', error: new Error('disk full') });
    expect([to.pieces, to.closed]).toEqual([['1'], 1]);
    await until(() => other.recordedBy.length === 0);
    expect(call.state).toBe('connected');
  });

  it('fails if the last piece cannot be written, or the file not be closed', async () => {
    const { calls: [call] } = await setUp();
    for (const broken of [{ write: () => { throw new Error('gone'); } }, { write() {}, close: async () => { throw new Error('gone'); } }]) {
      const recording = await call.startRecording({ to: broken });
      expect(await recording.stop()).toEqual({ reason: 'failed', error: new Error('gone') });
      await until(() => call.recordedBy.length === 0);
    }
  });

  it('stops instead of filling the memory if writing is too slow', async () => {
    const { calls: [call] } = await setUp();
    const to = new Target();
    let release = () => {};
    to.before = () => new Promise<void>((resolve) => (release = resolve));
    const recording = await call.startRecording({ to });
    const large = 'x'.repeat(30 * 1024 * 1024);
    for (let i = 0; i < 2; i++) FakeRecorder.all[0]!.piece(large);
    expect(recording.isRunning).toBe(true);
    FakeRecorder.all[0]!.piece(large);
    expect(recording.isRunning).toBe(false);
    await pass(1);
    release();
    expect((await recording.finished).error?.message).toContain('fast enough');
  });

  it('does not keep pieces that were written, however long it runs', async () => {
    const { calls: [call] } = await setUp();
    let size = 0;
    const recording = await call.startRecording({ to: { write: (piece) => void (size += piece.size) } });
    const piece = 'x'.repeat(300_000);
    for (let i = 0; i < 3600; i++) { // An hour, 1 GB. More than may wait in all
      FakeRecorder.all[0]!.piece(piece);
      await Promise.resolve().then(() => {}).then(() => {}).then(() => {});
    }
    expect(await recording.stop()).toEqual({ reason: 'stopped' });
    expect(size).toBe(3600 * 300_000 + 3);
  });

  it('waits until the sound output is open, so that the first words are not missing', async () => {
    const { calls: [call] } = await setUp();
    recorded.outputIsReady = false;
    const starting = call.startRecording({ to: new Target() });
    await until(() => FakeRecorder.all.length === 1);
    await pass(2);
    expect(FakeRecorder.all[0]!.state).toBe('inactive');
    recorded.outputIsReady = true;
    await until(() => FakeRecorder.all[0]!.state === 'recording');
    await starting;
    expect(FakeRecorder.all[0]!.state).toBe('recording');
  });

  it('needs a browser that can, and one that processes sound', async () => {
    const { calls: [call] } = await setUp();
    recorded.canPlay = false;
    const starting = call.startRecording({ to: new Target() });
    let error: unknown;
    starting.catch((one: unknown) => (error = one));
    await until(() => error !== undefined);
    expect(error).toMatchObject({ reason: 'not-supported' });
    await until(() => call.recordedBy.length === 0);
    Reflect.deleteProperty(globalThis, 'MediaRecorder');
    await expect(call.startRecording({ to: new Target() })).rejects.toMatchObject({ reason: 'not-supported' });
    expect(call.recordedBy).toEqual([]);
  });

  it('contains everyone, as they come, go and turn things on and off', async () => {
    const { calls: [a, b], ids } = await setUp();
    await a.local.turnOnMicrophone();
    await b.local.turnOnMicrophone();
    await b.local.turnOnCamera();
    const recording = await a.startRecording({ to: new Target(), nameOf: (id) => (id === ids[1] ? 'Bob' : undefined) });
    await pass(1);
    expect(recorded.sounds).toEqual(new Set([a.local.microphoneTrack, b.local.microphoneTrack]));
    expect(recorded.pictures).toEqual([b.local.cameraTrack]);
    expect(new Set(recorded.texts)).toEqual(new Set(['Bob']));
    await b.screen.start();
    await a.local.turnOnCamera();
    await pass(1);
    // The screen first, because it is drawn large
    expect(recorded.pictures).toEqual([b.screen.localStream!.getVideoTracks()[0], a.local.cameraTrack, b.local.cameraTrack]);
    expect(recorded.sounds.size).toBe(3);
    b.leave();
    await until(() => a.participants.length === 0);
    await pass(1);
    expect([recorded.pictures, [...recorded.sounds]]).toEqual([[a.local.cameraTrack], [a.local.microphoneTrack]]);
    await recording.stop();
  });

  it('can be of the sound only', async () => {
    const { calls: [call] } = await setUp();
    const recording = await call.startRecording({ to: new Target(), video: false });
    expect(recording.mimeType).toBe('audio/webm;codecs=opus');
    expect(FakeRecorder.all[0]!.stream.getTracks().map(({ kind }) => kind)).toEqual(['audio']);
  });
});

describe('the picture', () => {
  it('has room for everyone, without overlaps', () => {
    for (const hasStage of [false, true]) for (let count = hasStage ? 0 : 1; count <= 40; count++) {
      const boxes = layOut(count, hasStage, 1280, 720);
      expect(boxes.length).toBe(hasStage ? 1 + Math.min(count, 5) : Math.min(count, MAX_TILES));
      for (const [i, a] of boxes.entries()) {
        expect(a.x >= 0 && a.y >= 0 && a.x + a.width <= 1280 && a.y + a.height <= 720 && a.width > 50 && a.height > 50).toBe(true);
        for (const b of boxes.slice(i + 1)) {
          expect(a.x + a.width <= b.x || b.x + b.width <= a.x || a.y + a.height <= b.y || b.y + b.height <= a.y).toBe(true);
        }
      }
    }
  });

  it('is never distorted', () => {
    const box = { x: 10, y: 10, width: 200, height: 100 };
    for (const picture of [{ width: 640, height: 480 }, { width: 300, height: 900 }]) {
      for (const mode of ['cover', 'contain'] as const) {
        const { from, to } = fit(picture, box, mode);
        expect(from.width / from.height).toBeCloseTo(to.width / to.height);
        expect(from.x + from.width).toBeLessThanOrEqual(picture.width + 1e-6);
        if (mode === 'cover') expect(to).toEqual(box);
        else expect(from).toEqual({ x: 0, y: 0, ...picture });
      }
    }
  });
});

it('a notice that is malformed is ignored', () => {
  expect(parseGroupCallMessage({ type: 'recording', isOn: true, more: 1 })).toEqual({ type: 'recording', isOn: true });
  for (const isOn of [undefined, 1, 'true', null]) expect(parseGroupCallMessage({ type: 'recording', isOn })).toBeUndefined();
});
