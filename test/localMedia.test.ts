import { LocalMedia } from '../src/calls/localMedia.js';
import { listDevices, MediaError, onDevicesChanged, toMediaError } from '../src/calls/media.js';
import type { TrackProcessor } from '../src/calls/trackProcessor.js';
import { FakeTrack, installDevices } from './helpers/webrtc.js';

const fail = (name: string) => async () => {
  throw new DOMException('text of the browser', name);
};
const setUp = async () => {
  const devices = installDevices();
  const local = new LocalMedia();
  const sent: Array<[string, unknown]> = [];
  const lost: string[] = [];
  local.on('lost', (source) => lost.push(source));
  await local.attach(async (source, track) => void sent.push([source, track]));
  return { devices, local, sent, lost };
};

describe('the microphone', () => {
  it('stays open while muted, so that unmuting is instant', async () => {
    const { devices, local } = await setUp();
    expect(local.isMicrophoneOn).toBe(false);
    await local.turnOnMicrophone();
    await local.mute();
    expect([local.isMicrophoneOn, devices.opened[0]!.enabled]).toEqual([false, false]);
    await local.turnOnMicrophone();
    expect(local.isMicrophoneOn).toBe(true);
    expect(devices.opened).toHaveLength(1);
  });

  it('is muted at once, also while something else is going on', async () => {
    const { devices, local } = await setUp();
    await local.turnOnMicrophone();
    devices.next = () => new Promise(() => {}); // The user does not answer the question
    void local.useMicrophone({ deviceId: 'other' });
    void local.mute();
    expect(devices.opened[0]!.enabled).toBe(false);
  });

  it('does not unmute when another one is chosen', async () => {
    const { devices, local, sent } = await setUp();
    await local.turnOnMicrophone();
    await local.mute();
    await local.useMicrophone({ deviceId: 'headset' });
    const [first, second] = devices.opened as [FakeTrack, FakeTrack];
    expect(second.constraints).toMatchObject({ deviceId: { exact: 'headset' }, echoCancellation: true });
    expect([local.isMicrophoneOn, second.enabled, first.readyState]).toEqual([false, false, 'ended']);
    expect(sent.at(-1)).toEqual(['microphone', second]);
  });

  it('keeps the old one if the new one does not work', async () => {
    const { devices, local } = await setUp();
    await local.turnOnMicrophone();
    devices.next = fail('NotReadableError');
    await expect(local.useMicrophone({ deviceId: 'broken' })).rejects.toMatchObject({ reason: 'in-use', retryable: true });
    expect(local.isMicrophoneOn).toBe(true);
    expect(devices.live()).toHaveLength(1);
  });
});

describe('the camera', () => {
  it('is released when turned off, and opens the chosen one next time', async () => {
    const { devices, local, sent } = await setUp();
    await local.turnOnCamera();
    await local.turnOffCamera();
    expect(devices.live()).toEqual([]); // The light is off
    expect(sent.at(-1)).toEqual(['camera', null]);
    await local.useCamera({ deviceId: 'back' });
    expect(devices.opened).toHaveLength(1); // Choosing does not turn it on
    await local.turnOnCamera();
    expect(devices.opened[1]!.constraints).toMatchObject({ deviceId: { exact: 'back' } });
  });

  it('ends in the state of the last click', async () => {
    const { devices, local } = await setUp();
    await Promise.all([local.turnOnCamera(), local.turnOffCamera(), local.turnOnCamera(), local.turnOffCamera()]);
    expect(local.isCameraOn).toBe(false);
    expect(devices.live()).toEqual([]);
  });

  it('is off, and says so, when it is unplugged', async () => {
    const { devices, local, sent, lost } = await setUp();
    await local.turnOnCamera();
    devices.opened[0]!.unplug();
    await new Promise((resolve) => setImmediate(resolve));
    expect([local.isCameraOn, lost, sent.at(-1)]).toEqual([false, ['camera'], ['camera', null]]);
    await local.turnOnCamera(); // Works again
    expect(local.isCameraOn).toBe(true);
  });

  it('does not stay on if the call ends while the user is asked', async () => {
    const { devices, local } = await setUp();
    let allow!: () => void;
    devices.next = () => new Promise((resolve) => (allow = resolve));
    const opening = local.turnOnCamera();
    await Promise.resolve();
    local.stop();
    allow();
    await opening;
    expect(devices.live()).toEqual([]);
    await expect(local.turnOnCamera()).rejects.toThrow('stopped');
  });
});

describe('errors', () => {
  it.each([
    ['NotAllowedError', 'permission-denied'], ['SecurityError', 'permission-denied'], ['NotFoundError', 'not-found'],
    ['OverconstrainedError', 'not-found'], ['NotReadableError', 'in-use'], ['AbortError', 'in-use'], ['TypeError', 'not-supported'],
  ])('%s means %s', (name, reason) => {
    const error = toMediaError(new DOMException('text of the browser', name));
    expect(error).toBeInstanceOf(MediaError);
    expect(error.reason).toBe(reason);
    expect(error.message).not.toContain('text of the browser');
  });

  it('say that the page needs HTTPS', async () => {
    Object.defineProperty(globalThis, 'navigator', { value: {}, configurable: true });
    await expect(new LocalMedia().turnOnCamera()).rejects.toMatchObject({ reason: 'not-supported' });
    await expect(listDevices()).rejects.toThrow('HTTPS');
  });
});

it('devices can be listed and followed', async () => {
  const devices = installDevices();
  const { microphones, cameras, speakers } = await listDevices();
  expect([microphones.length, cameras.length, speakers.length]).toEqual([1, 2, 1]);
  const changed = jest.fn();
  const stop = onDevicesChanged(changed);
  for (const listener of devices.listeners) listener();
  stop();
  expect(changed).toHaveBeenCalledTimes(1);
  expect(devices.listeners.size).toBe(0);
});

describe('a processor', () => {
  /** Makes tracks that say what they are made from */
  class FakeProcessor implements TrackProcessor {
    readonly results: FakeTrack[] = [];
    readonly inputs: unknown[] = [];
    stops = 0;
    broken = false;
    fail: (error: Error) => void = () => {};
    constructor(readonly whenFailed: TrackProcessor['whenFailed'] = 'continue') {}
    async start(track: MediaStreamTrack, failed: (error: Error) => void) {
      if (this.broken) throw new Error('does not start');
      this.inputs.push(track);
      this.fail = failed;
      const result = new FakeTrack(track.kind);
      this.results.push(result);
      return result as unknown as MediaStreamTrack;
    }
    stop() { this.stops++; }
  }
  const withProcessor = async (source: 'microphone' | 'camera', processor: FakeProcessor) => {
    const all = await setUp();
    const failed: unknown[] = [];
    all.local.on('processor-failed', (which, error) => failed.push([which, (error as Error).message]));
    await all.local.useProcessor(source, processor);
    return { ...all, failed, turnOn: () => (source === 'camera' ? all.local.turnOnCamera() : all.local.turnOnMicrophone()) };
  };

  it('changes what is sent and shown, and never lets the original out', async () => {
    const processor = new FakeProcessor('turn-off');
    const { devices, local, sent, turnOn } = await withProcessor('camera', processor);
    expect(processor.inputs).toEqual([]); // Nothing runs while the camera is off
    await turnOn();
    expect(processor.inputs).toEqual([devices.opened[0]]);
    expect(sent).toEqual([['camera', processor.results[0]]]);
    expect(local.cameraTrack).toBe(processor.results[0]);
    await local.useCamera({ deviceId: 'other' });
    expect(processor.inputs).toEqual(devices.opened);
    expect(sent.at(-1)).toEqual(['camera', processor.results[1]]);
    expect(sent.some(([, track]) => devices.opened.includes(track as FakeTrack))).toBe(false);
    await local.turnOffCamera();
    expect([sent.at(-1), processor.stops, devices.opened[1]!.readyState]).toEqual([['camera', null], 1, 'ended']);
  });

  it('can be added, replaced and taken away while the device is on', async () => {
    const [first, second] = [new FakeProcessor(), new FakeProcessor()];
    const { devices, local, sent } = await setUp();
    await local.turnOnMicrophone();
    await local.useProcessor('microphone', first);
    await local.useProcessor('microphone', first);
    await local.useProcessor('microphone', second);
    await local.useProcessor('microphone', undefined);
    expect(sent.map(([, track]) => track)).toEqual([devices.opened[0], first.results[0], second.results[0], devices.opened[0]]);
    expect([first.stops, second.stops, devices.opened.length]).toEqual([1, 1, 1]);
  });

  it('stays muted, whatever is changed meanwhile', async () => {
    const processor = new FakeProcessor();
    const { devices, local } = await setUp();
    await local.turnOnMicrophone();
    await local.mute();
    await local.useProcessor('microphone', processor);
    expect(processor.results[0]!.enabled).toBe(false);
    await local.turnOnMicrophone();
    expect([processor.results[0]!.enabled, devices.opened[0]!.enabled, local.isMicrophoneOn]).toEqual([true, true, true]);
    void local.useMicrophone({ deviceId: 'other' });
    void local.mute();
    await local.useMicrophone({ deviceId: 'third' });
    expect(processor.results.map(({ enabled }) => enabled)).toEqual([false, false, false]);
    expect(devices.opened.map(({ enabled }) => enabled)).toEqual([false, false, false]);
  });

  it('that fails lets the sound through, if it only improves it', async () => {
    const processor = new FakeProcessor('continue');
    const { devices, local, sent, failed, turnOn } = await withProcessor('microphone', processor);
    await turnOn();
    await local.mute();
    processor.fail(new Error('too slow'));
    await new Promise(setImmediate);
    expect(sent.at(-1)).toEqual(['microphone', devices.opened[0]]);
    expect(devices.opened[0]!.enabled).toBe(false); // Still muted
    expect([failed, processor.stops]).toEqual([[['microphone', 'too slow']], 1]);
    processor.fail(new Error('again'));
    await new Promise(setImmediate);
    expect(failed).toHaveLength(1);
  });

  it('that fails turns the camera off, if it hides something', async () => {
    const processor = new FakeProcessor('turn-off');
    const { devices, local, sent, failed, turnOn } = await withProcessor('camera', processor);
    await turnOn();
    processor.fail(new Error('too slow'));
    await new Promise(setImmediate);
    expect([sent.at(-1), local.isCameraOn, devices.opened[0]!.readyState]).toEqual([['camera', null], false, 'ended']);
    expect(failed).toEqual([['camera', 'too slow']]);
    // And it does not come back without it
    processor.broken = true;
    await expect(local.turnOnCamera()).rejects.toThrow('does not start');
    expect([local.isCameraOn, devices.opened[1]!.readyState]).toEqual([false, 'ended']);
    expect(sent.some(([, track]) => devices.opened.includes(track as FakeTrack))).toBe(false);
  });

  it('that does not start changes nothing while the device is on', async () => {
    const { devices, local, sent } = await setUp();
    await local.turnOnCamera();
    const processor = new FakeProcessor('turn-off');
    processor.broken = true;
    await expect(local.useProcessor('camera', processor)).rejects.toThrow('does not start');
    expect([sent.length, local.cameraTrack]).toEqual([1, devices.opened[0]]);
  });

  it('that improves the sound and does not start is left out', async () => {
    const processor = new FakeProcessor('continue');
    processor.broken = true;
    const { devices, local, sent, failed, turnOn } = await withProcessor('microphone', processor);
    await turnOn();
    expect([sent, local.isMicrophoneOn, failed.length]).toEqual([[['microphone', devices.opened[0]]], true, 1]);
  });

  it('is stopped with the call', async () => {
    const processor = new FakeProcessor();
    const { devices, local, turnOn } = await withProcessor('microphone', processor);
    await turnOn();
    local.stop();
    expect([processor.stops, devices.opened[0]!.readyState]).toEqual([1, 'ended']);
  });

  it('is not needed for the noise suppression of the browser', async () => {
    const { devices, local } = await setUp();
    await local.turnOnMicrophone();
    await local.useMicrophone({ noiseSuppression: false });
    expect(devices.opened.map(({ constraints }) => constraints.noiseSuppression)).toEqual([true, false]);
  });
});
