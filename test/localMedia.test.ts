import { LocalMedia } from '../src/calls/localMedia.js';
import { listDevices, MediaError, onDevicesChanged, toMediaError } from '../src/calls/media.js';
import type { FakeTrack } from './helpers/webrtc.js';
import { installDevices } from './helpers/webrtc.js';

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
