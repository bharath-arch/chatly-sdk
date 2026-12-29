import { EventEmitter } from 'events';
import { BrowserCaptions } from '../src/calls/browserCaptions.js';
import { Captions } from '../src/calls/captions.js';
import type { Caption, Captioner } from '../src/calls/captions.js';
import { parseGroupCallMessage } from '../src/calls/groupMessages.js';
import type { GroupCallMessage } from '../src/calls/groupMessages.js';
import { FakeTrack } from './helpers/webrtc.js';

beforeEach(() => jest.useFakeTimers());
afterEach(() => {
  jest.useRealTimers();
  for (const name of ['SpeechRecognition', 'webkitSpeechRecognition']) Reflect.deleteProperty(globalThis, name);
});
const settle = async () => { for (let i = 0; i < 20; i++) await Promise.resolve(); };

class FakeMicrophone extends EventEmitter {
  isMicrophoneOn = false;
  microphoneTrack: MediaStreamTrack | undefined;
  async turn(isOn: boolean, track = this.microphoneTrack ?? (new FakeTrack('audio') as unknown as MediaStreamTrack)) {
    this.isMicrophoneOn = isOn;
    this.microphoneTrack = track;
    this.emit('change');
    await settle();
  }
}
class FakeCaptioner implements Captioner {
  tracks: unknown[] = [];
  stops = 0;
  error: Error | undefined;
  say!: (text: string, isFinal: boolean) => void;
  fail!: (error: Error) => void;
  async start(track: MediaStreamTrack, { caption, failed }: Parameters<Captioner['start']>[1]) {
    if (this.error) throw this.error;
    this.tracks.push(track);
    [this.say, this.fail] = [caption, failed];
  }
  stop() { this.stops++; }
}
/** Two people. What one tells arrives at the other as it would through a call */
async function setUp({ isOn = true } = {}) {
  const microphone = new FakeMicrophone();
  if (isOn) await microphone.turn(true);
  const told: GroupCallMessage[] = [];
  const seen: Caption[] = [];
  const bob = new Captions({ userId: 'bob', local: new FakeMicrophone(), isAway: () => false, tell() {}, sendState() {} });
  bob.on('caption', (caption: Caption) => seen.push(caption));
  const alice: Captions = new Captions({
    userId: 'alice', local: microphone, isAway: () => false,
    tell: (message) => {
      told.push(message);
      bob.told('alice', parseGroupCallMessage(JSON.parse(JSON.stringify(message))) as never);
    },
    sendState: () => { for (const message of alice.messages()) bob.told('alice', message as never); },
  });
  const captioner = new FakeCaptioner();
  return { microphone, told, seen, alice, bob, captioner };
}

describe('captions', () => {
  it('are off until the user turns them on', async () => {
    const { alice, captioner, told } = await setUp();
    expect(alice.isOn).toBe(false);
    alice.request();
    expect([captioner.tracks, told]).toEqual([[], []]);
  });

  it('show what someone says while they say it, to everyone', async () => {
    const { alice, captioner, microphone, seen } = await setUp();
    const own: Caption[] = [];
    alice.on('caption', (caption: Caption) => own.push(caption));
    await alice.start(captioner);
    expect(captioner.tracks).toEqual([microphone.microphoneTrack]);
    captioner.say('Hello', false);
    captioner.say('Hello Bop', false); // Too soon after the last one
    captioner.say('Hello Bob', false);
    jest.advanceTimersByTime(400);
    captioner.say(' Hello,   Bob! ', true);
    captioner.say('Next', false);
    jest.advanceTimersByTime(400);
    const caption = (number: number, text: string, isFinal: boolean) => ({ id: `alice/${number}`, userId: 'alice', text, isFinal });
    expect(seen).toEqual([caption(0, 'Hello', false), caption(0, 'Hello Bob', false), caption(0, 'Hello, Bob!', true), caption(1, 'Next', false)]);
    expect(own).toEqual(seen);
  });

  it('take back what was no speech after all', async () => {
    const { alice, captioner, seen } = await setUp();
    await alice.start(captioner);
    captioner.say('', true);
    expect(seen).toEqual([]);
    captioner.say('Hm', false);
    captioner.say('', true);
    expect(seen.at(-1)).toMatchObject({ id: 'alice/0', text: '', isFinal: true });
  });

  it('never contain what someone says while they are muted', async () => {
    const { alice, captioner, microphone, seen } = await setUp();
    await alice.start(captioner);
    captioner.say('Public', false);
    microphone.isMicrophoneOn = false; // Muted, and the captioner does not know yet
    captioner.say('Public secret', false);
    captioner.say('Public secret', true);
    await microphone.turn(false);
    expect(captioner.stops).toBe(1);
    captioner.say('secret', true); // It does not obey
    jest.advanceTimersByTime(5000);
    expect(seen.map(({ text, isFinal }) => [text, isFinal])).toEqual([['Public', false], ['Public', true]]);
    await microphone.turn(true);
    captioner.say('Back', true);
    expect(seen.at(-1)).toMatchObject({ id: 'alice/1', text: 'Back' });
  });

  it('follow the microphone', async () => {
    const { alice, captioner, microphone } = await setUp({ isOn: false });
    await alice.start(captioner);
    expect([alice.isOn, captioner.tracks]).toEqual([true, []]);
    await microphone.turn(true);
    await microphone.turn(true); // Something else changed
    const other = new FakeTrack('audio') as unknown as MediaStreamTrack;
    await microphone.turn(true, other);
    expect([captioner.tracks.length, captioner.tracks[1], captioner.stops]).toEqual([2, other, 1]);
    alice.stop();
    await microphone.turn(true, new FakeTrack('audio') as unknown as MediaStreamTrack);
    expect([alice.isOn, captioner.tracks.length, captioner.stops]).toEqual([false, 2, 2]);
  });

  it('say if they do not work', async () => {
    const { alice, captioner, microphone } = await setUp();
    captioner.error = new Error('no model');
    await expect(alice.start(captioner)).rejects.toThrow('no model');
    expect(alice.isOn).toBe(false);
    const failed: string[] = [];
    alice.on('failed', ({ message }: Error) => failed.push(message));
    captioner.error = undefined;
    await alice.start(captioner);
    await expect(alice.start(captioner)).rejects.toThrow('already');
    captioner.fail(new Error('broken'));
    captioner.fail(new Error('again'));
    expect([failed, alice.isOn]).toEqual([['broken'], false]);
    // While the microphone was off, nobody could know
    await microphone.turn(false);
    await alice.start(captioner);
    captioner.error = new Error('gone');
    await microphone.turn(true);
    expect([failed.at(-1), alice.isOn]).toEqual(['gone', false]);
    alice.end();
    await expect(alice.start(captioner)).rejects.toThrow('ended');
  });

  it('are split if someone does not stop talking', async () => {
    const { alice, captioner, seen } = await setUp();
    await alice.start(captioner);
    const text = Array.from({ length: 300 }, (_, i) => `word${i}`).join(' ');
    captioner.say(text, false);
    expect(seen[0]!.text).toBe(text.slice(-500));
    captioner.say(text, true);
    const finals = seen.filter(({ isFinal }) => isFinal);
    expect(finals.map(({ text }) => text).join(' ')).toBe(text);
    expect(new Set(finals.map(({ id }) => id)).size).toBe(finals.length);
    captioner.say('x'.repeat(1200), true); // Without a space
    expect(seen.slice(-3).map(({ text }) => text.length)).toEqual([500, 500, 200]);
  });

  it('can be asked for', async () => {
    const { alice, bob } = await setUp();
    let changes = 0;
    bob.on('wanted', () => changes++);
    alice.request();
    alice.request();
    expect([alice.wantedBy, bob.wantedBy]).toEqual([['alice'], ['alice']]);
    alice.request(false);
    expect(bob.wantedBy).toEqual([]);
    alice.request();
    bob.forget('alice');
    expect([bob.wantedBy, changes]).toEqual([[], 4]);
  });

  it('cannot flood the others', async () => {
    const { bob, seen } = await setUp();
    for (let i = 0; i < 500; i++) bob.told('alice', { type: 'caption', number: i, text: 'x', isFinal: true });
    expect(seen.length).toBe(60);
    jest.advanceTimersByTime(5000);
    bob.told('alice', { type: 'caption', number: 501, text: 'x', isFinal: true });
    expect(seen.length).toBe(61);
  });

  it('that are malformed are ignored', () => {
    const good = { type: 'caption', number: 0, text: '', isFinal: true };
    expect(parseGroupCallMessage({ ...good, more: 1 })).toEqual(good);
    for (const bad of [{ number: -1 }, { number: 0.5 }, { number: '0' }, { text: 5 }, { text: 'x'.repeat(501) }, { isFinal: 1 }]) {
      expect(parseGroupCallMessage({ ...good, ...bad })).toBeUndefined();
    }
    expect(parseGroupCallMessage({ type: 'captions-wanted', isWanted: 1 })).toBeUndefined();
  });
});

describe('the speech recognition of the browser', () => {
  class FakeRecognition {
    static all: FakeRecognition[] = [];
    static state = 'available';
    static asked: unknown[] = [];
    static available = async (options: unknown) => { this.asked.push(options); return this.state; };
    static install = async (options: unknown) => { this.asked.push(options); return true; };
    processLocally = false;
    onresult: unknown = null;
    onerror: unknown = null;
    onend: unknown = null;
    track: unknown;
    aborted = false;
    constructor() { FakeRecognition.all.push(this); }
    start(track: unknown) { this.track = track; }
    abort() { this.aborted = true; }
    result(from: number, ...results: Array<[string, boolean]>) {
      (this.onresult as (event: unknown) => void)?.({ resultIndex: from, results: results.map(([transcript, isFinal]) => Object.assign([{ transcript }], { isFinal })) });
    }
  }
  const start = async () => {
    Object.assign(FakeRecognition, { all: [], state: 'available', asked: [] });
    Object.assign(globalThis, { SpeechRecognition: FakeRecognition });
    const said: unknown[] = [];
    const failed: string[] = [];
    const track = new FakeTrack('audio') as unknown as MediaStreamTrack;
    const captions = new BrowserCaptions('en-US');
    await captions.start(track, { caption: (...one) => said.push(one), failed: ({ message }) => failed.push(message) });
    return { captions, track, said, failed, latest: () => FakeRecognition.all.at(-1)! };
  };

  it('is used on the device only', async () => {
    const { track, latest } = await start();
    expect(FakeRecognition.asked).toEqual([{ langs: ['en-US'], processLocally: true }]);
    expect(latest()).toMatchObject({ processLocally: true, lang: 'en-US', continuous: true, interimResults: true });
    expect(latest().track).toBe(track);
    for (const state of ['downloadable', 'downloading', 'unavailable', 'something new']) {
      FakeRecognition.state = state;
      await expect(new BrowserCaptions('de').start(track, { caption() {}, failed() {} })).rejects.toMatchObject({ reason: 'not-supported' });
    }
    expect(FakeRecognition.all.length).toBe(1);
    expect(await BrowserCaptions.availability('de')).toBe('unavailable');
    expect(await BrowserCaptions.install('de')).toBe(true);
  });

  it('is refused if the browser cannot promise that', async () => {
    const used: unknown[] = [];
    // Older versions of Chrome, which always ask Google
    Object.assign(globalThis, { webkitSpeechRecognition: class { constructor() { used.push(this); } } });
    expect(await BrowserCaptions.availability('en-US')).toBe('unavailable');
    expect(await BrowserCaptions.install('en-US')).toBe(false);
    await expect(new BrowserCaptions('en-US').start({} as MediaStreamTrack, { caption() {}, failed() {} })).rejects.toThrow('on the device');
    expect(used).toEqual([]);
  });

  it('gives sentences, and what is being said', async () => {
    const { said, latest } = await start();
    latest().result(0, ['Hel', false]);
    latest().result(0, ['Hello', true], ['how', false], [' are', false]);
    latest().result(1, ['Hello', true], ['how are you', true]);
    expect(said).toEqual([['Hel', false], ['Hello', true], ['how are', false], ['how are you', true]]);
  });

  it('goes on when the browser stops it, and not after an error or stop()', async () => {
    const { captions, track, failed, latest } = await start();
    const end = (error?: string) => {
      const one = latest();
      if (error) (one.onerror as (event: unknown) => void)({ error });
      (one.onend as (() => void) | null)?.();
      jest.advanceTimersByTime(1000);
      return FakeRecognition.all.length;
    };
    expect([end(), end('no-speech')]).toEqual([2, 3]);
    expect([end('language-not-supported'), failed]).toEqual([3, ['Recognising speech failed: language-not-supported']]);
    await captions.start(track, { caption() {}, failed() {} });
    captions.stop();
    expect([latest().aborted, end()]).toEqual([true, 4]);
    // Stopped before it knew whether it works
    const starting = captions.start(track, { caption() {}, failed() {} });
    captions.stop();
    await starting;
    expect(FakeRecognition.all.length).toBe(4);
  });
});
