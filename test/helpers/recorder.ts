import { FakeTrack } from './webrtc.js';

/** What a page has for recording. The test decides when a piece is ready */
export class FakeRecorder {
  static all: FakeRecorder[] = [];
  static isTypeSupported = (type: string) => type.startsWith('video/webm') || type.startsWith('audio/webm');
  state = 'inactive';
  ondataavailable: ((event: { data: Blob }) => void) | null = null;
  onstop: (() => void) | null = null;
  onerror: ((event: { error?: Error }) => void) | null = null;
  readonly mimeType: string;
  constructor(readonly stream: MediaStream, options: { mimeType: string }) {
    this.mimeType = options.mimeType;
    FakeRecorder.all.push(this);
  }
  start() { this.state = 'recording'; }
  piece(text: string) { this.ondataavailable?.({ data: new Blob([text]) }); }
  stop() {
    this.state = 'inactive';
    setImmediate(() => {
      this.piece('end');
      this.onstop?.();
    });
  }
}

/** The sound and pictures that a recording uses now */
export const recorded = { sounds: new Set<unknown>(), pictures: [] as unknown[], texts: [] as string[], canPlay: true, outputIsReady: true };

export function installRecorder() {
  FakeRecorder.all = [];
  Object.assign(recorded, { sounds: new Set(), pictures: [], texts: [], canPlay: true, outputIsReady: true });
  const context = {
    fillRect(x: number) { if (x === 0) recorded.pictures = []; },
    drawImage(video: { srcObject: { getVideoTracks(): unknown[] } }) { recorded.pictures.push(video.srcObject.getVideoTracks()[0]); },
    strokeText() {},
    fillText(text: string) { recorded.texts.push(text); },
  };
  const element = (name: string) => name === 'canvas'
    ? { getContext: () => context, captureStream: () => { const stream = new MediaStream(); stream.addTrack(new FakeTrack('video') as never); return stream; } }
    : { videoWidth: 640, videoHeight: 480, play: async () => {} };
  class FakeContext {
    private time = 0;
    get currentTime() { return recorded.outputIsReady ? ++this.time : this.time; }
    resume = () => (recorded.canPlay ? Promise.resolve() : new Promise(() => {}));
    close = async () => {};
    createMediaStreamDestination() {
      const stream = new MediaStream();
      stream.addTrack(new FakeTrack('audio') as never);
      return { stream };
    }
    createMediaStreamSource(stream: MediaStream) {
      const [track] = stream.getAudioTracks();
      return { connect: () => recorded.sounds.add(track), disconnect: () => recorded.sounds.delete(track) };
    }
  }
  Object.assign(globalThis, { document: { createElement: element }, MediaRecorder: FakeRecorder, AudioContext: FakeContext });
}
