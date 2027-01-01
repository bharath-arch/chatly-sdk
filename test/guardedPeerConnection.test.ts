import { afterEach, describe, expect, it } from '@jest/globals';
import { BLOCK } from '../src/calls/livekit/block.js';
import { createGuardedPeerConnection } from '../src/calls/livekit/guardedPeerConnection.js';

// This file was loaded without WebRTC, as on a server that renders pages
const globals = globalThis as Record<string, unknown>;
const worker = { name: 'worker' } as unknown as Worker;

class FakeConnection extends EventTarget {
  constructor(readonly configuration: object) {
    super();
  }
  addTrack() {
    return {};
  }
  addTransceiver() {
    return { sender: {} };
  }
}

function addWebRTC() {
  globals.RTCPeerConnection = FakeConnection;
  globals.RTCRtpScriptTransform = class {
    constructor(readonly worker: unknown, readonly options: unknown) {}
  };
}

function receive(connection: RTCPeerConnection, receiver: object) {
  connection.dispatchEvent(Object.assign(new Event('track'), { receiver }));
  return receiver;
}

describe('createGuardedPeerConnection()', () => {
  afterEach(() => {
    delete globals.RTCPeerConnection;
    delete globals.RTCRtpScriptTransform;
  });

  it('can be loaded on a server, and says there that it needs a browser', () => {
    expect(globals.RTCPeerConnection).toBeUndefined();
    expect(() => createGuardedPeerConnection()).toThrow('Calls need a browser with WebRTC');
  });

  it('works if WebRTC is added after it was loaded', () => {
    expect(() => createGuardedPeerConnection()).toThrow();
    addWebRTC();
    expect(createGuardedPeerConnection({ guardWorker: worker })).toBeInstanceOf(FakeConnection);
  });

  it('blocks media in both directions from the beginning', () => {
    addWebRTC();
    const connection = createGuardedPeerConnection({ guardWorker: worker, iceTransportPolicy: 'relay' });
    const blocked = { transform: { worker, options: { kind: BLOCK } } };
    expect(connection.addTrack({} as MediaStreamTrack)).toMatchObject(blocked);
    expect(connection.addTransceiver('audio').sender).toMatchObject(blocked);
    expect(receive(connection, {})).toMatchObject(blocked);
    // The worker is ours, not an option of the browser
    expect((connection as unknown as FakeConnection).configuration).toEqual({ iceTransportPolicy: 'relay' });
  });

  it('leaves media alone that LiveKit, or the browser, already handles', () => {
    addWebRTC();
    const encrypted = { transform: 'encryption' };
    expect(receive(createGuardedPeerConnection({ guardWorker: worker }), encrypted)).toEqual({ transform: 'encryption' });
    const connection = createGuardedPeerConnection({ guardWorker: worker, encodedInsertableStreams: true });
    expect(connection.addTrack({} as MediaStreamTrack)).toEqual({});
  });

  it('refuses to send where media cannot be blocked', () => {
    addWebRTC();
    expect(() => createGuardedPeerConnection().addTrack({} as MediaStreamTrack)).toThrow('Media cannot be encrypted here');
    delete globals.RTCRtpScriptTransform;
    expect(() => createGuardedPeerConnection({ guardWorker: worker }).addTrack({} as MediaStreamTrack)).toThrow('Media cannot be encrypted here');
  });
});
