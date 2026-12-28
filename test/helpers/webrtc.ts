/** Enough of WebRTC for the logic of calls. `scripts/check-calls.mjs` uses the real one. */
export class FakeTrack {
  enabled = true;
  readyState = 'live';
  constructor(readonly kind: string) {}
}
class FakeStream {
  readonly tracks: FakeTrack[] = [];
  addTrack(track: FakeTrack) { this.tracks.push(track); }
  getTracks() { return this.tracks; }
}
class FakeTransceiver {
  readonly receiver: { track: FakeTrack };
  readonly sender = { track: null as unknown, replaceTrack: async (track: unknown) => void (this.sender.track = track) };
  constructor(kind: string, public direction: string) { this.receiver = { track: new FakeTrack(kind) }; }
}
class FakeChannel {
  readyState = 'connecting';
  onopen: (() => void) | null = null;
  onmessage: ((event: { data: unknown }) => void) | null = null;
  other: FakeChannel | undefined;
  send(data: unknown) { this.other?.onmessage?.({ data }); }
}
type Description = { type: string; sdp: string };

export class FakePeer {
  static all: FakePeer[] = [];
  static network = true;
  readonly id = String(FakePeer.all.push(this) - 1);
  connectionState = 'new';
  signalingState = 'stable';
  localDescription: Description | null = null;
  onicecandidate: ((event: { candidate: unknown }) => void) | null = null;
  onconnectionstatechange: (() => void) | null = null;
  readonly channel = new FakeChannel();
  readonly transceivers: FakeTransceiver[] = [];
  readonly candidates: unknown[] = [];
  readonly offers: boolean[] = [];
  constructor(readonly configuration: RTCConfiguration) {}
  createDataChannel() { return this.channel; }
  addTransceiver(kind: string, { direction }: { direction: string }) {
    const transceiver = new FakeTransceiver(kind, direction);
    this.transceivers.push(transceiver);
    return transceiver;
  }
  getTransceivers() { return this.transceivers; }
  async createOffer({ iceRestart }: { iceRestart: boolean }) {
    this.offers.push(iceRestart);
    return { type: 'offer', sdp: JSON.stringify({ from: this.id, kinds: this.transceivers.map(({ receiver }) => receiver.track.kind) }) };
  }
  async createAnswer() { return { type: 'answer', sdp: JSON.stringify({ from: this.id }) }; }
  async setLocalDescription(description: Description) {
    this.localDescription = description;
    this.signalingState = description.type === 'offer' ? 'have-local-offer' : 'stable';
    for (let i = 0; i < 3; i++) this.onicecandidate?.({ candidate: { candidate: `candidate:${this.id}-${i}`, sdpMid: '0', sdpMLineIndex: 0, usernameFragment: null } });
    this.onicecandidate?.({ candidate: null });
  }
  async setRemoteDescription({ type, sdp }: Description) {
    const { from, kinds } = JSON.parse(sdp) as { from: string; kinds: string[] };
    const other = FakePeer.all[Number(from)]!;
    if (type === 'offer') {
      if (this.transceivers.length === 0) for (const kind of kinds) this.addTransceiver(kind, { direction: 'recvonly' });
      this.signalingState = 'have-remote-offer';
      return;
    }
    this.signalingState = 'stable';
    if (!FakePeer.network) return;
    [this.channel.other, other.channel.other] = [other.channel, this.channel];
    for (const peer of [this, other]) {
      peer.set('connected');
      peer.channel.readyState = 'open';
      peer.channel.onopen?.();
    }
  }
  async addIceCandidate(candidate: unknown) { this.candidates.push(candidate); }
  set(state: string) {
    this.connectionState = state;
    this.onconnectionstatechange?.();
  }
  close() {
    this.connectionState = this.signalingState = 'closed';
    this.channel.readyState = 'closed';
  }
}

export function installWebRTC() {
  FakePeer.all = [];
  FakePeer.network = true;
  Object.assign(globalThis, { RTCPeerConnection: FakePeer, MediaStream: FakeStream });
}
