import { logger } from "../utils/logger.js";
import type { CallCandidate, CallSignal } from "./signals.js";

/** What someone can send in a call. */
export interface MediaState {
  microphone: boolean;
  camera: boolean;
  screen: boolean;
  /** Sound of the shared screen */
  screenAudio: boolean;
}
export type MediaSource = keyof MediaState;

/** What the other person sends. Each stream stays the same for the whole call. */
export interface RemoteStreams {
  microphone: MediaStream;
  camera: MediaStream;
  /** Picture and sound of a shared screen */
  screen: MediaStream;
}

/**
 * Every call has these four lines, in this order, from the start. Turning something on or
 * off only changes the track of a line. Nothing has to be negotiated again, so both sides
 * can do it at once.
 */
const LINES: ReadonlyArray<{ source: MediaSource; kind: "audio" | "video" }> = [
  { source: "microphone", kind: "audio" },
  { source: "camera", kind: "video" },
  { source: "screen", kind: "video" },
  { source: "screenAudio", kind: "audio" },
];

export const NOTHING: Readonly<MediaState> = { microphone: false, camera: false, screen: false, screenAudio: false };

export interface ConnectionHandlers {
  signal(signal: CallSignal): void;
  /** `false` while the media does not arrive. Tried again until `failed` */
  connected(isConnected: boolean): void;
  failed(): void;
  remoteMedia(state: MediaState): void;
  /** The other side hung up. Arrives here too if the chat server cannot be reached */
  ended(): void;
}

/** Candidates that are found within this time are sent together. */
const CANDIDATE_DELAY = 100;
const MAX_CANDIDATES = 50;
/** A short interruption often ends by itself */
const RESTART_DELAY = 3_000;
const RESTART_INTERVAL = 8_000;
const FAIL_TIMEOUT = 30_000;
const MAX_CONTROL_LENGTH = 1_000;

type Control = { type: "media"; state: MediaState } | { type: "end" };

function parseControl(data: unknown): Control | undefined {
  if (typeof data !== "string" || data.length > MAX_CONTROL_LENGTH) return undefined;
  try {
    const value = JSON.parse(data) as Partial<Record<string, unknown>> | null;
    if (value?.type === "end") return { type: "end" };
    const state = value?.state as Partial<Record<string, unknown>> | null | undefined;
    if (value?.type !== "media" || !state) return undefined;
    const on = (source: MediaSource) => state[source] === true;
    return {
      type: "media",
      state: { microphone: on("microphone"), camera: on("camera"), screen: on("screen"), screenAudio: on("screenAudio") },
    };
  } catch {
    return undefined;
  }
}

/**
 * The WebRTC connection of a 1:1 call.
 *
 * Only the caller makes offers, so offers never cross. Descriptions contain the fingerprint
 * of the keys that encrypt the media, and must come through encrypted signals only.
 */
export class CallConnection {
  private readonly peer: RTCPeerConnection;
  private readonly control: RTCDataChannel;
  private transceivers: RTCRtpTransceiver[] = [];
  private readonly tracks = new Map<MediaSource, MediaStreamTrack>();
  readonly streams: RemoteStreams;
  private work: Promise<void> = Promise.resolve();
  private candidates: CallCandidate[] = [];
  private candidateTimer: ReturnType<typeof setTimeout> | undefined;
  private restartTimer: ReturnType<typeof setTimeout> | undefined;
  private failTimer: ReturnType<typeof setTimeout> | undefined;
  private isConnected = false;
  private isClosed = false;

  constructor(
    private readonly isCaller: boolean,
    configuration: RTCConfiguration,
    private readonly handlers: ConnectionHandlers
  ) {
    const peer = new RTCPeerConnection({ ...configuration, bundlePolicy: "max-bundle" });
    this.peer = peer;
    this.streams = { microphone: new MediaStream(), camera: new MediaStream(), screen: new MediaStream() };
    // Both sides create it with the same ID, so it needs no signal of its own
    this.control = peer.createDataChannel("chatly", { negotiated: true, id: 0 });
    this.control.onopen = () => this.sendControl();
    this.control.onmessage = ({ data }) => {
      const message = parseControl(data);
      if (message?.type === "media") handlers.remoteMedia(message.state);
      else if (message?.type === "end") handlers.ended();
    };
    peer.onicecandidate = ({ candidate }) => {
      // An empty one marks the end, which the other side does not need
      if (candidate?.candidate) this.queueCandidate(candidate);
    };
    peer.onconnectionstatechange = () => this.update();
    this.failTimer = setTimeout(() => this.fail(), FAIL_TIMEOUT);
    if (isCaller) {
      this.transceivers = LINES.map(({ kind }) => peer.addTransceiver(kind, { direction: "sendrecv" }));
      this.collectTracks();
      this.run(() => this.offer());
    }
  }

  /** Handle a `description`, `candidates` or `restart` signal, after those before it. */
  receive(signal: CallSignal): void {
    this.run(async () => {
      switch (signal.action) {
        case "description":
          return this.isCaller ? this.answered(signal.type, signal.sdp) : this.offered(signal.type, signal.sdp);
        case "candidates":
          for (const candidate of signal.candidates) {
            // One that is of no use, such as from before a restart, must not end the call
            await this.peer.addIceCandidate(candidate).catch(() => logger.debug("Ignored an ICE candidate"));
          }
          return;
        case "restart":
          if (this.isCaller) await this.offer(true);
      }
    });
  }

  /** Send a track, or stop with `null`. Does not stop the track itself. */
  async setTrack(source: MediaSource, track: MediaStreamTrack | null): Promise<void> {
    if (this.isClosed) return;
    if (track) this.tracks.set(source, track);
    else this.tracks.delete(source);
    await this.sender(source)?.replaceTrack(track);
    this.sendControl();
  }

  sender(source: MediaSource): RTCRtpSender | undefined {
    return this.transceivers[LINES.findIndex((line) => line.source === source)]?.sender;
  }

  /** Tell the other side that a track is muted or not, without changing what is sent. */
  mediaChanged(): void {
    this.sendControl();
  }

  close(tellOther: boolean): void {
    if (this.isClosed) return;
    this.isClosed = true;
    clearTimeout(this.candidateTimer);
    clearTimeout(this.restartTimer);
    clearTimeout(this.failTimer);
    this.peer.onconnectionstatechange = null;
    this.peer.onicecandidate = null;
    this.control.onopen = null;
    this.control.onmessage = null;
    if (tellOther && this.control.readyState === "open") {
      this.control.send(JSON.stringify({ type: "end" } satisfies Control));
      // Closing at once would drop it
      setTimeout(() => this.peer.close(), 200);
    } else {
      this.peer.close();
    }
  }

  private sendControl(): void {
    if (this.isClosed || this.control.readyState !== "open") return;
    const state = { ...NOTHING };
    for (const [source, track] of this.tracks) state[source] = track.enabled && track.readyState === "live";
    this.control.send(JSON.stringify({ type: "media", state } satisfies Control));
  }

  /** One step at a time, because every one changes the state of the connection. */
  private run(step: () => Promise<void>): void {
    this.work = this.work.then(async () => {
      if (this.isClosed) return;
      try {
        await step();
      } catch (error) {
        if (this.isClosed) return; // Closed while it waited
        logger.warn("Could not set up a call connection", error);
        this.fail();
      }
    });
  }

  private async offer(iceRestart = false): Promise<void> {
    // Still waiting for an answer, which the restart will come after
    if (this.peer.signalingState !== "stable") return;
    await this.peer.setLocalDescription(await this.peer.createOffer({ iceRestart }));
    this.sendDescription();
  }

  private async offered(type: string, sdp: string): Promise<void> {
    if (type !== "offer") return;
    await this.peer.setRemoteDescription({ type: "offer", sdp });
    if (this.transceivers.length === 0) {
      const transceivers = this.peer.getTransceivers();
      if (
        transceivers.length !== LINES.length ||
        !transceivers.every(({ receiver }, index) => receiver.track.kind === LINES[index]!.kind)
      ) {
        throw new TypeError("The offer has other lines than expected");
      }
      this.transceivers = transceivers;
      this.collectTracks();
      for (const transceiver of transceivers) transceiver.direction = "sendrecv";
      for (const [source, track] of this.tracks) await this.sender(source)!.replaceTrack(track);
    }
    await this.peer.setLocalDescription(await this.peer.createAnswer());
    this.sendDescription();
  }

  private async answered(type: string, sdp: string): Promise<void> {
    // The same answer can arrive twice
    if (type !== "answer" || this.peer.signalingState !== "have-local-offer") return;
    await this.peer.setRemoteDescription({ type: "answer", sdp });
  }

  private sendDescription(): void {
    const { type, sdp } = this.peer.localDescription!;
    this.handlers.signal({ action: "description", type: type as "offer" | "answer", sdp });
  }

  private collectTracks(): void {
    const { microphone, camera, screen } = this.streams;
    const streams = [microphone, camera, screen, screen];
    this.transceivers.forEach(({ receiver }, index) => streams[index]!.addTrack(receiver.track));
  }

  private queueCandidate({ candidate, sdpMid, sdpMLineIndex, usernameFragment }: RTCIceCandidate): void {
    this.candidates.push({ candidate, sdpMid, sdpMLineIndex, usernameFragment });
    if (this.candidates.length >= MAX_CANDIDATES) return this.sendCandidates();
    this.candidateTimer ??= setTimeout(() => this.sendCandidates(), CANDIDATE_DELAY);
  }

  private sendCandidates(): void {
    clearTimeout(this.candidateTimer);
    this.candidateTimer = undefined;
    const candidates = this.candidates.splice(0);
    if (candidates.length > 0) this.handlers.signal({ action: "candidates", candidates });
  }

  private update(): void {
    const { connectionState } = this.peer;
    if (connectionState === "connected") {
      clearTimeout(this.restartTimer);
      clearTimeout(this.failTimer);
      this.restartTimer = this.failTimer = undefined;
      if (this.isConnected) return;
      this.isConnected = true;
      this.handlers.connected(true);
    } else if (connectionState === "disconnected" || connectionState === "failed") {
      if (this.isConnected) {
        this.isConnected = false;
        this.handlers.connected(false);
      }
      this.failTimer ??= setTimeout(() => this.fail(), FAIL_TIMEOUT);
      if (connectionState === "failed") this.restart();
      else this.restartTimer ??= setTimeout(() => this.restart(), RESTART_DELAY);
    }
  }

  /** Look for a new way to reach each other, such as after a change of network. */
  private restart(): void {
    clearTimeout(this.restartTimer);
    this.restartTimer = setTimeout(() => this.restart(), RESTART_INTERVAL);
    if (this.isCaller) this.run(() => this.offer(true));
    else this.handlers.signal({ action: "restart" });
  }

  private fail(): void {
    if (!this.isClosed) this.handlers.failed();
  }
}
