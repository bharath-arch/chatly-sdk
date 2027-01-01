import { BLOCK } from "./block.js";

interface Transformable {
  transform?: unknown;
}
declare const RTCRtpScriptTransform: (new (worker: Worker, options: unknown) => unknown) | undefined;

export interface GuardedConfiguration extends RTCConfiguration {
  encodedInsertableStreams?: boolean;
  /** Blocks media until LiveKit takes over. LiveKit passes it on with the rest */
  guardWorker?: Worker;
}

/** So that servers, which render pages before the browser does, can load this file */
class NoPeerConnection {
  constructor() {
    throw new Error("Calls need a browser with WebRTC");
  }
}
const PeerConnection =
  typeof RTCPeerConnection === "undefined"
    ? (NoPeerConnection as unknown as typeof RTCPeerConnection)
    : RTCPeerConnection;

/**
 * Lets no media in or out that does not go through the encryption.
 *
 * LiveKit's client connects a track to the encryption some time after it exists. Until
 * then, browsers pass media on as it is, and a dishonest server could use that time to play
 * something. This throws media away from the beginning, until LiveKit takes over.
 *
 * With the option `encodedInsertableStreams`, which LiveKit sets in Chrome, the browser does
 * the same itself.
 *
 * `tsup.config.ts` makes LiveKit's client use this instead of `RTCPeerConnection`.
 */
export class GuardedPeerConnection extends PeerConnection {
  /** Of this room. Not shared: a user can be in two rooms at once, and one can end first */
  private readonly worker: Worker | undefined;
  private readonly mustBlock: boolean;

  constructor({ guardWorker, ...configuration }: GuardedConfiguration = {}) {
    super(configuration);
    this.worker = guardWorker;
    this.mustBlock = configuration.encodedInsertableStreams !== true;
    // Runs before other listeners, and before the browser lets the first frame through
    this.addEventListener("track", ({ receiver }) => this.block(receiver));
  }

  override addTransceiver(track: MediaStreamTrack | string, options?: RTCRtpTransceiverInit): RTCRtpTransceiver {
    const transceiver = super.addTransceiver(track, options);
    this.block(transceiver.sender);
    return transceiver;
  }

  override addTrack(track: MediaStreamTrack, ...streams: MediaStream[]): RTCRtpSender {
    const sender = super.addTrack(track, ...streams);
    this.block(sender);
    return sender;
  }

  private block(end: Transformable): void {
    if (!this.mustBlock || end.transform) return;
    const { worker } = this;
    if (!worker || typeof RTCRtpScriptTransform === "undefined") throw new Error("Media cannot be encrypted here");
    end.transform = new RTCRtpScriptTransform(worker, { kind: BLOCK });
  }
}
