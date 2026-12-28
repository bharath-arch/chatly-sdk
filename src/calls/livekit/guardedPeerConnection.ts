import { BLOCK } from "./block.js";

interface Transformable {
  transform?: unknown;
}
declare const RTCRtpScriptTransform: (new (worker: Worker, options: unknown) => unknown) | undefined;

/**
 * Lets no media in or out that does not go through the encryption.
 *
 * LiveKit's client connects a track to the encryption some time after it exists. Until
 * then, browsers pass media on as it is, and a dishonest server could use that time to play
 * something. This throws media away from the beginning, until LiveKit takes over.
 *
 * `tsup.config.ts` makes LiveKit's client use this instead of `RTCPeerConnection`. In
 * browsers without `RTCRtpScriptTransform`, nothing passes before LiveKit takes over anyway.
 */
export class GuardedPeerConnection extends RTCPeerConnection {
  /** Must be set before a connection is made. If it has ended, media stays blocked */
  static worker: Worker | undefined;

  constructor(configuration?: RTCConfiguration) {
    super(configuration);
    // Runs before other listeners, and before the browser lets the first frame through
    this.addEventListener("track", ({ receiver }) => block(receiver));
  }

  override addTransceiver(track: MediaStreamTrack | string, options?: RTCRtpTransceiverInit): RTCRtpTransceiver {
    const transceiver = super.addTransceiver(track, options);
    block(transceiver.sender);
    return transceiver;
  }

  override addTrack(track: MediaStreamTrack, ...streams: MediaStream[]): RTCRtpSender {
    const sender = super.addTrack(track, ...streams);
    block(sender);
    return sender;
  }
}

function block(end: Transformable): void {
  if (typeof RTCRtpScriptTransform === "undefined" || end.transform) return;
  const { worker } = GuardedPeerConnection;
  if (!worker) throw new Error("There is no worker to encrypt with");
  end.transform = new RTCRtpScriptTransform(worker, { kind: BLOCK });
}
