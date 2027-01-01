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
 * `tsup.config.ts` makes LiveKit's client call this instead of `new RTCPeerConnection()`.
 */
export function createGuardedPeerConnection(options: GuardedConfiguration = {}): RTCPeerConnection {
  // Looked up now, not when this file loads: servers that render pages load it without
  // WebRTC, and an app can add WebRTC later
  if (typeof RTCPeerConnection === "undefined") throw new Error("Calls need a browser with WebRTC");

  const { guardWorker, ...configuration } = options;
  const mustBlock = configuration.encodedInsertableStreams !== true;
  const block = (end: Transformable): void => {
    if (!mustBlock || end.transform) return;
    // One worker for each room: a user can be in two at once, and one can end first
    if (!guardWorker || typeof RTCRtpScriptTransform === "undefined") throw new Error("Media cannot be encrypted here");
    end.transform = new RTCRtpScriptTransform(guardWorker, { kind: BLOCK });
  };

  class GuardedPeerConnection extends RTCPeerConnection {
    override addTransceiver(track: MediaStreamTrack | string, init?: RTCRtpTransceiverInit): RTCRtpTransceiver {
      const transceiver = super.addTransceiver(track, init);
      block(transceiver.sender);
      return transceiver;
    }

    override addTrack(track: MediaStreamTrack, ...streams: MediaStream[]): RTCRtpSender {
      const sender = super.addTrack(track, ...streams);
      block(sender);
      return sender;
    }
  }

  const connection = new GuardedPeerConnection(configuration);
  // Runs before other listeners, and before the browser lets the first frame through
  connection.addEventListener("track", ({ receiver }) => block(receiver));
  return connection;
}
