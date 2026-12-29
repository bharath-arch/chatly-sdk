import { base64ToBytes } from "../../crypto/utils.js";
import { MediaError } from "../media.js";
import type { MediaErrorReason } from "../media.js";
import type { TrackProcessor } from "../trackProcessor.js";
import { WASM_BASE64 } from "./generated/wasm.js";
import { SAMPLE_RATE } from "./noiseFilter.js";
import workletCode from "./noiseWorklet.js?inline";

const START_TIMEOUT = 5_000;

export interface NoiseRemovalOptions {
  /**
   * The address of `chatly-sdk/calls/noise-worklet`, if the Content Security Policy of the page
   * does not allow scripts from `blob:`.
   */
  workletUrl?: string;
}

/**
 * Removes noise from the microphone, such as fans, traffic and typing, on this device. Turn
 * off the browser's own noise suppression for it:
 *
 * ```ts
 * await local.useProcessor('microphone', new NoiseRemoval());
 * await local.useMicrophone({ noiseSuppression: false });
 * ```
 *
 * If the device is too slow, it stops, and the call goes on with the sound as it is.
 */
export class NoiseRemoval implements TrackProcessor {
  readonly whenFailed = "continue";
  private context: AudioContext | undefined;

  constructor(private readonly options: NoiseRemovalOptions = {}) {}

  async start(track: MediaStreamTrack, failed: (error: Error) => void): Promise<MediaStreamTrack> {
    this.stop();
    // The only rate that the filter knows. The browser converts the sound of the microphone
    const context = new AudioContext({ sampleRate: SAMPLE_RATE, latencyHint: "interactive" });
    this.context = context;
    try {
      const url = this.options.workletUrl ?? URL.createObjectURL(new Blob([workletCode], { type: "text/javascript" }));
      try {
        await context.audioWorklet.addModule(url);
      } finally {
        if (this.options.workletUrl === undefined) URL.revokeObjectURL(url);
      }
      if (this.context !== context) throw new MediaError("The noise removal was stopped", "not-supported");
      const node = new AudioWorkletNode(context, "chatly-noise", {
        numberOfInputs: 1, numberOfOutputs: 1, outputChannelCount: [1], channelCount: 1, channelCountMode: "explicit",
        processorOptions: { wasm: base64ToBytes(WASM_BASE64).buffer },
      });
      const destination = context.createMediaStreamDestination();
      context.createMediaStreamSource(new MediaStream([track])).connect(node).connect(destination);
      await new Promise<void>((resolve, reject) => {
        const timer = setTimeout(() => reject(new MediaError(`The noise removal did not start, and the audio is ${context.state}`, "not-supported")), START_TIMEOUT);
        const fail = (message: string, reason: MediaErrorReason) => {
          clearTimeout(timer);
          const error = new MediaError(message, reason);
          reject(error);
          if (this.context === context) failed(error); // Ignored if it did not start yet
        };
        node.onprocessorerror = () => fail("The noise removal stopped working", "not-supported");
        node.port.onmessage = ({ data }) => {
          if (data === "too-slow") return fail("This device is too slow to remove noise", "too-slow");
          // The browser starts it only after the user did something in the page, and Firefox also
          // only if the computer can play sound
          context.resume().then(() => {
            clearTimeout(timer);
            resolve();
          }, reject);
        };
        context.addEventListener("statechange", () => {
          if (context.state === "closed") node.port.postMessage("stop");
        });
      });
      return destination.stream.getAudioTracks()[0]!;
    } catch (error) {
      if (this.context === context) this.stop();
      throw error;
    }
  }

  stop(): void {
    this.context?.close().catch(() => {});
    this.context = undefined;
  }
}
