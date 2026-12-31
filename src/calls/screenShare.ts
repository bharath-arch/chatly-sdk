import { EventEmitter } from "events";
import { SessionError } from "../utils/errors.js";
import { logger } from "../utils/logger.js";
import type { SendTrack } from "./localMedia.js";
import { MediaError, toMediaError } from "./media.js";

export interface ScreenShareOptions {
  /**
   * Also share sound. Works in Chrome and Edge on computers, mostly for tabs. Elsewhere only
   * the picture is shared; `hasAudio` says which it was. Default: true.
   */
  audio?: boolean;
  /**
   * `detail` keeps text sharp, and shows fewer pictures per second if the connection is slow.
   * `motion` is for videos, and does the opposite. Default: `detail`.
   */
  content?: "detail" | "motion";
}

/** Whether this browser can share a screen. Phones cannot, but can watch one. */
export function canShareScreen(): boolean {
  return typeof navigator !== "undefined" && typeof navigator.mediaDevices?.getDisplayMedia === "function";
}

/**
 * Shares a screen, window or tab, next to the camera. The browser lets the user choose.
 *
 * Emits `change` when it starts and stops, also when the user stops it with the button of
 * the browser.
 */
export class ScreenShare extends EventEmitter {
  private stream: MediaStream | undefined;
  private isStarting = false;
  private isEnded = false;
  private send: SendTrack | undefined;

  get isOn(): boolean {
    return this.stream !== undefined;
  }

  /** Whether sound is shared too. */
  get hasAudio(): boolean {
    return (this.stream?.getAudioTracks().length ?? 0) > 0;
  }

  /** What is shared, for a preview. Mute it, or it echoes. */
  get localStream(): MediaStream | undefined {
    return this.stream;
  }

  /**
   * Ask the user what to share. Browsers allow this only right after a click. Throws a
   * `MediaError` with the reason `cancelled` if the user changes their mind.
   */
  async start({ audio = true, content = "detail" }: ScreenShareOptions = {}): Promise<void> {
    if (!this.send || this.isEnded) throw new SessionError("A screen can be shared once the call was accepted");
    if (this.stream || this.isStarting) throw new SessionError("A screen is already shared");
    if (!canShareScreen()) throw new MediaError("This browser cannot share a screen", "not-supported");
    this.isStarting = true;
    let stream: MediaStream;
    try {
      stream = await navigator.mediaDevices.getDisplayMedia({
        video: { frameRate: { ideal: content === "motion" ? 30 : 15 } },
        // Processing meant for voices would spoil music
        audio: audio && { echoCancellation: false, noiseSuppression: false, autoGainControl: false },
      });
    } catch (error) {
      const failed = toMediaError(error);
      // Browsers do not say whether the user or the system refused; the user is more likely
      throw failed.reason === "permission-denied" ? new MediaError("The user did not share a screen", "cancelled") : failed;
    } finally {
      this.isStarting = false;
    }
    const [picture] = stream.getVideoTracks();
    // Or the user went to a breakout room while choosing, and does not mean this call anymore
    if (this.isEnded || !this.send || !picture) {
      this.release(stream);
      throw new SessionError("The call ended");
    }
    picture.contentHint = content;
    picture.onended = () => {
      if (this.stream === stream) this.stop().catch((error) => logger.error("Could not stop a screen share", error));
    };
    this.stream = stream;
    await this.update(picture, stream.getAudioTracks()[0] ?? null);
  }

  /** Does nothing if nothing is shared. */
  async stop(): Promise<void> {
    const { stream } = this;
    if (!stream) return;
    this.stream = undefined;
    this.release(stream);
    await this.update(null, null);
  }

  /** @internal */
  attach(send: SendTrack): void {
    this.send = send;
  }

  /**
   * Stop, and share nothing until `attach()` is called again.
   *
   * @internal
   */
  async detach(): Promise<void> {
    const { send, stream } = this;
    // At once, because the user can be choosing a screen now
    this.send = this.stream = undefined;
    if (!stream) return;
    this.release(stream);
    await send?.("screen", null);
    await send?.("screenAudio", null);
    this.emit("change");
  }

  /** @internal */
  end(): void {
    this.isEnded = true;
    this.send = undefined;
    if (this.stream) this.release(this.stream);
    this.stream = undefined;
  }

  private async update(picture: MediaStreamTrack | null, sound: MediaStreamTrack | null): Promise<void> {
    await this.send?.("screen", picture);
    await this.send?.("screenAudio", sound);
    this.emit("change");
  }

  private release(stream: MediaStream): void {
    for (const track of stream.getTracks()) {
      track.onended = null;
      track.stop();
    }
  }
}
