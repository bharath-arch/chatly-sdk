import { EventEmitter } from "events";
import { SessionError } from "../utils/errors.js";
import { logger } from "../utils/logger.js";
import type { GroupCallMessage } from "./groupMessages.js";

/** What someone says, as text. */
export interface Caption {
  /** The same while the text of one sentence grows and changes. Replace what you showed for it */
  id: string;
  /** Also the user themselves */
  userId: string;
  text: string;
  /** Whether this text stays as it is */
  isFinal: boolean;
}

/**
 * Turns the speech of the user into text. `BrowserCaptions` does it on the device, and an app
 * can bring its own. A service on the internet hears everything that the user says.
 */
export interface Captioner {
  /**
   * Listen to `track`, until `stop()`. Call `caption` with the text of the current sentence as
   * often as it changes, and once with `isFinal`. Call `failed` if it does not work anymore.
   */
  start(track: MediaStreamTrack, handlers: { caption(text: string, isFinal: boolean): void; failed(error: Error): void }): void | Promise<void>;
  stop(): void;
}

export const MAX_CAPTION_LENGTH = 500;
/** Between two versions of a sentence that is not over */
const PAUSE = 400;
/** Of one person in 5 seconds. More would only slow this device down */
const MAX_RECEIVED = 60;

interface CaptionsOptions {
  userId: string;
  /** A `LocalMedia` */
  local: {
    readonly isMicrophoneOn: boolean;
    readonly microphoneTrack: MediaStreamTrack | undefined;
    on(event: "change", listener: () => void): unknown;
    off(event: "change", listener: () => void): unknown;
  };
  /** Whether the user is in a breakout room, and what they say is not for this call */
  isAway(): boolean;
  tell(message: GroupCallMessage): void;
  /** What everyone must know changed */
  sendState(): void;
}

/**
 * Live captions of a group call. Everyone's own device recognises what they say, and sends the
 * text to the others, end-to-end encrypted. Off until the app calls `start()`.
 *
 * Emits `caption` with a `Caption`, `wanted` when `wantedBy` changed, and `failed` with an
 * error when the user's own captions stopped working.
 */
export class Captions extends EventEmitter {
  private captioner: Captioner | undefined;
  /** What the captioner listens to now */
  private track: MediaStreamTrack | undefined;
  private work: Promise<unknown> = Promise.resolve();
  private number = 0;
  private last = "";
  private sentAt = 0;
  private timer: ReturnType<typeof setTimeout> | undefined;
  private readonly wanting = new Set<string>();
  private hasAsked = false;
  private readonly received = new Map<string, number[]>();
  private isEnded = false;

  /** @internal */
  constructor(private readonly options: CaptionsOptions) {
    super();
  }

  /** Whether the user's own speech is captioned. */
  get isOn(): boolean {
    return this.captioner !== undefined;
  }

  /**
   * The user IDs of those who want captions, also the user. An app can then ask the user to
   * turn on theirs. Do not do it without asking.
   */
  get wantedBy(): string[] {
    return [...this.wanting];
  }

  /** Let the others know that the user needs captions, or does not anymore. */
  request(isWanted = true): void {
    const { userId, sendState } = this.options;
    if (this.isEnded || this.wanting.has(userId) === isWanted) return;
    if (isWanted) this.wanting.add(userId);
    else this.wanting.delete(userId);
    this.hasAsked = true;
    this.emit("wanted");
    sendState();
  }

  /**
   * Caption what the user says, for everyone in the call. Only while their microphone is on.
   * Rejects if the captioner does not start; with the microphone off, that shows only later,
   * as `failed`.
   */
  async start(captioner: Captioner): Promise<void> {
    if (this.isEnded) throw new SessionError("The call ended");
    if (this.options.isAway()) throw new SessionError("The user is in a breakout room");
    if (this.captioner) throw new SessionError("Captions are already on");
    this.captioner = captioner;
    this.options.local.on("change", this.microphoneChanged);
    try {
      await this.listen();
    } catch (error) {
      if (this.captioner === captioner) this.stop();
      throw error;
    }
  }

  /** Does nothing if they are off. */
  stop(): void {
    const { captioner } = this;
    if (!captioner) return;
    this.options.local.off("change", this.microphoneChanged);
    this.captioner = undefined;
    this.pause(captioner);
  }

  /** @internal */
  end(): void {
    this.stop();
    this.isEnded = true;
  }

  private readonly microphoneChanged = (): void => {
    const { captioner } = this;
    this.listen().catch((error: unknown) => {
      if (this.captioner === captioner) this.failed(error as Error);
    });
  };

  private failed(error: Error): void {
    logger.warn("Captions stopped working", error);
    this.stop();
    this.emit("failed", error);
  }

  /** Follows the microphone. One after the other, because starting can take a while. */
  private listen(): Promise<void> {
    const result = this.work.then(async () => {
      const { captioner, options } = this;
      const { isMicrophoneOn, microphoneTrack } = options.local;
      const track = isMicrophoneOn ? microphoneTrack : undefined;
      if (!captioner || track === this.track) return;
      if (this.track) this.pause(captioner);
      if (!track) return;
      this.track = track;
      const isCurrent = () => this.captioner === captioner && this.track === track;
      await captioner.start(track, {
        // Some listen to the microphone of the computer, whether the user is muted or not
        caption: (text, isFinal) => {
          if (isCurrent() && options.local.isMicrophoneOn) this.said(text, isFinal);
        },
        failed: (error) => {
          if (isCurrent()) this.failed(error);
        },
      });
      if (!isCurrent()) captioner.stop(); // Stopped while it started
    });
    this.work = result.catch(() => {});
    return result;
  }

  private pause(captioner: Captioner): void {
    this.track = undefined;
    captioner.stop();
    // The sentence stays as far as it came
    if (this.last !== "") this.said(this.last, true);
  }

  private said(text: string, isFinal: boolean): void {
    let rest = text.trim().replace(/\s+/g, " ");
    clearTimeout(this.timer);
    this.timer = undefined;
    if (!isFinal) {
      if (rest === "" || rest === this.last) return;
      this.last = rest;
      const wait = this.sentAt + PAUSE - Date.now();
      if (wait > 0) this.timer = setTimeout(() => this.share(this.last.slice(-MAX_CAPTION_LENGTH), false), wait);
      else this.share(rest.slice(-MAX_CAPTION_LENGTH), false);
      return;
    }
    const hadStarted = this.last !== "";
    this.last = "";
    // If nothing was said after all, what was shown is taken back
    if (rest === "" && !hadStarted) return;
    do {
      const end = rest.length > MAX_CAPTION_LENGTH ? rest.lastIndexOf(" ", MAX_CAPTION_LENGTH) : rest.length;
      const length = end > 0 ? end : Math.min(rest.length, MAX_CAPTION_LENGTH);
      this.share(rest.slice(0, length), true);
      this.number++;
      rest = rest.slice(length).trim();
    } while (rest !== "");
  }

  private share(text: string, isFinal: boolean): void {
    const { userId, tell } = this.options;
    if (this.isEnded) return;
    this.sentAt = Date.now();
    tell({ type: "caption", number: this.number, text, isFinal });
    this.emit("caption", { id: `${userId}/${this.number}`, userId, text, isFinal } satisfies Caption);
  }

  /** @internal What the others must know. */
  messages(): GroupCallMessage[] {
    return this.hasAsked ? [{ type: "captions-wanted", isWanted: this.wanting.has(this.options.userId) }] : [];
  }

  /** @internal */
  told(contactId: string, message: Extract<GroupCallMessage, { type: "caption" | "captions-wanted" }>): void {
    if (message.type === "captions-wanted") {
      if (this.wanting.has(contactId) === message.isWanted) return;
      if (message.isWanted) this.wanting.add(contactId);
      else this.wanting.delete(contactId);
      this.emit("wanted");
      return;
    }
    const now = Date.now();
    const recent = (this.received.get(contactId) ?? []).filter((at) => now - at < 5_000);
    if (recent.length >= MAX_RECEIVED) return;
    this.received.set(contactId, [...recent, now]);
    const { number, text, isFinal } = message;
    this.emit("caption", { id: `${contactId}/${number}`, userId: contactId, text, isFinal } satisfies Caption);
  }

  /** @internal Someone left. */
  forget(contactId: string): void {
    this.received.delete(contactId);
    if (this.wanting.delete(contactId)) this.emit("wanted");
  }
}
