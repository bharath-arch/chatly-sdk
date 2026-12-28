import { EventEmitter } from "events";
import { SessionError } from "../utils/errors.js";
import { logger } from "../utils/logger.js";
import { CallConnection, NOTHING } from "./connection.js";
import type { MediaState, RemoteStreams } from "./connection.js";
import type { LocalMedia, SendTrack } from "./localMedia.js";
import { ScreenShare } from "./screenShare.js";
import type { CallSignal } from "./signals.js";

/**
 * - `calling`: the invite is on its way
 * - `ringing`: the other person's device rings, or this one
 * - `connecting`: accepted, and being connected
 * - `connected`: both can hear and see each other
 * - `reconnecting`: the connection was lost, and is being restored
 * - `ended`: over, see `endReason`
 */
export type CallState = "calling" | "ringing" | "connecting" | "connected" | "reconnecting" | "ended";

/**
 * - `hung-up`: one of the two ended a call that was accepted
 * - `cancelled`: the caller gave up before it was accepted
 * - `declined`, `busy`: by the person who was called
 * - `no-answer`: nobody answered in time
 * - `answered-elsewhere`: accepted or declined in another tab of this user
 * - `failed`: the call could not be set up, for example because the connection was lost
 */
export type CallEndReason =
  | "hung-up"
  | "cancelled"
  | "declined"
  | "busy"
  | "no-answer"
  | "answered-elsewhere"
  | "failed";

/** What a call needs from the `CallManager`. */
export interface CallHandlers {
  accept(call: Call): Promise<void>;
  /** The call has just ended. `tell` is what the other side should hear about it. */
  ended(call: Call, tell: CallSignal | undefined): void;
}

/**
 * A call with one other person. Emits `state` with the new `CallState` on every change;
 * on `ended`, `endReason` is already set. Emits `remote-media` with a `MediaState` when the
 * other person turns something on or off.
 */
export class Call extends EventEmitter {
  private current: CallState;
  private reason: CallEndReason | undefined;
  private connection: CallConnection | undefined;
  private others: MediaState = { ...NOTHING };

  /** @internal */
  constructor(
    private callId: string,
    readonly contactId: string,
    readonly direction: "outgoing" | "incoming",
    /** Whether the caller asked for a video call */
    readonly video: boolean,
    private media: LocalMedia,
    private readonly handlers: CallHandlers
  ) {
    super();
    this.current = direction === "outgoing" ? "calling" : "ringing";
  }

  /** Changes once if both people call each other at the same time. */
  get id(): string {
    return this.callId;
  }

  get state(): CallState {
    return this.current;
  }

  get endReason(): CallEndReason | undefined {
    return this.reason;
  }

  /** What the other person sends, once the call was accepted. */
  get remoteStreams(): RemoteStreams | undefined {
    return this.connection?.streams;
  }

  /** What the other person has turned on. */
  get remoteMedia(): Readonly<MediaState> {
    return this.others;
  }

  /**
   * The user's own microphone and camera. They are off until the app turns them on, which
   * also works while it rings. Released when the call ends.
   */
  get local(): LocalMedia {
    return this.media;
  }

  /** Shares the user's screen, once the call was accepted. */
  readonly screen = new ScreenShare();

  /** Whether both agreed to the call, and it is not over. */
  get isAccepted(): boolean {
    return ["connecting", "connected", "reconnecting"].includes(this.current);
  }

  /** Answer an incoming call. Pass `local` to go on with the devices of a preview. */
  async accept(options: { local?: LocalMedia } = {}): Promise<void> {
    if (this.direction !== "incoming" || this.current !== "ringing") {
      throw new SessionError("Only an incoming call that is ringing can be accepted", { state: this.current });
    }
    if (options.local) {
      options.local.claim();
      this.media.stop();
      this.media = options.local;
    }
    await this.handlers.accept(this);
  }

  /** Refuse an incoming call. Does nothing if it is over. */
  decline(): void {
    if (this.direction !== "incoming" || !["ringing", "ended"].includes(this.current)) {
      throw new SessionError("Only an incoming call that is ringing can be declined", { state: this.current });
    }
    this.finish("declined", { action: "decline", reason: "declined" });
  }

  /** Hang up, stop calling, or decline. Does nothing if the call is over. */
  end(): void {
    if (this.direction === "incoming" && this.current === "ringing") return this.decline();
    this.finish(this.isAccepted ? "hung-up" : "cancelled", { action: "end" });
  }

  /** @internal */
  adopt(callId: string): void {
    this.callId = callId;
  }

  /** @internal */
  change(state: Exclude<CallState, "ended">): void {
    if (this.current === "ended" || this.current === state) return;
    this.current = state;
    this.emit("state", state);
  }

  /**
   * Both agreed, so connect them.
   *
   * @internal
   */
  connect(isCaller: boolean, configuration: RTCConfiguration, send: (signal: CallSignal) => void): void {
    if (this.current === "ended") return;
    this.connection = new CallConnection(isCaller, configuration, {
      signal: send,
      connected: (isConnected) => this.change(isConnected ? "connected" : "reconnecting"),
      failed: () => this.finish("failed", { action: "end" }),
      remoteMedia: (state) => {
        this.others = state;
        this.emit("remote-media", state);
      },
      ended: () => this.finish("hung-up"),
    });
    const { connection } = this;
    const sendTrack: SendTrack = (source, track) => connection.setTrack(source, track);
    this.screen.attach(sendTrack);
    this.media.attach(sendTrack).catch((error) => {
      logger.error("Could not send the microphone or camera", error);
    });
  }

  /** @internal */
  receive(signal: CallSignal): void {
    this.connection?.receive(signal);
  }

  /** @internal */
  finish(reason: CallEndReason, tell?: CallSignal): void {
    if (this.current === "ended") return;
    this.current = "ended";
    this.reason = reason;
    this.connection?.close(tell !== undefined);
    this.media.stop();
    this.screen.end();
    // First, because a listener could throw
    this.handlers.ended(this, tell);
    this.emit("state", "ended");
  }
}
