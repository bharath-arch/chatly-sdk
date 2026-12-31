import { EventEmitter } from "events";
import type { GroupCallControl } from "../index.js";
import { CallPeople, MAX_PEOPLE_AT_ONCE } from "./callPeople.js";
import type { CallPerson } from "./callPeople.js";
import { base64ToBytes, bytesToBase64 } from "../crypto/utils.js";
import { SessionError, ValidationError } from "../utils/errors.js";
import { logger } from "../utils/logger.js";
import { NOTHING } from "./connection.js";
import type { MediaSource, MediaState, RemoteStreams } from "./connection.js";
import { GroupData } from "./groupData.js";
import { Breakouts } from "./breakouts.js";
import { Captions } from "./captions.js";
import { Polls } from "./polls.js";
import { Questions } from "./questions.js";
import { GroupKeys } from "./groupKeys.js";
import { isEmoji, parseGroupCallMessage } from "./groupMessages.js";
import type { GroupCallMessage } from "./groupMessages.js";
import type { LocalMedia, SendTrack } from "./localMedia.js";
import type {
  ConnectionQuality,
  MediaRoom,
  MediaServer,
  RemoteMedia,
  RoomAccess,
  RoomEndReason,
  VideoQuality,
  VideoSource,
} from "./mediaServer.js";
import { Recording } from "./recording.js";
import type { RecordingOptions } from "./recording.js";
import { ScreenShare } from "./screenShare.js";
import { plainName } from "./signals.js";
import type { CallSignal } from "./signals.js";

export type GroupCallState = "connecting" | "connected" | "reconnecting" | "ended";

/**
 * - `left`: the user left
 * - `replaced`: the user joined from another tab
 * - `removed`: a host put the user out, or they are not a member anymore
 * - `closed`: a host ended the call for everyone
 * - `failed`: the connection was lost and could not be restored
 */
export type GroupCallEndReason = "left" | RoomEndReason;

/** Someone else in a group call. The same object for as long as they are in it. */
export interface GroupCallParticipant {
  readonly userId: string;
  /** Not in the group: a host let them in. Show it, together with the name */
  readonly isGuest: boolean;
  /** Of guests, and what they call themselves. If the user is a guest, of everyone. */
  readonly name: string | undefined;
  /** What they send. The streams stay the same */
  readonly streams: RemoteStreams;
  /** What they have turned on. Said by the media server, which could be wrong */
  readonly media: Readonly<MediaState>;
  /** Whether their key arrived. Until then they are silent and black */
  readonly hasKey: boolean;
  /** Said by the media server, which hears how loud someone is, but not what they say */
  readonly isSpeaking: boolean;
  readonly connection: ConnectionQuality;
  readonly isHandRaised: boolean;
}

/** An emoji to show for a moment. */
export interface Reaction {
  /** Also the user themselves */
  userId: string;
  emoji: string;
}

/** Someone with a link who asks to come in. */
export interface WaitingGuest {
  userId: string;
  /** What they call themselves. It can be anything, also the name of someone else */
  name: string;
}

/** Something to show large, whoever speaks. */
export interface Pin {
  userId: string;
  source: VideoSource;
}

interface Participant extends GroupCallParticipant {
  media: MediaState;
  hasKey: boolean;
  isSpeaking: boolean;
  connection: ConnectionQuality;
  isHandRaised: boolean;
}

/** What a group call needs from the `CallManager`. */
export interface GroupCallHandlers {
  /** Who may be in the call and get the user's key */
  members(): Promise<string[]>;
  /** With `identityKey`, only to someone who has it */
  send(contactId: string, signal: CallSignal, identityKey?: string): Promise<void>;
  /** Whether someone encrypts with this identity */
  hasIdentity(contactId: string, identityKey: string): Promise<boolean>;
  /** Who someone is, for telling others */
  identityOf(contactId: string): Promise<string | undefined>;
  names(): Promise<Map<string, string>>;
  control(control: GroupCallControl): Promise<void>;
  /** Join a breakout room of `main`. `created` gets the call before it is connected */
  joinBreakout(main: GroupCall, roomId: string, created: (call: GroupCall) => void): Promise<GroupCall>;
  ended(call: GroupCall): void;
}

/** How often to look if everyone is still a member, and to send keys again that got lost */
const CHECK_INTERVAL = 30_000;
/** How often to say again what everyone must know, for those whom it did not reach */
const REPEAT_INTERVAL = 3_000;
/** And how many times, after something changed or someone came. Then every CHECK_INTERVAL */
const REPEATS = 5;
/** How many people can send keys before it is known that they are in the call */
const MAX_STRANGERS = 1000;
/** At least this long between two reactions of the user */
const REACTION_PAUSE = 250;
/** Of someone else, no more than this many are shown in 5 seconds */
const MAX_REACTIONS = 20;

/**
 * The call of a group, which the user is in.
 *
 * Events:
 * - `state` with the new `GroupCallState`; on `ended`, `endReason` is already set
 * - `participants` when someone comes or goes
 * - `participant` with a `GroupCallParticipant` whose media changed, whose key arrived,
 *   who started or stopped speaking, or whose connection changed
 * - `speaker` with the `GroupCallParticipant` who speaks now, or spoke last
 * - `hands` when someone raised or lowered their hand, see `raisedHands`
 * - `reaction` with a `Reaction`, also for the user's own
 * - `muted` with a `MediaSource`, when a host turned off something of the user. They can turn
 *   it on again
 * - `waiting` when `waitingGuests` changed
 * - `locked` with whether the call is locked now
 * - `recording` when someone started or stopped recording, see `recordedBy`
 * - `recording-allowed` with whether hosts allow it now
 * - `connection` with the user's own `ConnectionQuality`
 * - `pin` when `pinned` changed, also because they left or stopped
 * - `unreachable` with a user ID and an error, when someone cannot hear the user. With an
 *   `IdentityChangedError`, they can after `trustNewIdentity()`
 */
export class GroupCall extends EventEmitter {
  private current: GroupCallState = "connecting";
  private reason: GroupCallEndReason | undefined;
  private readonly people = new Map<string, Participant>();
  /** What the media server says. Can contain people who are not members */
  private readonly present = new Map<string, RemoteMedia | undefined>();
  /** Keys that arrived before their sender was seen, or was known to be a member */
  private readonly arrivedKeys = new Map<string, Array<{ index: number; key: string }>>();
  private readonly keys: GroupKeys;
  private readonly data: GroupData;
  /** By user ID, with the time. Also the user's own */
  private readonly hands = new Map<string, number>();
  private readonly reactions = new Map<string, number[]>();
  private room: MediaRoom | undefined;
  private readonly speaking = new Set<string>();
  private readonly qualities = new Map<string, VideoQuality>();
  private lastSpeaker: string | undefined;
  private pinnedNow: Pin | undefined;
  /** While the user is in a breakout room, nothing of this call is played, or sent */
  private isAway = false;
  private sendTrack: SendTrack | undefined;
  private clockDifference = 0;
  private readonly others: CallPeople;
  /** The group, as this device knows it. Empty for a guest */
  private members: ReadonlySet<string> = new Set();
  private waiting: WaitingGuest[] = [];
  private canHost = false;
  private locked = false;
  private isChecking = false;
  private mustCheckAgain = false;
  private timer: ReturnType<typeof setInterval> | undefined;
  /** Whether there is something that the others must know. A lowered hand can get lost too */
  private hasState = false;
  private hasRecorded = false;
  /** The user IDs of those who record, also the user */
  private readonly recorders = new Set<string>();
  private recording: Recording | undefined;
  private recordingForbidden = false;
  private repeats = 0;
  private repeating: ReturnType<typeof setInterval> | undefined;

  /** Shares the user's screen, once connected. */
  readonly screen = new ScreenShare();
  readonly polls: Polls;
  readonly questions: Questions;
  readonly captions: Captions;
  /** Of the main call. In a breakout room there are none */
  readonly breakouts: Breakouts;

  /** @internal */
  constructor(
    readonly groupId: string,
    private readonly userId: string,
    /** The user's own microphone and camera. Off until the app turns them on */
    readonly local: LocalMedia,
    private readonly handlers: GroupCallHandlers,
    /** If the user is a guest: who tells them who the others are */
    introducerId?: string,
    /** If this is a breakout room: the call that it belongs to, which knows who may take part */
    private readonly main?: GroupCall
  ) {
    super();
    this.others = main?.others ?? new CallPeople({
      userId,
      introducerId,
      ask: (contactId) => this.signal(contactId, { action: "group-who", groupId }),
    });
    this.polls = new Polls(userId, () => this.sendState());
    this.questions = new Questions(userId, () => this.sendState());
    this.captions = new Captions({ userId, local, isAway: () => this.isAway, tell: (message) => this.tell(message), sendState: () => this.sendState() });
    this.breakouts = new Breakouts({
      groupId,
      userId,
      isHost: () => this.canHost && !this.main,
      clockDifference: () => this.clockDifference,
      control: (control) => handlers.control(control),
      join: (roomId, created) => {
        if (this.main) throw new SessionError("This is a breakout room already");
        return handlers.joinBreakout(this, roomId, created);
      },
      away: (isAway) => this.setAway(isAway),
      sendState: () => this.sendState(),
    });
    this.keys = new GroupKeys({
      userId,
      send: (contactId, index, key) =>
        handlers.send(contactId, { action: "group-key", groupId, index, key: bytesToBase64(key) }, this.others.get(contactId)?.identityKey),
      use: async (id, index, key) => {
        await this.room?.setKey(id, index, key);
        this.data.setKey(id, index, key);
        this.sendState(); // Those who came do not know it yet
      },
      failed: (contactId, error) => {
        if (this.current !== "ended") this.emit("unreachable", contactId, error);
      },
    });
    this.data = new GroupData({
      groupId,
      userId,
      send: async (data) => this.room?.sendData(data),
      received: (contactId, content) => this.told(contactId, parseGroupCallMessage(content)),
    });
  }

  get state(): GroupCallState {
    return this.current;
  }

  get endReason(): GroupCallEndReason | undefined {
    return this.reason;
  }

  /** The others in the call. Only members of the group, whatever the media server says. */
  get participants(): GroupCallParticipant[] {
    return [...this.people.values()];
  }

  /** Who speaks now, or spoke last. Not the user. */
  get activeSpeaker(): GroupCallParticipant | undefined {
    return this.lastSpeaker === undefined ? undefined : this.people.get(this.lastSpeaker);
  }

  /** What the user pinned. Only for them; the others do not notice. */
  get pinned(): Readonly<Pin> | undefined {
    return this.pinnedNow;
  }

  /** Keep showing someone's camera or screen, in high quality. `undefined` unpins. */
  pin(pin: Pin | undefined): void {
    if (pin && !this.people.get(pin.userId)?.media[pin.source]) {
      throw new ValidationError("Only a camera or screen that is on can be pinned", { source: pin.source });
    }
    const before = this.pinnedNow;
    if (before?.userId === pin?.userId && before?.source === pin?.source) return;
    this.pinnedNow = pin && { userId: pin.userId, source: pin.source };
    for (const changed of [before, pin]) if (changed) this.applyQuality(changed.userId, changed.source);
    this.emit("pin", this.pinnedNow);
  }

  /**
   * Say how large the app shows someone's video, so that no more than needed is downloaded:
   * `high`, `low`, or `off` if it is not visible. What is pinned is always `high`. Default: `high`.
   */
  setQuality(userId: string, source: VideoSource, quality: VideoQuality): void {
    this.qualities.set(JSON.stringify([userId, source]), quality);
    this.applyQuality(userId, source);
  }

  private applyQuality(userId: string, source: VideoSource): void {
    if (this.isAway) return this.room?.setQuality(userId, source, "off");
    const isPinned = this.pinnedNow?.userId === userId && this.pinnedNow.source === source;
    const quality = this.qualities.get(JSON.stringify([userId, source])) ?? "high";
    this.room?.setQuality(userId, source, isPinned ? "high" : quality);
  }

  /** What is pinned can end by itself. */
  private checkPin(): void {
    if (this.pinnedNow && !this.people.get(this.pinnedNow.userId)?.media[this.pinnedNow.source]) this.pin(undefined);
  }

  /** Whether the user may use `mute()`, `remove()`, `lock()` and `endForEveryone()`. */
  get isHost(): boolean {
    return this.canHost;
  }

  /** While a call is locked, only hosts can join. */
  get isLocked(): boolean {
    return this.locked;
  }

  /**
   * Turn off someone's microphone, camera or screen, as a host. They can turn it on again;
   * nobody can do that for them. Like the other controls, this is done by the server, and
   * rejects if the user is not a host.
   */
  mute(userId: string, source: "microphone" | "camera" | "screen" = "microphone"): Promise<void> {
    return this.handlers.control({ type: "mute", userId, source });
  }

  /** Mute everyone who is not a host. */
  muteEveryone(): Promise<void> {
    return this.handlers.control({ type: "mute", source: "microphone" });
  }

  /** Put someone out. They cannot come back until the call is over. */
  async remove(userId: string): Promise<void> {
    await this.handlers.control({ type: "remove", userId });
    if (!this.others.get(userId)?.isGuest) return;
    // Then no device gives them a key anymore, whatever the servers do
    this.others.remove([userId]);
    this.introduce([...this.people.keys()].filter((id) => id !== userId), [], [userId]);
    this.check();
  }

  /** Whether the user joined with a link, and is not in the group. */
  get isGuest(): boolean {
    return this.others.isGuest;
  }

  /** Those who ask to come in, the first one first. Empty if the user is not a host. */
  get waitingGuests(): readonly WaitingGuest[] {
    return this.waiting;
  }

  /** Let someone in who is waiting, as a host. */
  async admit(userId: string): Promise<void> {
    const guest = this.waiting.find((one) => one.userId === userId);
    if (!guest) throw new ValidationError("This user is not waiting");
    // Chosen here, and told to everyone, so that the server cannot replace the guest later
    const identityKey = await this.handlers.identityOf(userId);
    if (identityKey === undefined) throw new ValidationError("This guest published no encryption keys");
    await this.handlers.control({ type: "admit", userId });
    const person: CallPerson = { userId, name: guest.name, isGuest: true, identityKey };
    this.others.add([person], this.members);
    this.introduce([...this.people.keys()], [person]);
    this.check();
  }

  /** Do not let someone in. They cannot ask again until the call is over. */
  refuse(userId: string): Promise<void> {
    return this.handlers.control({ type: "refuse", userId });
  }

  /** Let nobody else in, except hosts. Or open the call again, with `false`. */
  lock(isLocked = true): Promise<void> {
    return this.handlers.control({ type: "lock", isLocked });
  }

  /** Whether everyone may record, or only hosts. Recordings of others that run are stopped. */
  allowRecording(isAllowed: boolean): Promise<void> {
    return this.handlers.control({ type: "recording", isAllowed });
  }

  /** Whether `startRecording()` works for the user. Hosts always can. */
  get mayRecord(): boolean {
    return this.canHost || !(this.main ?? this).recordingForbidden;
  }

  /**
   * The user IDs of those who record the call, also the user. **Show it to the user** as long as
   * it is not empty. Someone with other software can record without being listed here.
   */
  get recordedBy(): string[] {
    return [...this.recorders];
  }

  /**
   * Record the call on this device: everyone's sound, cameras and a shared screen, as one video.
   * The others are told before it starts. Call it after a click, or the browser refuses.
   */
  async startRecording(options: RecordingOptions): Promise<Recording> {
    if (!this.room || this.isOver()) throw new SessionError("Only a call that is connected can be recorded");
    if (this.isAway) throw new SessionError("The user is in a breakout room");
    if (!this.mayRecord) throw new SessionError("A host does not allow recording this call");
    if (this.recording) throw new SessionError("This call is already recorded");
    const recording = new Recording(this, this.userId, options);
    this.recording = recording;
    void recording.finished.then(() => {
      this.recording = undefined;
      this.setRecording(false);
    });
    try {
      this.setRecording(true);
      // Not only on its way: nothing is recorded if it cannot be sent
      await this.data.send({ type: "recording", isOn: true });
      await recording.start();
    } catch (error) {
      recording.finish("failed", error as Error);
      throw error;
    }
    if (!recording.isRunning) throw new SessionError("The recording was stopped before it started");
    return recording;
  }

  private setRecording(isOn: boolean): void {
    if (this.isOver() || this.recorders.has(this.userId) === isOn) return;
    if (isOn) this.recorders.add(this.userId);
    else this.recorders.delete(this.userId);
    this.hasRecorded = true;
    this.emit("recording");
    this.sendState();
  }

  endForEveryone(): Promise<void> {
    return this.handlers.control({ type: "end" });
  }

  private async mutedByHost(source: MediaSource): Promise<void> {
    // Also here, so that the app shows it, and the light of the camera goes out
    if (source === "microphone") await this.local.mute();
    else if (source === "camera") await this.local.turnOffCamera();
    else await this.screen.stop();
    if (!this.isOver() && source !== "screenAudio") this.emit("muted", source);
  }

  private noted(note: string): void {
    let isLocked = false;
    let isForbidden = false;
    let waiting: unknown;
    let breakouts: unknown;
    try {
      const parsed = JSON.parse(note) as { isLocked?: unknown; waiting?: unknown; isRecordingForbidden?: unknown; breakouts?: unknown } | null;
      isLocked = parsed?.isLocked === true;
      isForbidden = parsed?.isRecordingForbidden === true;
      waiting = parsed?.waiting;
      breakouts = parsed?.breakouts;
    } catch {
      // Nothing that this version knows
    }
    if (this.main) return; // Everything is saved with the main call
    this.breakouts.noted(breakouts);
    if (this.canHost) this.guestsWait(waiting);
    if (isForbidden !== this.recordingForbidden) {
      this.recordingForbidden = isForbidden;
      for (const call of [this, this.breakouts.current]) if (call && !call.mayRecord) call.recording?.finish("forbidden");
      this.emit("recording-allowed", !isForbidden);
    }
    if (isLocked === this.locked) return;
    this.locked = isLocked;
    this.emit("locked", isLocked);
  }

  private guestsWait(value: unknown): void {
    const waiting = (Array.isArray(value) ? (value as unknown[]) : [])
      .filter((one): one is WaitingGuest => {
        const { userId, name } = (one ?? {}) as Partial<Record<string, unknown>>;
        return typeof userId === "string" && typeof name === "string";
      })
      .map(({ userId, name }) => ({ userId, name: plainName(name) }));
    if (JSON.stringify(waiting) === JSON.stringify(this.waiting)) return;
    this.waiting = waiting;
    this.emit("waiting");
  }

  /** Tell others who takes part, and who does not anymore. */
  private introduce(contactIds: string[], people: CallPerson[], removed: string[] = []): void {
    const { groupId } = this;
    for (const contactId of contactIds) {
      for (let i = 0; i < Math.max(people.length, 1); i += MAX_PEOPLE_AT_ONCE) {
        const some = people.slice(i, i + MAX_PEOPLE_AT_ONCE);
        this.signal(contactId, { action: "group-people", groupId, people: some, removed: i === 0 ? removed : [] });
      }
    }
  }

  private signal(contactId: string, signal: CallSignal): void {
    // If it gets lost, they ask
    this.handlers.send(contactId, signal, this.others.get(contactId)?.identityKey).catch(() => {});
  }

  /** Someone asks who the others are. */
  private async answer(contactId: string): Promise<void> {
    const guest = this.others.get(contactId);
    if (this.isGuest || (!guest && !this.members.has(contactId)) || !this.others.mayAnswer(contactId)) return;
    const people = this.others.guests.filter(({ userId }) => userId !== contactId);
    if (guest) {
      if (!(await this.handlers.hasIdentity(contactId, guest.identityKey))) return;
      const names = await this.handlers.names();
      for (const userId of [this.userId, ...this.people.keys()].filter((id) => this.members.has(id))) {
        const identityKey = await this.handlers.identityOf(userId);
        if (identityKey) people.push({ userId, name: (names.get(userId) ?? "").slice(0, 200), isGuest: false, identityKey });
      }
    }
    if (people.length > 0 && !this.isOver()) this.introduce([contactId], people);
  }

  /** The user IDs of those who want to say something, the first one first. Also the user. */
  get raisedHands(): string[] {
    return [...this.hands].sort(([, a], [, b]) => a - b).map(([id]) => id);
  }

  raiseHand(): void {
    if (this.isOver() || this.hands.has(this.userId)) return;
    this.hands.set(this.userId, Date.now());
    this.hasState = true;
    this.emit("hands");
    this.sendState();
  }

  lowerHand(): void {
    if (!this.hands.delete(this.userId)) return;
    this.emit("hands");
    this.sendState();
  }

  /** Show an emoji to everyone for a moment. Returns false if it came too soon after another. */
  react(emoji: string): boolean {
    if (!isEmoji(emoji)) throw new ValidationError("A reaction must be one emoji");
    const now = Date.now();
    if (this.isOver() || now - (this.reactions.get(this.userId)?.at(-1) ?? -Infinity) < REACTION_PAUSE) return false;
    this.reactions.set(this.userId, [now]);
    this.tell({ type: "reaction", emoji });
    this.emit("reaction", { userId: this.userId, emoji } satisfies Reaction);
    return true;
  }

  private tell(message: GroupCallMessage): void {
    this.data.send(message).catch((error) => logger.warn("Could not tell the others in a group call something", error));
  }

  /**
   * What everyone must know, also those who come later. Repeated, because the media server
   * loses messages to people who are still connecting, and does not say so.
   */
  private sendState(): void {
    this.repeats = REPEATS;
    this.tellState();
  }

  private tellState(): void {
    if (this.isOver()) return;
    for (const message of this.breakouts.messages()) this.tell(message);
    if (this.hasState) this.tell({ type: "hand", raisedAt: this.hands.get(this.userId) ?? null });
    if (this.hasRecorded) this.tell({ type: "recording", isOn: this.recorders.has(this.userId) });
    for (const message of [...this.polls.messages(), ...this.questions.messages(), ...this.captions.messages()]) this.tell(message);
  }

  private told(contactId: string, message: GroupCallMessage | undefined): void {
    const person = this.people.get(contactId);
    if (!message || !person) return;
    switch (message.type) {
      case "hand": {
        const { raisedAt } = message;
        if (person.isHandRaised === (raisedAt !== null)) return;
        person.isHandRaised = raisedAt !== null;
        // Nobody can have raised it later than now, whatever their clock says
        if (raisedAt === null) this.hands.delete(contactId);
        else this.hands.set(contactId, Math.min(raisedAt, Date.now()));
        this.emit("participant", person);
        this.emit("hands");
        return;
      }
      case "recording":
        if (this.recorders.has(contactId) === message.isOn) return;
        if (message.isOn) this.recorders.add(contactId);
        else this.recorders.delete(contactId);
        this.emit("recording");
        return;
      case "reaction": {
        const now = Date.now();
        const recent = (this.reactions.get(contactId) ?? []).filter((at) => now - at < 5_000);
        if (recent.length >= MAX_REACTIONS) return;
        this.reactions.set(contactId, [...recent, now]);
        this.emit("reaction", { userId: contactId, emoji: message.emoji } satisfies Reaction);
        return;
      }
      case "poll":
      case "votes":
        return this.polls.told(contactId, message);
      case "announcement":
        return this.breakouts.told(contactId, message);
      case "caption":
      case "captions-wanted":
        return this.captions.told(contactId, message);
      case "question":
      case "marks":
        return this.questions.told(contactId, message);
    }
  }

  leave(): void {
    this.finish("left");
  }

  /** The user goes to a breakout room, or comes back. */
  private async setAway(isAway: boolean): Promise<void> {
    if (this.isAway === isAway || !this.room || !this.sendTrack) return;
    this.isAway = isAway;
    for (const [id, media] of this.present) {
      const person = this.people.get(id);
      if (person && media) this.show(person, media);
      for (const source of ["camera", "screen"] as const) this.applyQuality(id, source);
    }
    if (!isAway) {
      this.screen.attach(this.sendTrack);
      return this.local.attach(this.sendTrack);
    }
    // Otherwise what the user says in the room would be in the main call too
    this.captions.stop();
    this.recording?.finish("stopped");
    await Promise.all([this.local.detach(this.sendTrack), this.screen.detach()]);
  }

  /**
   * Who may be in a breakout room of this call. Guests are known to `others`.
   *
   * @internal
   */
  get membersNow(): string[] {
    return [...this.members];
  }

  /**
   * Tell a member that there is a call.
   *
   * @internal
   */
  announce(memberId: string): void {
    // They can still find out by asking
    this.handlers.send(memberId, { action: "group-call", groupId: this.groupId }).catch(() => {});
  }

  /** @internal */
  async start(server: MediaServer, access: RoomAccess & { isHost?: boolean; serverTime?: number }, configuration: RTCConfiguration): Promise<void> {
    const { iceServers = [], iceTransportPolicy } = configuration;
    this.canHost = access.isHost ?? false;
    if (access.serverTime !== undefined) this.clockDifference = Date.now() - access.serverTime;
    const room = await server.join({
      url: access.url,
      token: access.token,
      userId: this.userId,
      iceServers,
      relayOnly: iceTransportPolicy === "relay",
      handlers: {
        joined: (id) => {
          this.present.set(id, this.present.get(id));
          this.keys.arrived(id);
          this.check();
        },
        left: (id) => {
          this.present.delete(id);
          this.arrivedKeys.delete(id);
          this.check();
        },
        media: (id, media) => {
          this.present.set(id, media);
          const person = this.people.get(id);
          if (person) this.show(person, media);
        },
        muted: (source) => {
          this.mutedByHost(source).catch((error) => logger.error("Could not turn off what a host muted", error));
        },
        note: (note) => this.noted(note),
        data: (id, data) => this.data.receive(id, data),
        speaking: (ids) => this.speakersChanged(ids),
        connection: (id, quality) => {
          if (id === this.userId) return void this.emit("connection", quality);
          const person = this.people.get(id);
          if (!person || person.connection === quality) return;
          person.connection = quality;
          this.emit("participant", person);
        },
        connected: (isConnected) => this.change(isConnected ? "connected" : "reconnecting"),
        ended: (reason) => this.finish(reason),
      },
    });
    this.room = room;
    if (this.isOver()) return room.leave(); // While it was connecting
    for (const place of this.qualities.keys()) this.applyQuality(...(JSON.parse(place) as [string, VideoSource]));
    // In this order: nothing is sent before there is a key
    await this.keys.start();
    if (this.isOver()) return;
    const send: SendTrack = (source, track) => room.setTrack(source, track);
    this.sendTrack = send;
    this.screen.attach(send);
    this.local.attach(send).catch((error) => logger.error("Could not send the microphone or camera", error));
    this.timer = setInterval(() => {
      this.check();
      // Also for those whom it did not reach for a long time: they must know who records
      if (this.present.size > 0) this.tellState();
    }, CHECK_INTERVAL);
    this.repeating = setInterval(() => {
      if (this.repeats === 0 || this.present.size === 0) return;
      this.repeats--;
      this.tellState();
    }, REPEAT_INTERVAL);
    this.check();
  }

  /** @internal */
  receive(contactId: string, signal: CallSignal): void {
    if (contactId === this.userId || this.current === "ended") return;
    if (signal.action === "group-who") {
      this.answer(contactId).catch((error) => logger.warn("Could not say who is in a group call", error));
      return;
    }
    if (signal.action === "group-people") {
      void this.introduced(contactId, signal.people, signal.removed);
      return;
    }
    if (signal.action !== "group-key") return;
    const { index, key } = signal;
    const waiting = this.arrivedKeys.get(contactId) ?? [];
    if (waiting.length === 0 && this.arrivedKeys.size >= MAX_STRANGERS) return;
    // One per slot, so that nobody can fill the memory
    this.arrivedKeys.set(contactId, [...waiting.filter((one) => one.index !== index), { index, key }]);
    const person = this.people.get(contactId);
    if (person) this.useKeys(person);
  }

  private async introduced(contactId: string, people: CallPerson[], removed: string[]): Promise<void> {
    if (!this.others.isTrusted(contactId, this.members)) return;
    const known = this.others.get(contactId);
    if (known && !(await this.handlers.hasIdentity(contactId, known.identityKey).catch(() => false))) return;
    const wasRemoved = this.others.remove(removed);
    if (this.others.add(people, this.members) || wasRemoved) this.check();
  }

  /**
   * Compare who is there with who may be. Also called when the group changed.
   *
   * @internal
   */
  check(): void {
    if (this.isChecking) {
      this.mustCheckAgain = true;
      return;
    }
    this.isChecking = true;
    void (async () => {
      do {
        this.mustCheckAgain = false;
        try {
          await this.checkMembers();
        } catch (error) {
          // Those who are there stay. Tried again at the latest after CHECK_INTERVAL
          logger.warn("Could not check the members of a group call", error);
        }
      } while (this.mustCheckAgain && this.current !== "ended");
      this.isChecking = false;
    })();
  }

  private async checkMembers(): Promise<void> {
    if (!this.room || this.isOver()) return;
    const before = this.members;
    const members = new Set(await this.handlers.members());
    if (this.isOver()) return;
    this.members = members;
    const present = [...this.present.keys()].filter((id) => id !== this.userId);
    const allowed = present.filter((id) => members.has(id) || this.others.get(id));
    const isMember = (id: string) => (this.isGuest ? this.others.get(id)?.isGuest === false : members.has(id));
    // In a breakout room, the main call does this
    if (!this.main) this.others.resolve(present.filter((id) => !allowed.includes(id)), allowed.filter(isMember));
    // Guests do not know the group, so tell them who is not in it anymore
    const gone = [...this.people.keys()].filter((id) => before.has(id) && !members.has(id));
    if (gone.length > 0 && !this.main) this.introduce(this.others.guests.map(({ userId }) => userId), [], gone);
    let hasChanged = false;
    for (const id of [...this.people.keys()]) {
      if (allowed.includes(id)) continue;
      this.people.delete(id);
      this.reactions.delete(id);
      this.data.forget(id);
      this.captions.forget(id);
      if (this.hands.delete(id)) this.emit("hands");
      if (this.recorders.delete(id)) this.emit("recording");
      hasChanged = true;
    }
    for (const id of allowed) {
      if (this.people.has(id)) continue;
      const streams = { microphone: new MediaStream(), camera: new MediaStream(), screen: new MediaStream() };
      const { isGuest = false, name } = this.others.get(id) ?? {};
      const person: Participant = { userId: id, isGuest, name, streams, media: { ...NOTHING }, hasKey: false, isSpeaking: this.speaking.has(id), connection: "good", isHandRaised: false };
      this.people.set(id, person);
      const media = this.present.get(id);
      if (media) this.show(person, media, false);
      this.useKeys(person);
      hasChanged = true;
    }
    // Not awaited: it can take seconds, and handles changes in the meantime itself
    this.keys.update(allowed).catch((error) => logger.error("Could not change the key of a group call", error));
    this.breakouts.current?.check(); // Someone could have been removed, or got known
    if (!hasChanged) return;
    this.emit("participants");
    this.checkPin();
  }

  private useKeys(person: Participant): void {
    const keys = this.arrivedKeys.get(person.userId) ?? [];
    this.arrivedKeys.delete(person.userId);
    const identityKey = this.others.get(person.userId)?.identityKey;
    if (identityKey === undefined || keys.length === 0) return this.setKeys(person, keys);
    // Someone whom others introduced. The server could have connected this device with another person
    this.handlers.hasIdentity(person.userId, identityKey).then(
      (isGenuine) => {
        if (isGenuine) this.setKeys(person, keys);
        else logger.warn("Ignored a key of someone who is not the person that was let into the call");
      },
      (error) => logger.error("Could not check who sent a key of a group call", error)
    );
  }

  private setKeys(person: Participant, keys: Array<{ index: number; key: string }>): void {
    for (const { index, key } of keys) {
      const bytes = base64ToBytes(key);
      this.room?.setKey(person.userId, index, bytes).then(
        () => {
          this.data.setKey(person.userId, index, bytes);
          if (person.hasKey || this.people.get(person.userId) !== person) return;
          person.hasKey = true;
          this.emit("participant", person);
        },
        (error) => logger.error("Could not use a key of a group call", error)
      );
    }
  }

  private show(person: Participant, { state, tracks: all }: RemoteMedia, tell = true): void {
    person.media = { ...state };
    const tracks: RemoteMedia["tracks"] = this.isAway ? {} : all;
    const { microphone, camera, screen } = person.streams;
    setTracks(microphone, [tracks.microphone]);
    setTracks(camera, [tracks.camera]);
    setTracks(screen, [tracks.screen, tracks.screenAudio]);
    if (!tell) return;
    this.emit("participant", person);
    this.checkPin();
  }

  private speakersChanged(ids: string[]): void {
    this.speaking.clear();
    for (const id of ids) this.speaking.add(id);
    for (const person of this.people.values()) {
      const isSpeaking = this.speaking.has(person.userId);
      if (person.isSpeaking === isSpeaking) continue;
      person.isSpeaking = isSpeaking;
      this.emit("participant", person);
    }
    // The loudest, unless the last one still speaks, so that the picture does not jump
    const { activeSpeaker } = this;
    if (activeSpeaker?.isSpeaking) return;
    const next = ids.find((id) => this.people.has(id));
    if (next === undefined || next === this.lastSpeaker) return;
    this.lastSpeaker = next;
    this.emit("speaker", this.activeSpeaker);
  }

  /** A method, because TypeScript does not expect the state to change while waiting */
  private isOver(): boolean {
    return this.current === "ended";
  }

  private change(state: Exclude<GroupCallState, "ended">): void {
    if (this.isOver() || this.current === state) return;
    this.current = state;
    this.emit("state", state);
  }

  /** @internal */
  finish(reason: GroupCallEndReason): void {
    if (this.isOver()) return;
    this.current = "ended";
    this.reason = reason;
    this.recording?.finish("call-ended"); // First, while there is something to record
    clearInterval(this.timer);
    clearInterval(this.repeating);
    this.keys.stop();
    if (!this.main) this.others.stop();
    this.breakouts.end();
    this.captions.end();
    // From a breakout room, the devices go back to the main call
    if (!this.main) this.local.stop();
    else if (this.sendTrack) void this.local.detach(this.sendTrack).catch(() => {});
    this.screen.end();
    this.people.clear();
    this.present.clear();
    this.arrivedKeys.clear();
    this.room?.leave().catch((error) => logger.warn("Could not leave a room properly", error));
    this.handlers.ended(this);
    this.emit("state", "ended");
  }
}

function setTracks(stream: MediaStream, tracks: Array<MediaStreamTrack | undefined>): void {
  const wanted = tracks.filter((track) => track !== undefined);
  for (const track of stream.getTracks()) if (!wanted.includes(track)) stream.removeTrack(track);
  for (const track of wanted) if (!stream.getTracks().includes(track)) stream.addTrack(track);
}
