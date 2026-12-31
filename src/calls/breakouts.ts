import { EventEmitter } from "events";
import type { GroupCallControl } from "../index.js";
import { SessionError, ValidationError } from "../utils/errors.js";
import { logger } from "../utils/logger.js";
import type { GroupCall } from "./groupCall.js";
import { isShortText, newItemId } from "./groupMessages.js";
import type { GroupCallMessage } from "./groupMessages.js";

export interface BreakoutRoom {
  id: string;
  name: string;
  /** Who belongs there. They may not have gone there yet */
  userIds: string[];
}

/** What a host says to everyone, in all rooms. */
export interface Announcement {
  /** Who sent it. Show their name: devices do not know who the other hosts are */
  userId: string;
  text: string;
}

export const MAX_ANNOUNCEMENT_LENGTH = 1000;
/** Said again for this long, for those who are just connecting */
const ANNOUNCED_FOR = 15_000;
/** Browsers do not wait at all if a timer is too long */
const MAX_TIMER = 3600_000;
/** Of others, to know which ones were shown */
const MAX_ANNOUNCEMENTS = 100;

interface BreakoutsOptions {
  /** Of the main call */
  groupId: string;
  userId: string;
  isHost(): boolean;
  /** How much the clock of this device is ahead of the server's, in ms */
  clockDifference(): number;
  control(control: GroupCallControl): Promise<void>;
  /** Join the call of a room. `created` gets it before it is connected */
  join(roomId: string, created: (call: GroupCall) => void): Promise<GroupCall>;
  /** The user goes to a room, or comes back */
  away(isAway: boolean): Promise<void>;
  sendState(): void;
}

/**
 * Splits a group call into rooms. Everyone stays in the main call while they are in a room, but
 * hears and sends nothing there, so that they get messages of the hosts and can come back at once.
 *
 * Events:
 * - `changed` when rooms were opened, closed, or someone was moved, and when the user came back
 * - `announcement` with an `Announcement`, also for the user's own
 */
export class Breakouts extends EventEmitter {
  private list: BreakoutRoom[] = [];
  private endsAtServer: number | undefined;
  private currentCall: GroupCall | undefined;
  private timer: ReturnType<typeof setTimeout> | undefined;
  private isEntering = false;
  private work: Promise<unknown> = Promise.resolve();
  private isEnded = false;
  private own: { id: string; text: string; until: number } | undefined;
  private readonly shown = new Set<string>();

  /** @internal */
  constructor(private readonly options: BreakoutsOptions) {
    super();
  }

  /** Empty if the call is not split. */
  get rooms(): readonly BreakoutRoom[] {
    return this.list;
  }

  /** When everyone goes back, by the clock of this device. `undefined` if it is not decided. */
  get endsAt(): number | undefined {
    return this.endsAtServer === undefined ? undefined : this.endsAtServer + this.options.clockDifference();
  }

  /** Where the user belongs. */
  get ownRoom(): BreakoutRoom | undefined {
    return this.list.find(({ userIds }) => userIds.includes(this.options.userId));
  }

  /**
   * The call of the room where the user is, or is going. It is a `GroupCall` with keys, hands,
   * polls and so on of its own, and with the same `local`. `undefined` in the main call.
   */
  get current(): GroupCall | undefined {
    return this.currentCall;
  }

  /** Split the call, as a host. Not everyone needs a room. People do not go there by themselves. */
  open(rooms: Array<{ name: string; userIds: string[] }>): Promise<void> {
    return this.options.control({ type: "open-breakouts", rooms });
  }

  /** Put someone into another room, or into none, as a host. */
  move(userId: string, roomId: string | undefined): Promise<void> {
    return this.options.control({ type: "move", userId, roomId: roomId ?? null });
  }

  /** Bring everyone back after some seconds, as a host. Call it again to change the time. */
  close(seconds = 60): Promise<void> {
    if (!(seconds >= 0 && seconds <= 3600)) throw new ValidationError("Between 0 and 3600 seconds");
    return this.options.control({ type: "close-breakouts", delay: Math.round(seconds * 1000) });
  }

  /** Say something to everyone in all rooms, as a host. End-to-end encrypted. */
  announce(text: string): void {
    if (!this.options.isHost()) throw new SessionError("Only a host can do this");
    if (!isShortText(text, MAX_ANNOUNCEMENT_LENGTH)) {
      throw new ValidationError(`An announcement has 1 to ${MAX_ANNOUNCEMENT_LENGTH} characters`);
    }
    this.own = { id: newItemId(), text, until: Date.now() + ANNOUNCED_FOR };
    this.emit("announcement", { userId: this.options.userId, text } satisfies Announcement);
    this.options.sendState();
  }

  /**
   * Go to a room, by default the user's own. Hosts can go to every room. The microphone and
   * camera go with the user. Their recording, captions and shared screen in the main call end.
   */
  enter(roomId?: string): Promise<GroupCall> {
    // One after the other: rooms can change while the user is on their way
    const result = this.work.then(() => this.go(roomId ?? this.ownRoom?.id));
    this.work = result.catch(() => {});
    return result;
  }

  private async go(roomId: string | undefined): Promise<GroupCall> {
    if (this.isEnded) throw new SessionError("The call ended");
    if (roomId === undefined || !this.mayBeIn(roomId)) throw new ValidationError("This is not the user's room");
    if (this.currentCall?.groupId === roomId) return this.currentCall;
    this.isEntering = true;
    try {
      this.currentCall?.finish("left");
      this.currentCall = undefined;
      // First, so that nobody in the main call hears what is said in the room
      await this.options.away(true);
      const call = await this.options.join(roomId, (created) => {
        this.currentCall = created;
        created.on("state", (state) => {
          if (state === "ended" && this.currentCall === created && !this.isEntering) this.comeBack();
        });
      });
      // Things could have changed in the meantime
      if (this.isEnded || !this.mayBeIn(roomId)) call.finish("closed");
      if (call.state === "ended") throw new SessionError("The room was closed", { reason: call.endReason });
      return call;
    } catch (error) {
      this.currentCall?.finish("failed");
      this.comeBack();
      throw error;
    } finally {
      this.isEntering = false;
    }
  }

  /** Go back to the main call. Does nothing if the user is there. */
  leave(): void {
    this.currentCall?.finish("left");
  }

  private comeBack(): void {
    this.currentCall = undefined;
    if (this.isEnded) return;
    this.options.away(false).catch((error) => logger.error("Could not come back to a group call", error));
    this.emit("changed");
  }

  private mayBeIn(roomId: string): boolean {
    const { endsAt } = this;
    if (endsAt !== undefined && endsAt <= Date.now()) return false;
    return this.options.isHost() ? this.list.some(({ id }) => id === roomId) : this.ownRoom?.id === roomId;
  }

  /** @internal What the server saved with the main call. */
  noted(value: unknown): void {
    const { rooms, endsAt } = (value ?? {}) as Partial<Record<string, unknown>>;
    const isRoom = (room: unknown): room is BreakoutRoom => {
      const { id, name, userIds } = (room ?? {}) as Partial<Record<string, unknown>>;
      return typeof id === "string" && typeof name === "string" && Array.isArray(userIds) && userIds.every((one) => typeof one === "string");
    };
    // Keys are sent with the ID of the room, so it must not be the one of anything else
    const ids = new Set([this.options.groupId]);
    const isNew = ({ id }: BreakoutRoom) => !ids.has(id) && ids.add(id);
    const list = (Array.isArray(rooms) ? (rooms as unknown[]) : []).filter(isRoom).filter(isNew).map(({ id, name, userIds }) => ({ id, name, userIds }));
    const end = typeof endsAt === "number" && Number.isFinite(endsAt) ? endsAt : undefined;
    if (JSON.stringify([list, end]) === JSON.stringify([this.list, this.endsAtServer])) return;
    [this.list, this.endsAtServer] = [list, end];
    this.check();
    this.emit("changed");
  }

  /** The user goes back when the time is over, or when they do not belong there anymore. */
  private check(): void {
    clearTimeout(this.timer);
    if (this.currentCall && !this.isEntering && !this.mayBeIn(this.currentCall.groupId)) this.currentCall.finish("closed");
    const { endsAt } = this;
    if (endsAt === undefined || this.isEnded || endsAt <= Date.now()) return;
    this.timer = setTimeout(() => this.check(), Math.min(endsAt - Date.now(), MAX_TIMER));
  }

  /** @internal */
  messages(): GroupCallMessage[] {
    if (!this.own || this.own.until < Date.now()) return [];
    return [{ type: "announcement", id: this.own.id, text: this.own.text }];
  }

  /** @internal */
  told(contactId: string, { id, text }: Extract<GroupCallMessage, { type: "announcement" }>): void {
    const key = `${contactId}/${id}`;
    if (this.shown.has(key)) return;
    this.shown.add(key);
    if (this.shown.size > MAX_ANNOUNCEMENTS) this.shown.delete(this.shown.values().next().value!);
    this.emit("announcement", { userId: contactId, text } satisfies Announcement);
  }

  /** @internal */
  end(): void {
    this.isEnded = true;
    clearTimeout(this.timer);
    this.currentCall?.finish("closed");
  }
}
