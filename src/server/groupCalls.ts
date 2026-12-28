import { RequestRefused } from "./keys.js";
import { Buckets, TokenBucket } from "./limits.js";

/** What a client needs to join a room of a media server. */
export interface RoomAccess {
  url: string;
  token: string;
}

/** The rooms of a media server. `LiveKitRooms` is one. */
export interface CallRooms {
  /** Lets one user into one room, for a short time. */
  createAccess(room: string, userId: string): RoomAccess | Promise<RoomAccess>;
  /** The user IDs of those in a room. Empty if there is no such room. */
  participants(room: string): Promise<string[]>;
  /** Put someone out of a room. Does nothing if they are not in it. */
  remove(room: string, userId: string): Promise<void>;
  /** Stop what someone sends. They can turn it on again themselves, and nobody else can. */
  mute(room: string, userId: string, source: CallSource): Promise<void>;
  /** Close a room, with everyone in it. */
  close(room: string): Promise<void>;
  /** What `setNote()` saved. `undefined` if there is no such room, or nothing was saved */
  note(room: string): Promise<string | undefined>;
  /** Save a short text with a room, until it closes. Everyone in the room can read it. */
  setNote(room: string, note: string): Promise<void>;
}

/** What someone can send in a call. */
export type CallSource = "microphone" | "camera" | "screen";

/** What a host can do. */
export type GroupCallControl =
  /** Without `userId`: everyone who is not a host */
  | { type: "mute"; userId?: string; source: CallSource }
  /** Until the call is over, they cannot come back */
  | { type: "remove"; userId: string }
  /** While it is locked, only hosts can join */
  | { type: "lock"; isLocked: boolean }
  /** For everyone */
  | { type: "end" };

export function parseGroupCallControl(value: unknown, isId: (id: unknown) => id is string): GroupCallControl | undefined {
  if (typeof value !== "object" || value === null) return undefined;
  const { type, userId, source, isLocked } = value as Record<string, unknown>;
  switch (type) {
    case "mute":
      if (source !== "microphone" && source !== "camera" && source !== "screen") return undefined;
      if (userId === undefined) return { type, source };
      return isId(userId) ? { type, userId, source } : undefined;
    case "remove":
      return isId(userId) ? { type, userId } : undefined;
    case "lock":
      return typeof isLocked === "boolean" ? { type, isLocked } : undefined;
    case "end":
      return { type };
    default:
      return undefined;
  }
}

/** Kept with the room, so that all servers of a cluster know it, and it ends with the call. */
interface Note {
  isLocked: boolean;
  /** Those whom a host removed */
  removed: string[];
}

function parseNote(text: string | undefined): Note {
  try {
    const { isLocked, removed } = JSON.parse(text ?? "{}") as Partial<Note>;
    return { isLocked: isLocked === true, removed: Array.isArray(removed) ? removed : [] };
  } catch {
    return { isLocked: false, removed: [] };
  }
}

export type GroupCallRequest =
  | { action: "join-group-call"; groupId: string }
  | { action: "get-group-call"; groupId: string }
  /** For hosts only */
  | { action: "control-group-call"; groupId: string; control: GroupCallControl };

const REQUESTS_PER_SECOND = 0.5;
const REQUEST_BURST = 30;
/** Someone who just got a token is not in the room yet */
const EMPTY_FOR = 2 * 60_000;

const roomOf = (groupId: string) => `chatly:${groupId}`;

/** Lets the members of a group into its call, and nobody else. */
export class GroupCallService {
  private readonly requests = new Buckets<[TokenBucket]>(() => [
    new TokenBucket(REQUESTS_PER_SECOND, REQUEST_BURST),
  ]);
  /** Groups that may have a call, and until when to keep looking if nobody is in it */
  private readonly active = new Map<string, number>();
  private checking: Promise<void> | undefined;
  private readonly noting = new Map<string, Promise<void>>();

  constructor(
    private readonly rooms: CallRooms,
    private readonly getGroupMembers: (groupId: string) => Promise<string[] | undefined>,
    private readonly report: (error: unknown) => void,
    private readonly isHost: (groupId: string, userId: string) => boolean | Promise<boolean>
  ) {}

  async handle(userId: string, request: GroupCallRequest): Promise<unknown> {
    const { action, groupId } = request;
    const [bucket] = this.requests.get(userId);
    const retryAfter = bucket.wait(1);
    if (retryAfter > 0) throw new RequestRefused("rate-limited", "Too many requests about calls", retryAfter);
    bucket.take(1);
    const members = await this.getGroupMembers(groupId);
    // The same answer if there is no such group, so that nobody can find out
    if (!members?.includes(userId)) throw new RequestRefused("forbidden", "You are not a member of this group");
    const room = roomOf(groupId);
    if (action === "join-group-call") {
      const [isHost, note] = [await this.isHost(groupId, userId), parseNote(await this.rooms.note(room))];
      if (note.removed.includes(userId)) throw new RequestRefused("forbidden", "A host removed you from this call");
      if (note.isLocked && !isHost) throw new RequestRefused("locked", "The call is locked");
      const access = await this.rooms.createAccess(room, userId);
      this.active.set(groupId, Date.now() + EMPTY_FOR);
      return { ...access, isHost };
    }
    if (action === "control-group-call") {
      if (!(await this.isHost(groupId, userId))) throw new RequestRefused("forbidden", "Only a host can do this");
      await this.control(groupId, userId, request.control);
      return {};
    }
    const participants = await this.rooms.participants(room);
    if (participants.length > 0) this.active.set(groupId, Date.now() + EMPTY_FOR);
    return { participants: participants.filter((id) => members.includes(id)) };
  }

  private async control(groupId: string, hostId: string, control: GroupCallControl): Promise<void> {
    const room = roomOf(groupId);
    switch (control.type) {
      case "mute": {
        const { source, userId } = control;
        if (userId !== undefined) return this.rooms.mute(room, userId, source);
        const others = (await this.rooms.participants(room)).filter((id) => id !== hostId);
        await Promise.all(
          others.map(async (id) => {
            if (!(await this.isHost(groupId, id))) await this.rooms.mute(room, id, source);
          })
        );
        return;
      }
      case "remove": {
        const { userId } = control;
        // Saved first, so that they cannot come back in between
        await this.changeNote(room, (note) => ({ ...note, removed: [...new Set([...note.removed, userId])] }));
        return this.rooms.remove(room, userId);
      }
      case "lock":
        return this.changeNote(room, (note) => ({ ...note, isLocked: control.isLocked }));
      case "end":
        return this.rooms.close(room);
    }
  }

  private async changeNote(room: string, change: (note: Note) => Note): Promise<void> {
    // One after the other, so that two hosts at once do not undo what the other did
    const before = this.noting.get(room) ?? Promise.resolve();
    const now = before.then(async () => {
      await this.rooms.setNote(room, JSON.stringify(change(parseNote(await this.rooms.note(room)))));
    });
    const settled = now.catch(() => undefined);
    this.noting.set(room, settled);
    try {
      await now;
    } finally {
      if (this.noting.get(room) === settled) this.noting.delete(room);
    }
  }

  /** Put out everyone who is not a member anymore, or whom a host removed. */
  async check(groupId: string): Promise<void> {
    const room = roomOf(groupId);
    const participants = await this.rooms.participants(room);
    if (participants.length === 0) {
      if ((this.active.get(groupId) ?? 0) < Date.now()) this.active.delete(groupId);
      return;
    }
    this.active.set(groupId, Date.now() + EMPTY_FOR);
    // Throws if the app cannot tell now, and then nobody is put out
    const members = (await this.getGroupMembers(groupId)) ?? [];
    const { removed } = parseNote(await this.rooms.note(room));
    const mayStay = (id: string) => members.includes(id) && !removed.includes(id);
    await Promise.all(participants.filter((id) => !mayStay(id)).map((id) => this.rooms.remove(room, id)));
  }

  /** Look at all calls. Called regularly; does nothing while the last time still goes on. */
  checkAll(): void {
    this.checking ??= (async () => {
      for (const groupId of [...this.active.keys()]) await this.check(groupId).catch(this.report);
    })().finally(() => {
      this.checking = undefined;
    });
  }

  prune(): void {
    this.requests.prune();
  }

  async idle(): Promise<void> {
    await this.checking;
  }
}
