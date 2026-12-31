import { randomBytes, randomUUID } from "node:crypto";
import type { CallLink, CallLinkStore } from "./callLinks.js";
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
  /** With `roomId`, in a breakout room */
  | { type: "mute"; userId?: string; source: CallSource; roomId?: string }
  /** Until the call is over, they cannot come back */
  | { type: "remove"; userId: string }
  /** While it is locked, only hosts can join */
  | { type: "lock"; isLocked: boolean }
  /** Whether those who are not hosts may record. Clients obey, but the server cannot check it */
  | { type: "recording"; isAllowed: boolean }
  /** Let someone in who asked with a link, or not. Then they cannot ask again in this call */
  | { type: "admit" | "refuse"; userId: string }
  /** Split the call */
  | { type: "open-breakouts"; rooms: Array<{ name: string; userIds: string[] }> }
  /** Into a breakout room, or `null` for none */
  | { type: "move"; userId: string; roomId: string | null }
  /** Everyone comes back after `delay` ms */
  | { type: "close-breakouts"; delay: number }
  /** For everyone */
  | { type: "end" };

const MAX_BREAKOUTS = 50;
/** So that the list fits into the metadata of a room */
const MAX_ASSIGNED = 500;
const MAX_BREAKOUT_NAME = 80;
const MAX_CLOSING_DELAY = 3600_000;

export function parseGroupCallControl(value: unknown, isId: (id: unknown) => id is string): GroupCallControl | undefined {
  if (typeof value !== "object" || value === null) return undefined;
  const { type, userId, source, isLocked, isAllowed, roomId, rooms, delay } = value as Record<string, unknown>;
  switch (type) {
    case "mute":
      if (source !== "microphone" && source !== "camera" && source !== "screen") return undefined;
      if (roomId !== undefined && !isId(roomId)) return undefined;
      if (userId !== undefined && !isId(userId)) return undefined;
      return { type, source, ...(userId !== undefined && { userId }), ...(roomId !== undefined && { roomId }) };
    case "remove":
    case "admit":
    case "refuse":
      return isId(userId) ? { type, userId } : undefined;
    case "lock":
      return typeof isLocked === "boolean" ? { type, isLocked } : undefined;
    case "recording":
      return typeof isAllowed === "boolean" ? { type, isAllowed } : undefined;
    case "open-breakouts": {
      if (!Array.isArray(rooms) || rooms.length === 0 || rooms.length > MAX_BREAKOUTS) return undefined;
      const parsed = (rooms as unknown[]).map((room) => {
        const { name, userIds } = (room ?? {}) as Record<string, unknown>;
        const isValid = typeof name === "string" && name.trim() !== "" && name.length <= MAX_BREAKOUT_NAME && Array.isArray(userIds) && userIds.every(isId);
        return isValid ? { name, userIds: userIds as string[] } : undefined;
      });
      if (!parsed.every((room) => room !== undefined)) return undefined;
      const all = parsed.flatMap(({ userIds }) => userIds);
      return all.length <= MAX_ASSIGNED && new Set(all).size === all.length ? { type, rooms: parsed } : undefined;
    }
    case "move":
      return isId(userId) && (roomId === null || isId(roomId)) ? { type, userId, roomId } : undefined;
    case "close-breakouts":
      return typeof delay === "number" && delay >= 0 && delay <= MAX_CLOSING_DELAY ? { type, delay } : undefined;
    case "end":
      return { type };
    default:
      return undefined;
  }
}

/** Kept with the room, so that all servers of a cluster know it, and it ends with the call. */
interface Note {
  isLocked: boolean;
  isRecordingForbidden: boolean;
  /** Those whom a host removed, or did not let in */
  removed: string[];
  /** Those who ask to come in */
  waiting: Array<{ userId: string; name: string; at: number }>;
  /** Those who are not members, and whom a host let in */
  admitted: Array<{ userId: string; by: string }>;
  breakouts?: { rooms: Array<{ id: string; name: string; userIds: string[] }>; endsAt?: number };
}

/** What a client gets that asks to come in. */
export type KnockAnswer =
  /** Nobody is in the call */
  | { status: "not-started" }
  | { status: "waiting" }
  /** They do not need the link */
  | { status: "member"; groupId: string }
  /** `introducerId` can tell the guest who the others are */
  | ({ status: "admitted"; groupId: string; introducerId: string; serverTime: number } & RoomAccess);

function parseNote(text: string | undefined): Note {
  try {
    const { isLocked, isRecordingForbidden, removed, waiting, admitted, breakouts } = JSON.parse(text ?? "{}") as Partial<Note>;
    const list = <Item>(items: Item[] | undefined) => (Array.isArray(items) ? items : []);
    return {
      isLocked: isLocked === true, isRecordingForbidden: isRecordingForbidden === true,
      removed: list(removed), waiting: list(waiting), admitted: list(admitted),
      ...(Array.isArray(breakouts?.rooms) && { breakouts }),
    };
  } catch {
    return { isLocked: false, isRecordingForbidden: false, removed: [], waiting: [], admitted: [] };
  }
}

export type GroupCallRequest =
  | { action: "join-group-call"; groupId: string }
  | { action: "get-group-call"; groupId: string }
  /** Also for guests */
  | { action: "join-breakout"; groupId: string; roomId: string }
  /** For hosts only */
  | { action: "control-group-call"; groupId: string; control: GroupCallControl }
  /** These three are for hosts only. `lifetime` is in ms */
  | { action: "create-call-link"; groupId: string; lifetime?: number }
  | { action: "get-call-links"; groupId: string }
  | { action: "revoke-call-link"; groupId: string; linkId: string }
  /** For everyone who has a link. Repeat it while waiting */
  | { action: "knock"; linkId: string; name: string };

export const MAX_LINK_LIFETIME = 365 * 24 * 3600_000;
const LINK_LIFETIME = 7 * 24 * 3600_000;
const MAX_LINKS = 100;
/** Someone who did not ask again for this long is gone */
const WAITING_LIFETIME = 45_000;
/** Everyone in the call hears of a change, so not every time that someone asks */
const WAITING_RENEWAL = 15_000;
const MAX_WAITING = 50;
/** How long to believe that someone was let in, before looking again */
const ADMITTED_LIFETIME = 10_000;

const REQUESTS_PER_SECOND = 0.5;
const REQUEST_BURST = 30;
/** Someone who just got a token is not in the room yet */
const EMPTY_FOR = 2 * 60_000;

const roomOf = (groupId: string) => `chatly:${groupId}`;
const breakoutOf = (roomId: string) => `chatly-breakout:${roomId}`;

/** Lets the members of a group into its call, and nobody else. */
export class GroupCallService {
  private readonly requests = new Buckets<[TokenBucket]>(() => [
    new TokenBucket(REQUESTS_PER_SECOND, REQUEST_BURST),
  ]);
  /** Groups that may have a call, and until when to keep looking if nobody is in it */
  private readonly active = new Map<string, number>();
  private checking: Promise<void> | undefined;
  /** Breakout rooms that were opened, by group, to close them when the call is over */
  private readonly breakouts = new Map<string, Set<string>>();
  private readonly noting = new Map<string, Promise<void>>();
  /** Who got access to which call on this server */
  private readonly callers = new Map<string, string>();
  private readonly admitted = new Map<string, { userIds: Set<string>; until: number }>();

  constructor(
    private readonly rooms: CallRooms,
    private readonly getGroupMembers: (groupId: string) => Promise<string[] | undefined>,
    private readonly report: (error: unknown) => void,
    private readonly isHost: (groupId: string, userId: string) => boolean | Promise<boolean>,
    private readonly links: CallLinkStore
  ) {}

  async handle(userId: string, request: GroupCallRequest): Promise<unknown> {
    const [bucket] = this.requests.get(userId);
    const retryAfter = bucket.wait(1);
    if (retryAfter > 0) throw new RequestRefused("rate-limited", "Too many requests about calls", retryAfter);
    bucket.take(1);
    if (request.action === "knock") return this.knock(userId, request.linkId, request.name);
    if (request.action === "join-breakout") return this.joinBreakout(userId, request.groupId, request.roomId);
    const { action, groupId } = request;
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
      this.callers.set(userId, groupId);
      return { ...access, isHost, serverTime: Date.now() };
    }
    if (action !== "get-group-call") {
      if (!(await this.isHost(groupId, userId))) throw new RequestRefused("forbidden", "Only a host can do this");
      switch (action) {
        case "control-group-call":
          await this.control(groupId, userId, request.control);
          return {};
        case "create-call-link":
          return this.createLink(groupId, userId, request.lifetime);
        case "get-call-links":
          return { links: await this.validLinks(groupId) };
        case "revoke-call-link":
          // Only of this group. The same answer either way
          if ((await this.links.find(request.linkId))?.groupId === groupId) await this.links.remove(request.linkId);
          return {};
      }
    }
    const participants = await this.rooms.participants(room);
    if (participants.length > 0) this.active.set(groupId, Date.now() + EMPTY_FOR);
    return { participants: participants.filter((id) => members.includes(id)) };
  }

  private async validLinks(groupId: string): Promise<CallLink[]> {
    return (await this.links.list(groupId)).filter(({ expiresAt }) => expiresAt > Date.now());
  }

  private async createLink(groupId: string, createdBy: string, lifetime = LINK_LIFETIME): Promise<CallLink> {
    if ((await this.validLinks(groupId)).length >= MAX_LINKS) {
      throw new RequestRefused("invalid", "This group has too many links");
    }
    const createdAt = Date.now();
    const link = { id: randomBytes(24).toString("base64url"), groupId, createdBy, createdAt, expiresAt: createdAt + lifetime };
    await this.links.save(link);
    return link;
  }

  private async knock(userId: string, linkId: string, name: string): Promise<KnockAnswer> {
    const link = await this.links.find(linkId);
    const members = link && link.expiresAt > Date.now() ? await this.getGroupMembers(link.groupId) : undefined;
    // The same answer for one that never existed
    if (!link || !members) throw new RequestRefused("forbidden", "This link is not valid");
    const { groupId } = link;
    if (members.includes(userId)) return { status: "member", groupId };
    const room = roomOf(groupId);
    const present = (await this.rooms.participants(room)).filter((id) => members.includes(id));
    if (present.length === 0) return { status: "not-started" };
    const note = parseNote(await this.rooms.note(room));
    if (note.removed.includes(userId)) throw new RequestRefused("forbidden", "A host did not let you in");
    const admission = note.admitted.find((guest) => guest.userId === userId);
    if (admission) {
      const access = await this.rooms.createAccess(room, userId);
      this.active.set(groupId, Date.now() + EMPTY_FOR);
      this.callers.set(userId, groupId);
      const introducerId = present.includes(admission.by) ? admission.by : present[0]!;
      return { status: "admitted", groupId, introducerId, url: access.url, token: access.token, serverTime: Date.now() };
    }
    if (note.isLocked) throw new RequestRefused("locked", "The call is locked");
    const now = Date.now();
    const known = note.waiting.find((guest) => guest.userId === userId);
    if (known?.name === name && now - known.at < WAITING_RENEWAL) return { status: "waiting" };
    await this.changeNote(room, (current) => {
      // Let in or refused since we looked
      if (current.removed.includes(userId) || current.admitted.some((guest) => guest.userId === userId)) return current;
      const others = current.waiting.filter((guest) => guest.userId !== userId && now - guest.at < WAITING_LIFETIME);
      if (others.length >= MAX_WAITING) throw new RequestRefused("rate-limited", "Too many people are waiting", WAITING_RENEWAL);
      return { ...current, waiting: [...others, { userId, name, at: now }] };
    });
    return { status: "waiting" };
  }

  private async joinBreakout(userId: string, groupId: string, roomId: string): Promise<RoomAccess> {
    const members = (await this.getGroupMembers(groupId)) ?? [];
    const note = parseNote(await this.rooms.note(roomOf(groupId)));
    const mayJoin = members.includes(userId) || note.admitted.some((guest) => guest.userId === userId);
    if (!mayJoin || note.removed.includes(userId) || !(await this.mayBeIn(groupId, note, roomId, userId))) {
      throw new RequestRefused("forbidden", "This is not your room");
    }
    this.breakouts.set(groupId, new Set([...(this.breakouts.get(groupId) ?? []), roomId]));
    this.callers.set(userId, groupId);
    const { url, token } = await this.rooms.createAccess(breakoutOf(roomId), userId);
    return { url, token };
  }

  private async mayBeIn(groupId: string, { breakouts }: Note, roomId: string, userId: string): Promise<boolean> {
    const room = breakouts?.rooms.find(({ id }) => id === roomId);
    if (!room || (breakouts?.endsAt ?? Infinity) <= Date.now()) return false;
    return room.userIds.includes(userId) || this.isHost(groupId, userId);
  }

  /**
   * Whether two people are in the same call, and one of them is a guest. Then they may
   * exchange keys, even if they could not write to each other otherwise.
   */
  async areWithGuest(userId: string, otherId: string): Promise<boolean> {
    const groupId = this.callers.get(userId);
    if (groupId === undefined) return false;
    const members = (await this.getGroupMembers(groupId)) ?? [];
    const isAllowed = (guests: Set<string>) =>
      (guests.has(userId) || guests.has(otherId)) && [userId, otherId].every((id) => guests.has(id) || members.includes(id));
    const known = this.admitted.get(groupId);
    if (known && known.until > Date.now() && isAllowed(known.userIds)) return true;
    const { admitted, removed } = parseNote(await this.rooms.note(roomOf(groupId)));
    const userIds = new Set(admitted.map((guest) => guest.userId).filter((id) => !removed.includes(id)));
    this.admitted.set(groupId, { userIds, until: Date.now() + ADMITTED_LIFETIME });
    return isAllowed(userIds);
  }

  private async control(groupId: string, hostId: string, control: GroupCallControl): Promise<void> {
    const room = roomOf(groupId);
    switch (control.type) {
      case "mute": {
        const { source, userId, roomId } = control;
        if (roomId !== undefined && !parseNote(await this.rooms.note(room)).breakouts?.rooms.some(({ id }) => id === roomId)) {
          throw new RequestRefused("invalid", "There is no such room");
        }
        const place = roomId === undefined ? room : breakoutOf(roomId);
        if (userId !== undefined) return this.rooms.mute(place, userId, source);
        const others = (await this.rooms.participants(place)).filter((id) => id !== hostId);
        await Promise.all(
          others.map(async (id) => {
            if (!(await this.isHost(groupId, id))) await this.rooms.mute(place, id, source);
          })
        );
        return;
      }
      case "remove": {
        const { userId } = control;
        // Saved first, so that they cannot come back in between
        await this.changeNote(room, (note) => without(note, userId, true));
        this.admitted.delete(groupId);
        await this.rooms.remove(room, userId);
        return this.checkBreakouts(groupId);
      }
      case "refuse":
        return this.changeNote(room, (note) => without(note, control.userId, true));
      case "admit": {
        const { userId } = control;
        return this.changeNote(room, (note) => {
          if (!note.waiting.some((guest) => guest.userId === userId)) {
            throw new RequestRefused("invalid", "This user is not waiting");
          }
          const { admitted, ...rest } = without(note, userId, false);
          return { ...rest, admitted: [...admitted, { userId, by: hostId }] };
        });
      }
      case "lock":
        return this.changeNote(room, (note) => ({ ...note, isLocked: control.isLocked }));
      case "recording":
        return this.changeNote(room, (note) => ({ ...note, isRecordingForbidden: !control.isAllowed }));
      case "open-breakouts": {
        const rooms = control.rooms.map((one) => ({ ...one, id: randomUUID() }));
        this.breakouts.set(groupId, new Set([...(this.breakouts.get(groupId) ?? []), ...rooms.map(({ id }) => id)]));
        return this.changeNote(room, (note) => {
          if ((note.breakouts?.endsAt ?? Infinity) > Date.now() && note.breakouts) {
            throw new RequestRefused("invalid", "There are breakout rooms already");
          }
          return { ...note, breakouts: { rooms } };
        });
      }
      case "move": {
        const { userId, roomId } = control;
        await this.changeNote(room, (note) => {
          const { breakouts } = note;
          if (!breakouts || (roomId !== null && !breakouts.rooms.some(({ id }) => id === roomId))) {
            throw new RequestRefused("invalid", "There is no such room");
          }
          const rooms = breakouts.rooms.map((one) => {
            const others = one.userIds.filter((id) => id !== userId);
            return { ...one, userIds: one.id === roomId ? [...others, userId] : others };
          });
          return { ...note, breakouts: { ...breakouts, rooms } };
        });
        return this.checkBreakouts(groupId);
      }
      case "close-breakouts": {
        const endsAt = Date.now() + control.delay;
        await this.changeNote(room, (note) => (note.breakouts ? { ...note, breakouts: { ...note.breakouts, endsAt } } : note));
        // Everyone's app goes back in time. This is for those that do not
        return this.checkBreakouts(groupId);
      }
      case "end":
        await this.rooms.close(room);
        return this.checkBreakouts(groupId);
    }
  }

  private async changeNote(room: string, change: (note: Note) => Note): Promise<void> {
    // One after the other, so that two hosts at once do not undo what the other did
    const before = this.noting.get(room) ?? Promise.resolve();
    const now = before.then(async () => {
      const note = parseNote(await this.rooms.note(room));
      const changed = change(note);
      if (changed !== note) await this.rooms.setNote(room, JSON.stringify(changed));
    });
    const settled = now.catch(() => undefined);
    this.noting.set(room, settled);
    try {
      await now;
    } finally {
      if (this.noting.get(room) === settled) this.noting.delete(room);
    }
  }

  /** Put out of breakout rooms who does not belong there, and close those that are over. */
  private async checkBreakouts(groupId: string): Promise<void> {
    const room = roomOf(groupId);
    const known = this.breakouts.get(groupId) ?? new Set<string>();
    const note = parseNote(await this.rooms.note(room));
    const isOver = (note.breakouts?.endsAt ?? Infinity) <= Date.now();
    const open = isOver ? [] : (note.breakouts?.rooms ?? []).map(({ id }) => id);
    for (const id of new Set([...known, ...(note.breakouts?.rooms ?? []).map((one) => one.id)])) {
      if (!open.includes(id)) await this.rooms.close(breakoutOf(id));
    }
    if (open.length > 0) this.breakouts.set(groupId, new Set(open));
    else this.breakouts.delete(groupId);
    if (isOver) {
      await this.changeNote(room, (current) => {
        const { breakouts, ...rest } = current;
        // Not if a host opened new ones since
        return breakouts && (breakouts.endsAt ?? Infinity) <= Date.now() ? rest : current;
      });
    }
    if (open.length === 0) return;
    const members = (await this.getGroupMembers(groupId)) ?? [];
    const allowed = [...members, ...note.admitted.map(({ userId }) => userId)].filter((id) => !note.removed.includes(id));
    await Promise.all(
      open.map(async (id) => {
        for (const userId of await this.rooms.participants(breakoutOf(id))) {
          const mayStay = allowed.includes(userId) && (await this.mayBeIn(groupId, note, id, userId));
          if (!mayStay) await this.rooms.remove(breakoutOf(id), userId);
        }
      })
    );
  }

  /** Put out everyone who is not a member anymore, or whom a host removed. */
  async check(groupId: string): Promise<void> {
    const room = roomOf(groupId);
    const participants = await this.rooms.participants(room);
    await this.checkBreakouts(groupId);
    if (participants.length === 0) {
      if ((this.active.get(groupId) ?? 0) < Date.now()) this.active.delete(groupId);
      return;
    }
    this.active.set(groupId, Date.now() + EMPTY_FOR);
    // Throws if the app cannot tell now, and then nobody is put out
    const members = (await this.getGroupMembers(groupId)) ?? [];
    const { removed, admitted } = parseNote(await this.rooms.note(room));
    // Guests are there with someone of the group, not on their own
    const guests = participants.some((id) => members.includes(id)) ? admitted.map(({ userId }) => userId) : [];
    const mayStay = (id: string) => (members.includes(id) || guests.includes(id)) && !removed.includes(id);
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
    for (const [userId, groupId] of this.callers) if (!this.active.has(groupId)) this.callers.delete(userId);
    for (const [groupId, { until }] of this.admitted) if (until < Date.now()) this.admitted.delete(groupId);
  }

  async idle(): Promise<void> {
    await this.checking;
  }
}

function without(note: Note, userId: string, isRemoved: boolean): Note {
  const others = <Item extends { userId: string }>(items: Item[]) => items.filter((item) => item.userId !== userId);
  return {
    ...note,
    waiting: others(note.waiting),
    admitted: others(note.admitted),
    removed: isRemoved ? [...new Set([...note.removed, userId])] : note.removed,
  };
}
