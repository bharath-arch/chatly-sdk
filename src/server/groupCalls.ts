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
}

export type GroupCallRequest =
  | { action: "join-group-call"; groupId: string }
  | { action: "get-group-call"; groupId: string };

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

  constructor(
    private readonly rooms: CallRooms,
    private readonly getGroupMembers: (groupId: string) => Promise<string[] | undefined>,
    private readonly report: (error: unknown) => void
  ) {}

  async handle(userId: string, { action, groupId }: GroupCallRequest): Promise<unknown> {
    const [bucket] = this.requests.get(userId);
    const retryAfter = bucket.wait(1);
    if (retryAfter > 0) throw new RequestRefused("rate-limited", "Too many requests about calls", retryAfter);
    bucket.take(1);
    const members = await this.getGroupMembers(groupId);
    // The same answer if there is no such group, so that nobody can find out
    if (!members?.includes(userId)) throw new RequestRefused("forbidden", "You are not a member of this group");
    const room = roomOf(groupId);
    if (action === "join-group-call") {
      const access = await this.rooms.createAccess(room, userId);
      this.active.set(groupId, Date.now() + EMPTY_FOR);
      return access;
    }
    const participants = await this.rooms.participants(room);
    if (participants.length > 0) this.active.set(groupId, Date.now() + EMPTY_FOR);
    return { participants: participants.filter((id) => members.includes(id)) };
  }

  /** Put out everyone who is not a member anymore. */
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
    await Promise.all(participants.filter((id) => !members.includes(id)).map((id) => this.rooms.remove(room, id)));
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
