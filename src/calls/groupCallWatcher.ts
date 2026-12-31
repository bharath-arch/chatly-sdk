import type { GroupCallDirectory } from "../index.js";
import { logger } from "../utils/logger.js";

/** The call of a group, which can go on without the user. */
export interface GroupCallInfo {
  groupId: string;
  /** User IDs of the members in it. Empty when it is over */
  participants: string[];
}

/** How often to look who is in a call. Also notices calls that end because the last one crashed */
const INTERVAL = 15_000;
/** At least this long between two looks at the same group, however many members say something */
const PAUSE = 2_000;

interface Watched {
  participants: string[];
  checkedAt: number;
  timer?: ReturnType<typeof setTimeout>;
}

/** Follows the calls of groups while they go on, by asking the server. */
export class GroupCallWatcher {
  private readonly groups = new Map<string, Watched>();
  private isStopped = false;

  constructor(
    private readonly directory: GroupCallDirectory,
    private readonly changed: (info: GroupCallInfo) => void
  ) {}

  /** Ask now, and follow the call if there is one. */
  async ask(groupId: string): Promise<string[]> {
    const participants = await this.directory.participants(groupId);
    if (!this.isStopped) this.update(groupId, participants);
    return participants;
  }

  /** Someone said that there is a call. */
  hint(groupId: string): void {
    if (Date.now() - (this.groups.get(groupId)?.checkedAt ?? -Infinity) < PAUSE) return;
    this.look(groupId);
  }

  stop(): void {
    this.isStopped = true;
    for (const { timer } of this.groups.values()) clearTimeout(timer);
    this.groups.clear();
  }

  private look(groupId: string): void {
    this.ask(groupId).catch((error) => {
      logger.warn("Could not ask about a group call", error);
      // What was known stays, until the server can be asked again
      const watched = this.groups.get(groupId);
      if (watched && !this.isStopped) this.plan(groupId, watched);
    });
  }

  private update(groupId: string, participants: string[]): void {
    const before = this.groups.get(groupId);
    const known = new Set(before?.participants);
    clearTimeout(before?.timer);
    const watched: Watched = { participants, checkedAt: Date.now() };
    if (participants.length > 0) {
      this.groups.set(groupId, watched);
      this.plan(groupId, watched);
    } else {
      this.groups.delete(groupId);
    }
    if (known.size !== participants.length || !participants.every((id) => known.has(id))) {
      this.changed({ groupId, participants });
    }
  }

  private plan(groupId: string, watched: Watched): void {
    clearTimeout(watched.timer);
    watched.timer = setTimeout(() => this.look(groupId), INTERVAL);
  }
}
