/** Who someone in a group call is, as another participant says it. */
export interface CallPerson {
  userId: string;
  name: string;
  /** Whether they are not in the group, and a host let them in */
  isGuest: boolean;
  /** So that the server cannot give different devices different people */
  identityKey: string;
}

/** How long to wait for an answer before asking the next one */
const ASK_INTERVAL = 2_000;
const MAX_QUESTIONS = 10;
/** After giving up, try again after this long */
const ASK_AGAIN = 25_000;
/** Someone is answered at most this often */
const ANSWER_PAUSE = 1_000;
const MAX_PEOPLE = 200;
/** Per signal */
export const MAX_PEOPLE_AT_ONCE = 50;

export interface CallPeopleOptions {
  userId: string;
  /** For a guest: who tells them at first who the others are */
  introducerId: string | undefined;
  /** Ask someone who those are that this device does not know */
  ask(contactId: string): void;
}

/**
 * The people in a group call whom this device does not know from the group. On a member's
 * device these are the guests, and on a guest's device everyone else.
 *
 * Only members of the group can introduce someone. The server and the media server cannot:
 * whoever they connect without that gets no key, and is not shown.
 */
export class CallPeople {
  private readonly known = new Map<string, CallPerson>();
  /** Guests who were removed. Others may not have heard of it yet, and say that they belong here */
  private readonly removed = new Set<string>();
  private readonly answered = new Map<string, number>();
  private unknown = "";
  private asked = 0;
  private askedAt = 0;
  private timer: ReturnType<typeof setTimeout> | undefined;

  constructor(private readonly options: CallPeopleOptions) {}

  /** Whether the user is a guest. */
  get isGuest(): boolean {
    return this.options.introducerId !== undefined;
  }

  get guests(): CallPerson[] {
    return [...this.known.values()].filter(({ isGuest }) => isGuest);
  }

  get(userId: string): CallPerson | undefined {
    return this.known.get(userId);
  }

  get ids(): string[] {
    return [...this.known.keys()];
  }

  /** Whether someone may say who others are. `members` are those of the group, as this device knows it. */
  isTrusted(contactId: string, members: ReadonlySet<string>): boolean {
    if (!this.isGuest) return members.has(contactId);
    return contactId === this.options.introducerId || this.known.get(contactId)?.isGuest === false;
  }

  /** Returns whether something changed. Check `isTrusted()` first. */
  add(people: CallPerson[], members: ReadonlySet<string>): boolean {
    let hasChanged = false;
    for (const person of people) {
      const { userId, isGuest } = person;
      if (userId === this.options.userId || this.removed.has(userId) || this.known.has(userId)) continue;
      // Who is a member is decided by the group, if this device knows it
      if (!this.isGuest && (!isGuest || members.has(userId))) continue;
      if (this.known.size >= MAX_PEOPLE) break;
      this.known.set(userId, person);
      hasChanged = true;
    }
    return hasChanged;
  }

  /** Returns whether something changed. */
  remove(userIds: string[]): boolean {
    let hasChanged = false;
    for (const userId of userIds) {
      const person = this.known.get(userId);
      if (!person) continue;
      this.known.delete(userId);
      // A member can come back into the group, but a guest who was removed stays out
      if (person.isGuest) this.removed.add(userId);
      hasChanged = true;
    }
    return hasChanged;
  }

  /** Whether to answer someone who asks. */
  mayAnswer(contactId: string): boolean {
    const now = Date.now();
    if (now - (this.answered.get(contactId) ?? -Infinity) < ANSWER_PAUSE) return false;
    this.answered.set(contactId, now);
    return true;
  }

  /**
   * Find out who someone is whom the media server connected. Asks one after the other, and
   * pauses after a while: the media server can make people up. Call it from time to time.
   */
  resolve(unknownIds: string[], members: string[]): void {
    const unknown = unknownIds.filter((id) => !this.removed.has(id)).sort().join("\n");
    const hasGivenUp = this.timer === undefined && Date.now() - this.askedAt > ASK_AGAIN;
    if (unknown === this.unknown && !hasGivenUp) return;
    this.unknown = unknown;
    this.asked = 0;
    clearTimeout(this.timer);
    this.timer = undefined;
    if (unknown === "") return;
    const { introducerId } = this.options;
    const others = [...new Set([...(introducerId === undefined ? [] : [introducerId]), ...members.sort()])];
    if (others.length === 0) {
      this.unknown = ""; // Tried again when someone is there
      return;
    }
    const next = () => {
      this.options.ask(others[this.asked % others.length]!);
      this.asked++;
      this.askedAt = Date.now();
      this.timer = this.asked < Math.min(MAX_QUESTIONS, others.length * 3) ? setTimeout(next, ASK_INTERVAL) : undefined;
    };
    next();
  }

  stop(): void {
    clearTimeout(this.timer);
  }
}
