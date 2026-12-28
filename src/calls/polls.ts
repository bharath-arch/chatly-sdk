import { EventEmitter } from "events";
import { ValidationError } from "../utils/errors.js";
import type { GroupCallMessage } from "./groupMessages.js";
import { isShortText, itemId, LIMITS, newItemId } from "./groupMessages.js";

export interface Poll {
  readonly id: string;
  /** Who asks */
  readonly userId: string;
  readonly question: string;
  readonly options: readonly string[];
  /** Whether one person can choose several options */
  readonly isMultiple: boolean;
  readonly isClosed: boolean;
  /** How many people chose each option, in the order of `options` */
  readonly counts: readonly number[];
  /** What the user chose, as positions in `options`. Empty if they did not vote */
  readonly ownVote: readonly number[];
}

export interface NewPoll {
  question: string;
  /** From 2 to 10 */
  options: string[];
  isMultiple?: boolean;
}

interface Entry {
  readonly userId: string;
  readonly message: Extract<GroupCallMessage, { type: "poll" }>;
}

/**
 * The polls of a group call. They exist only as long as it goes on, and on the devices of
 * those who are in it. Emits `changed`.
 */
export class Polls extends EventEmitter {
  /** By `itemId()`, in the order in which they arrived */
  private readonly entries = new Map<string, Entry>();
  /** What everyone chose, by user ID. Can contain polls that did not arrive yet */
  private readonly votes = new Map<string, ReadonlyMap<string, readonly number[]>>();

  /** @internal */
  constructor(
    private readonly userId: string,
    private readonly send: () => void
  ) {
    super();
  }

  /** The oldest first. */
  get all(): Poll[] {
    return [...this.entries].map(([id, { userId, message }]) => {
      const { question, options, isMultiple, result } = message;
      return {
        id, userId, question, options, isMultiple,
        isClosed: result !== null,
        counts: result ?? this.count(id, message),
        ownVote: this.votes.get(this.userId)?.get(id) ?? [],
      };
    });
  }

  /** Ask everyone something. Returns the ID of the poll. */
  create({ question, options, isMultiple = false }: NewPoll): string {
    if (!isShortText(question, LIMITS.pollQuestion)) throw new ValidationError(`A question has 1 to ${LIMITS.pollQuestion} characters`);
    if (options.length < 2 || options.length > LIMITS.options || new Set(options).size !== options.length) {
      throw new ValidationError(`A poll has 2 to ${LIMITS.options} different options`);
    }
    if (!options.every((option) => isShortText(option, LIMITS.option))) {
      throw new ValidationError(`An option has 1 to ${LIMITS.option} characters`);
    }
    const own = [...this.entries.values()].filter(({ userId }) => userId === this.userId);
    if (own.length >= LIMITS.ownItems) throw new ValidationError(`One person can start ${LIMITS.ownItems} polls in a call`);
    const message = { type: "poll", id: newItemId(), question, options: [...options], isMultiple, result: null } as const;
    const id = itemId(this.userId, message.id);
    this.entries.set(id, { userId: this.userId, message });
    this.changed();
    return id;
  }

  /**
   * Choose one or more options, by their positions. Replaces an earlier vote, and an empty
   * list takes it back.
   */
  vote(pollId: string, choice: number | number[]): void {
    const { message } = this.find(pollId);
    if (message.result) throw new ValidationError("This poll is closed");
    const chosen = [...new Set([choice].flat())];
    if (!isAllowed(chosen, message)) throw new ValidationError("There is no such choice in this poll");
    const votes = new Map(this.votes.get(this.userId));
    votes.delete(pollId);
    if (chosen.length > 0) votes.set(pollId, chosen);
    if (this.open(votes).length > LIMITS.marks) throw new ValidationError(`One person can vote in ${LIMITS.marks} open polls`);
    this.votes.set(this.userId, votes);
    this.changed();
  }

  /** Nobody can vote anymore, and everyone sees the same result. Only for the user's own polls. */
  close(pollId: string): void {
    const { userId, message } = this.find(pollId);
    if (userId !== this.userId) throw new ValidationError("Only the one who started a poll can close it");
    if (message.result) return;
    this.entries.set(pollId, { userId, message: { ...message, result: this.count(pollId, message) } });
    this.changed();
  }

  /** @internal What the others must know. */
  messages(): GroupCallMessage[] {
    const own = [...this.entries.values()].filter(({ userId }) => userId === this.userId).map(({ message }) => message);
    const votes = this.votes.get(this.userId);
    return votes ? [...own, { type: "votes", votes: this.open(votes) }] : own;
  }

  /** @internal */
  told(contactId: string, message: Extract<GroupCallMessage, { type: "poll" | "votes" }>): void {
    if (message.type === "votes") {
      const votes = new Map(message.votes);
      if (JSON.stringify([...votes]) === JSON.stringify([...(this.votes.get(contactId) ?? [])])) return;
      this.votes.set(contactId, votes);
    } else {
      const id = itemId(contactId, message.id);
      const known = this.entries.get(id)?.message;
      if (known) {
        // The question cannot change after people voted, and a result is final
        if (known.result || !message.result || message.result.length !== known.options.length) return;
        this.entries.set(id, { userId: contactId, message: { ...known, result: message.result } });
      } else {
        const theirs = [...this.entries.values()].filter(({ userId }) => userId === contactId);
        if (theirs.length >= LIMITS.items) return;
        this.entries.set(id, { userId: contactId, message });
      }
    }
    this.emit("changed");
  }

  /** Those that can still change a result. */
  private open(votes: ReadonlyMap<string, readonly number[]>): Array<[string, readonly number[]]> {
    return [...votes].filter(([id]) => !this.entries.get(id)?.message.result);
  }

  private find(pollId: string): Entry {
    const entry = this.entries.get(pollId);
    if (!entry) throw new ValidationError("There is no such poll");
    return entry;
  }

  private count(pollId: string, message: Entry["message"]): number[] {
    const counts = message.options.map(() => 0);
    for (const votes of this.votes.values()) {
      const chosen = votes.get(pollId) ?? [];
      // Of someone else, who can run changed software
      if (isAllowed(chosen, message)) for (const option of chosen) counts[option]!++;
    }
    return counts;
  }

  private changed(): void {
    this.emit("changed");
    this.send();
  }
}

function isAllowed(chosen: readonly number[], { options, isMultiple }: Entry["message"]): boolean {
  return (
    (isMultiple || chosen.length <= 1) &&
    new Set(chosen).size === chosen.length &&
    chosen.every((option) => Number.isInteger(option) && option >= 0 && option < options.length)
  );
}
