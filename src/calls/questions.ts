import { EventEmitter } from "events";
import { ValidationError } from "../utils/errors.js";
import type { GroupCallMessage } from "./groupMessages.js";
import { isShortText, itemId, LIMITS, newItemId } from "./groupMessages.js";

export interface Question {
  readonly id: string;
  /** Who asks */
  readonly userId: string;
  readonly text: string;
  /** How many people want to know this too */
  readonly upvotes: number;
  /** Whether the user is one of them */
  readonly isUpvoted: boolean;
  /** Who said that it was answered */
  readonly answeredBy: string | undefined;
}

type Marks = Omit<Extract<GroupCallMessage, { type: "marks" }>, "type">;
const NONE: Marks = { upvoted: [], answered: [] };

/**
 * Questions of those in a group call. They exist only as long as it goes on, and on the
 * devices of those who are in it. Emits `changed`.
 */
export class Questions extends EventEmitter {
  /** By `itemId()`, in the order in which they arrived */
  private readonly entries = new Map<string, { userId: string; id: string; text: string }>();
  /** What everyone said about questions, by user ID. Can contain some that did not arrive yet */
  private readonly marks = new Map<string, Marks>();

  /** @internal */
  constructor(
    private readonly userId: string,
    private readonly send: () => void
  ) {
    super();
  }

  /** Open questions first, then those with the most votes, then the oldest. */
  get all(): Question[] {
    const all = [...this.entries].map(([id, { userId, text }]): Question => {
      // Nobody can vote for their own question
      const upvotes = [...this.marks].filter(([voter, { upvoted }]) => voter !== userId && upvoted.includes(id));
      return {
        id, userId, text,
        upvotes: upvotes.length,
        isUpvoted: upvotes.some(([voter]) => voter === this.userId),
        answeredBy: [...this.marks].find(([, { answered }]) => answered.includes(id))?.[0],
      };
    });
    return all.sort((a, b) => Number(a.answeredBy !== undefined) - Number(b.answeredBy !== undefined) || b.upvotes - a.upvotes);
  }

  /** Returns the ID of the question. */
  ask(text: string): string {
    if (!isShortText(text, LIMITS.question)) throw new ValidationError(`A question has 1 to ${LIMITS.question} characters`);
    const own = [...this.entries.values()].filter(({ userId }) => userId === this.userId);
    if (own.length >= LIMITS.ownItems) throw new ValidationError(`One person can ask ${LIMITS.ownItems} questions in a call`);
    const id = newItemId();
    this.entries.set(itemId(this.userId, id), { userId: this.userId, id, text });
    this.changed();
    return itemId(this.userId, id);
  }

  /** Say that the user wants to know this too, or not anymore. */
  upvote(questionId: string, isUpvoted = true): void {
    if (this.entries.get(questionId)?.userId === this.userId) throw new ValidationError("This is the user's own question");
    this.mark("upvoted", questionId, isUpvoted);
  }

  /**
   * Everyone in the call can do this, and everyone sees who did. Only the same person can
   * take it back. If only hosts should, show the button to them only.
   */
  markAnswered(questionId: string, isAnswered = true): void {
    this.mark("answered", questionId, isAnswered);
  }

  /** @internal What the others must know. */
  messages(): GroupCallMessage[] {
    const own = [...this.entries.values()].filter(({ userId }) => userId === this.userId);
    const marks = this.marks.get(this.userId);
    return [...own.map(({ id, text }) => ({ type: "question", id, text }) as const), ...(marks ? [{ type: "marks", ...marks } as const] : [])];
  }

  /** @internal */
  told(contactId: string, message: Extract<GroupCallMessage, { type: "question" | "marks" }>): void {
    if (message.type === "marks") {
      const { upvoted, answered } = message;
      if (JSON.stringify({ upvoted, answered }) === JSON.stringify(this.marks.get(contactId) ?? NONE)) return;
      this.marks.set(contactId, { upvoted, answered });
    } else {
      const id = itemId(contactId, message.id);
      // It cannot change after people voted for it
      if (this.entries.has(id)) return;
      if ([...this.entries.values()].filter(({ userId }) => userId === contactId).length >= LIMITS.items) return;
      this.entries.set(id, { userId: contactId, id: message.id, text: message.text });
    }
    this.emit("changed");
  }

  private mark(kind: keyof Marks, questionId: string, isOn: boolean): void {
    if (!this.entries.has(questionId)) throw new ValidationError("There is no such question");
    const marks = this.marks.get(this.userId) ?? NONE;
    if (marks[kind].includes(questionId) === isOn) return;
    const others = marks[kind].filter((id) => id !== questionId);
    if (isOn && others.length >= LIMITS.marks) throw new ValidationError(`One person can do this for ${LIMITS.marks} questions in a call`);
    this.marks.set(this.userId, { ...marks, [kind]: isOn ? [...others, questionId] : others });
    this.changed();
  }

  private changed(): void {
    this.emit("changed");
    this.send();
  }
}
