import { MAX_ANNOUNCEMENT_LENGTH } from "./breakouts.js";
import { MAX_CAPTION_LENGTH } from "./captions.js";

/** What people in a group call tell each other, besides their media. */
export type GroupCallMessage =
  /** When the sender raised their hand, by their clock, or `null` if it is down */
  | { type: "hand"; raisedAt: number | null }
  | { type: "reaction"; emoji: string }
  /** Whether the sender records the call */
  | { type: "recording"; isOn: boolean }
  /** What the sender says. With the same `number` until it is final, and each replaces the one before */
  | { type: "caption"; number: number; text: string; isFinal: boolean }
  /** Whether the sender needs captions */
  | { type: "captions-wanted"; isWanted: boolean }
  /** For everyone in all breakout rooms. Repeated with the same `id` */
  | { type: "announcement"; id: string; text: string }
  /** The sender's own poll. `result` once it is closed: how many chose each option */
  | { type: "poll"; id: string; question: string; options: readonly string[]; isMultiple: boolean; result: readonly number[] | null }
  /** All votes of the sender in polls that are not closed: the `itemId()` of a poll, and the positions of the options */
  | { type: "votes"; votes: Array<[string, readonly number[]]> }
  /** The sender's own question */
  | { type: "question"; id: string; text: string }
  /** All questions that the sender voted for, or called answered, by `itemId()` */
  | { type: "marks"; upvoted: string[]; answered: string[] };

/** So that every message fits, and nobody can fill the memory of the others. */
export const LIMITS = {
  /** Characters */
  pollQuestion: 300,
  option: 100,
  question: 500,
  options: 10,
  /** Polls, and questions, that one person can start. More are accepted of others, who may have come back */
  ownItems: 20,
  items: 60,
  /** Votes of one person at the same time */
  marks: 40,
};
const MAX_ID_LENGTH = 300;

/** Random, and unique together with the user who made it. */
export const newItemId = () => crypto.randomUUID();

/** Contains who made it, so that nobody can take the ID of someone else's poll or question. */
export const itemId = (userId: string, id: string) => `${userId}/${id}`;

export function isShortText(value: unknown, maxLength: number): value is string {
  return typeof value === "string" && value.trim() !== "" && value.length <= maxLength;
}

const isOwnId = (value: unknown): value is string => typeof value === "string" && /^[\w-]{1,36}$/.test(value);
const isItemId = (value: unknown): value is string => typeof value === "string" && value.length <= MAX_ID_LENGTH;
const isItemIds = (value: unknown): value is string[] =>
  Array.isArray(value) && value.length <= LIMITS.marks && value.every(isItemId) && new Set(value).size === value.length;
const isCounts = (value: unknown): value is number[] =>
  Array.isArray(value) && value.length <= LIMITS.options && value.every((count) => Number.isSafeInteger(count) && count >= 0);

/** One emoji as people see it, also of several characters such as flags and families. */
const EMOJI = new RegExp("^\\p{RGI_Emoji}$", "v");
const MAX_EMOJI_LENGTH = 40;

export function isEmoji(value: unknown): value is string {
  return typeof value === "string" && value.length <= MAX_EMOJI_LENGTH && EMOJI.test(value);
}

/** Check what someone sent. Returns `undefined` if it is malformed, or from a later version. */
export function parseGroupCallMessage(value: unknown): GroupCallMessage | undefined {
  if (typeof value !== "object" || value === null) return undefined;
  const message = value as Record<string, unknown>;
  const { type, raisedAt, emoji } = message;
  switch (type) {
    case "hand":
      return raisedAt === null || (typeof raisedAt === "number" && Number.isFinite(raisedAt)) ? { type, raisedAt } : undefined;
    case "reaction":
      return isEmoji(emoji) ? { type, emoji } : undefined;
    case "recording":
      return typeof message.isOn === "boolean" ? { type, isOn: message.isOn } : undefined;
    case "caption": {
      const { number, text, isFinal } = message;
      if (!Number.isSafeInteger(number) || (number as number) < 0 || typeof isFinal !== "boolean") return undefined;
      return typeof text === "string" && text.length <= MAX_CAPTION_LENGTH ? { type, number: number as number, text, isFinal } : undefined;
    }
    case "announcement":
      return isOwnId(message.id) && isShortText(message.text, MAX_ANNOUNCEMENT_LENGTH)
        ? { type, id: message.id, text: message.text }
        : undefined;
    case "captions-wanted":
      return typeof message.isWanted === "boolean" ? { type, isWanted: message.isWanted } : undefined;
    case "poll": {
      const { id, question, options, isMultiple, result } = message;
      if (!isOwnId(id) || !isShortText(question, LIMITS.pollQuestion) || typeof isMultiple !== "boolean") return undefined;
      if (!Array.isArray(options) || options.length < 2 || options.length > LIMITS.options) return undefined;
      if (!options.every((option) => isShortText(option, LIMITS.option))) return undefined;
      if (result !== null && !(isCounts(result) && result.length === options.length)) return undefined;
      return { type, id, question, options: options as string[], isMultiple, result };
    }
    case "votes": {
      const { votes } = message;
      if (!Array.isArray(votes) || votes.length > LIMITS.marks) return undefined;
      const isVote = (vote: unknown) => Array.isArray(vote) && vote.length === 2 && isItemId(vote[0]) && isCounts(vote[1]);
      return votes.every(isVote) ? { type, votes: votes as Array<[string, number[]]> } : undefined;
    }
    case "question":
      return isOwnId(message.id) && isShortText(message.text, LIMITS.question)
        ? { type, id: message.id, text: message.text }
        : undefined;
    case "marks": {
      const { upvoted, answered } = message;
      return isItemIds(upvoted) && isItemIds(answered) ? { type, upvoted, answered } : undefined;
    }
    default:
      return undefined;
  }
}
