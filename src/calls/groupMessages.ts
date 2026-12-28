/** What people in a group call tell each other, besides their media. */
export type GroupCallMessage =
  /** When the sender raised their hand, by their clock, or `null` if it is down */
  | { type: "hand"; raisedAt: number | null }
  | { type: "reaction"; emoji: string };

/** One emoji as people see it, also of several characters such as flags and families. */
const EMOJI = new RegExp("^\\p{RGI_Emoji}$", "v");
const MAX_EMOJI_LENGTH = 40;

export function isEmoji(value: unknown): value is string {
  return typeof value === "string" && value.length <= MAX_EMOJI_LENGTH && EMOJI.test(value);
}

/** Check what someone sent. Returns `undefined` if it is malformed, or from a later version. */
export function parseGroupCallMessage(value: unknown): GroupCallMessage | undefined {
  if (typeof value !== "object" || value === null) return undefined;
  const { type, raisedAt, emoji } = value as Record<string, unknown>;
  switch (type) {
    case "hand":
      return raisedAt === null || (typeof raisedAt === "number" && Number.isFinite(raisedAt)) ? { type, raisedAt } : undefined;
    case "reaction":
      return isEmoji(emoji) ? { type, emoji } : undefined;
    default:
      return undefined;
  }
}
