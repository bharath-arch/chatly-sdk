/**
 * The frames that clients and the server exchange, as JSON text. The client side is
 * `src/transport/websocketClient.ts` in chatly-sdk.
 *
 * A connection starts with `auth`, and nothing else is accepted before `ready`.
 */

/** An encrypted message. The server can read who it is from and to, not what it says. */
export interface RelayMessage {
  id: string;
  senderId: string;
  receiverId?: string;
  groupId?: string;
  ciphertext: string;
  iv: string;
  timestamp: number;
  type: "text" | "media";
  media?: RelayMedia;
}

export interface RelayMedia {
  type: string;
  data?: string;
  metadata: { filename: string; mimeType: string; size: number };
  storage?: string;
  storageKey?: string;
  url?: string;
}

export type ClientFrame =
  | { type: "auth"; token: string }
  | { type: "message"; message: RelayMessage }
  /** The client has stored a message, so the server can drop it */
  | { type: "received"; id: string; senderId: string }
  /** Replaces the users whose presence this connection follows */
  | { type: "watch"; userIds: string[] }
  | { type: "ping" };

export type ErrorCode = "invalid" | "forbidden" | "rate-limited" | "queue-full" | "internal";

export type ServerFrame =
  | { type: "ready"; userId: string }
  | { type: "message"; message: RelayMessage }
  /** A message is safely queued for everyone it is for */
  | { type: "sent"; id: string }
  | { type: "presence"; userId: string; online: boolean }
  /**
   * `id` is the message that was refused, if it was about one. `retryAfter` comes with
   * "rate-limited", in milliseconds.
   */
  | { type: "error"; code: ErrorCode; message: string; id?: string; retryAfter?: number }
  | { type: "pong" };

export const CLOSE_INVALID = 4000;
export const CLOSE_UNAUTHORIZED = 4001;
export const CLOSE_TOO_MANY_CONNECTIONS = 4002;

export const MAX_WATCHED_USERS = 1000;
const MAX_ID_LENGTH = 255;
const MAX_TOKEN_LENGTH = 16 * 1024;
/** Only the 3.0 formats, so that plaintext or 2.x messages never pass through */
const CIPHERTEXT = /^chatly3g?\./;

/** Thrown for a frame that does not follow the protocol. The message is safe to send back. */
export class InvalidFrame extends Error {
  constructor(
    message: string,
    readonly id?: string
  ) {
    super(message);
  }
}

type Fields = Record<string, unknown>;

function isFields(value: unknown): value is Fields {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isId(value: unknown): value is string {
  return typeof value === "string" && value.length > 0 && value.length <= MAX_ID_LENGTH;
}

export function parseClientFrame(text: string): ClientFrame {
  let frame: unknown;
  try {
    frame = JSON.parse(text);
  } catch {
    throw new InvalidFrame("Not JSON");
  }
  if (!isFields(frame)) throw new InvalidFrame("Not an object");

  switch (frame.type) {
    case "ping":
      return { type: "ping" };
    case "auth":
      if (typeof frame.token !== "string" || frame.token.length > MAX_TOKEN_LENGTH) {
        throw new InvalidFrame("Invalid token");
      }
      return { type: "auth", token: frame.token };
    case "received":
      if (!isId(frame.id) || !isId(frame.senderId)) throw new InvalidFrame("Invalid receipt");
      return { type: "received", id: frame.id, senderId: frame.senderId };
    case "watch":
      if (
        !Array.isArray(frame.userIds) ||
        frame.userIds.length > MAX_WATCHED_USERS ||
        !frame.userIds.every(isId)
      ) {
        throw new InvalidFrame("Invalid user IDs");
      }
      return { type: "watch", userIds: frame.userIds };
    case "message":
      return { type: "message", message: parseMessage(frame.message) };
    default:
      throw new InvalidFrame("Unknown frame type");
  }
}

/** Copies the known fields only, so nothing unexpected is stored or relayed. */
function parseMessage(value: unknown): RelayMessage {
  if (!isFields(value) || !isId(value.id)) throw new InvalidFrame("Invalid message ID");
  const { id, senderId, receiverId, groupId, ciphertext, iv, timestamp, type, media } = value;
  const check: (ok: boolean, what: string) => asserts ok = (ok, what) => {
    if (!ok) throw new InvalidFrame(`Invalid ${what}`, id as string);
  };

  check(isId(senderId), "sender");
  const isDirect = isId(receiverId) && groupId == null;
  const isGroup = isId(groupId) && receiverId == null;
  check(isDirect || isGroup, "recipient");
  check(typeof ciphertext === "string" && CIPHERTEXT.test(ciphertext), "ciphertext");
  check(iv === "", "iv");
  check(typeof timestamp === "number" && Number.isSafeInteger(timestamp), "timestamp");
  check(type === "text" || type === "media", "type");
  check((type === "media") === (media != null), "media");

  return {
    id: id as string,
    senderId,
    ...(isDirect ? { receiverId: receiverId as string } : { groupId: groupId as string }),
    ciphertext,
    iv: "",
    timestamp,
    type,
    ...(media != null && { media: parseMedia(media, check) }),
  };
}

function parseMedia(
  value: unknown,
  check: (ok: boolean, what: string) => asserts ok
): RelayMedia {
  check(isFields(value) && isFields(value.metadata), "media");
  const { type, data, storage, storageKey, url } = value;
  const { filename, mimeType, size } = value.metadata as Fields;
  check(
    typeof type === "string" &&
      typeof filename === "string" &&
      typeof mimeType === "string" &&
      typeof size === "number" &&
      [data, storage, storageKey, url].every((field) => field == null || typeof field === "string"),
    "media"
  );
  return {
    type: type as string,
    metadata: { filename: filename as string, mimeType: mimeType as string, size: size as number },
    ...(data != null && { data: data as string }),
    ...(storage != null && { storage: storage as string }),
    ...(storageKey != null && { storageKey: storageKey as string }),
    ...(url != null && { url: url as string }),
  };
}
