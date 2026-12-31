/**
 * The frames that clients and the server exchange, as JSON text. The client side is
 * `src/transport/websocketClient.ts` in chatly-sdk.
 *
 * A connection starts with `auth`, and nothing else is accepted before `ready`.
 */

import { MAX_LINK_LIFETIME, parseGroupCallControl } from "./groupCalls.js";
import type { GroupCallRequest } from "./groupCalls.js";

/** An encrypted message. The server can read who it is from and to, not what it says. */
export interface RelayMessage {
  id: string;
  senderId: string;
  receiverId?: string;
  groupId?: string;
  ciphertext: string;
  iv: string;
  timestamp: number;
  /** "system" is between two devices, such as a delivery receipt, and not shown to users */
  type: "text" | "media" | "system";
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

/** A public key with its signature. The server stores these and cannot misuse them. */
export interface SignedKey {
  key: string;
  signature: string;
}

export interface DeviceKeys {
  userId: string;
  identityKey: string;
  signingKey: string;
  signature: string;
  fallbackKey: SignedKey;
}

export interface ClaimedKeys {
  deviceKeys: DeviceKeys;
  oneTimeKey?: SignedKey;
}

/** Requests that get a `response`. */
export type ServerRequest =
  | KeyRequest
  /** Which STUN and TURN servers to use for a call */
  | { action: "get-ice-servers" }
  | GroupCallRequest;

/** The last three are always about the sender's own keys. */
export type KeyRequest =
  | { action: "get-keys"; userId: string }
  | { action: "claim-keys"; userId: string }
  | { action: "put-keys"; keys: DeviceKeys }
  | { action: "add-one-time-keys"; identityKey: string; keys: SignedKey[] }
  | { action: "count-one-time-keys" };

const KEY_ACTIONS = ["get-keys", "claim-keys", "put-keys", "add-one-time-keys", "count-one-time-keys"];

export function isKeyRequest(request: ServerRequest): request is KeyRequest {
  return KEY_ACTIONS.includes(request.action);
}

export type ClientFrame =
  | { type: "auth"; token: string }
  | { type: "message"; message: RelayMessage }
  /** The client has stored a message, so the server can drop it */
  | { type: "received"; id: string; senderId: string }
  /** Replaces the users whose presence this connection follows */
  | { type: "watch"; userIds: string[] }
  | { type: "request"; id: string; request: ServerRequest }
  | { type: "ping" };

export type ErrorCode = "invalid" | "forbidden" | "locked" | "rate-limited" | "queue-full" | "internal";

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
  | { type: "response"; id: string; result: unknown }
  | { type: "response"; id: string; error: { code: ErrorCode; message: string; retryAfter?: number } }
  /** The user should upload more one-time keys */
  | { type: "keys-low" }
  | { type: "pong" };

export const CLOSE_INVALID = 4000;
export const CLOSE_UNAUTHORIZED = 4001;
export const CLOSE_TOO_MANY_CONNECTIONS = 4002;

export const MAX_WATCHED_USERS = 1000;
const MAX_ID_LENGTH = 255;
const MAX_KEYS_PER_REQUEST = 100;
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

/** 32-byte keys and 64-byte signatures, in base64 without padding */
const KEY = /^[A-Za-z0-9+/]{43}$/;
const SIGNATURE = /^[A-Za-z0-9+/]{86}$/;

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
    case "request":
      if (!isId(frame.id)) throw new InvalidFrame("Invalid request ID");
      return { type: "request", id: frame.id, request: parseRequest(frame.id, frame.request) };
    default:
      throw new InvalidFrame("Unknown frame type");
  }
}

function parseRequest(id: string, value: unknown): ServerRequest {
  const invalid = () => new InvalidFrame("Invalid request", id);
  if (!isFields(value)) throw invalid();
  switch (value.action) {
    case "get-keys":
    case "claim-keys":
      if (!isId(value.userId)) throw invalid();
      return { action: value.action, userId: value.userId };
    case "put-keys":
      return { action: "put-keys", keys: parseDeviceKeys(value.keys, invalid) };
    case "add-one-time-keys": {
      const { identityKey, keys } = value;
      if (!isKey(identityKey) || !Array.isArray(keys) || keys.length > MAX_KEYS_PER_REQUEST) {
        throw invalid();
      }
      return {
        action: "add-one-time-keys",
        identityKey,
        keys: keys.map((key) => parseSignedKey(key, invalid)),
      };
    }
    case "count-one-time-keys":
      return { action: "count-one-time-keys" };
    case "get-ice-servers":
      return { action: "get-ice-servers" };
    case "join-group-call":
    case "get-group-call":
      if (!isId(value.groupId)) throw invalid();
      return { action: value.action, groupId: value.groupId };
    case "control-group-call": {
      const control = parseGroupCallControl(value.control, isId);
      if (!isId(value.groupId) || !control) throw invalid();
      return { action: value.action, groupId: value.groupId, control };
    }
    case "join-breakout":
      if (!isId(value.groupId) || !isId(value.roomId)) throw invalid();
      return { action: value.action, groupId: value.groupId, roomId: value.roomId };
    case "create-call-link": {
      const { action, groupId, lifetime } = value;
      if (!isId(groupId)) throw invalid();
      if (lifetime === undefined) return { action, groupId };
      if (typeof lifetime !== "number" || !(lifetime > 0 && lifetime <= MAX_LINK_LIFETIME)) throw invalid();
      return { action, groupId, lifetime };
    }
    case "get-call-links":
      if (!isId(value.groupId)) throw invalid();
      return { action: value.action, groupId: value.groupId };
    case "revoke-call-link":
      if (!isId(value.groupId) || !isId(value.linkId)) throw invalid();
      return { action: value.action, groupId: value.groupId, linkId: value.linkId };
    case "knock":
      if (!isId(value.linkId) || !isName(value.name)) throw invalid();
      return { action: value.action, linkId: value.linkId, name: value.name };
    default:
      throw invalid();
  }
}

/** One line, without the characters that reverse the text after them. */
function isName(value: unknown): value is string {
  return typeof value === "string" && value.trim() !== "" && value.length <= 80 && !/[\p{Cc}\u2028\u2029\u200E\u200F\u202A-\u202E\u2066-\u2069]/u.test(value);
}

function isKey(value: unknown): value is string {
  return typeof value === "string" && KEY.test(value);
}

function isSignature(value: unknown): value is string {
  return typeof value === "string" && SIGNATURE.test(value);
}

function parseSignedKey(value: unknown, invalid: () => InvalidFrame): SignedKey {
  if (!isFields(value) || !isKey(value.key) || !isSignature(value.signature)) throw invalid();
  return { key: value.key, signature: value.signature };
}

/** Checks the form only. Whoever uses the keys verifies the signatures. */
function parseDeviceKeys(value: unknown, invalid: () => InvalidFrame): DeviceKeys {
  if (!isFields(value)) throw invalid();
  const { userId, identityKey, signingKey, signature } = value;
  if (!isId(userId) || !isKey(identityKey) || !isKey(signingKey) || !isSignature(signature)) {
    throw invalid();
  }
  const fallbackKey = parseSignedKey(value.fallbackKey, invalid);
  return { userId, identityKey, signingKey, signature, fallbackKey };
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
  check(type === "text" || type === "media" || (type === "system" && isDirect), "type");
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
