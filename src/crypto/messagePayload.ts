import { MediaType, SUPPORTED_MIME_TYPES } from "../models/mediaTypes.js";
import type { MediaMetadata } from "../models/mediaTypes.js";
import type { Message } from "../models/message.js";
import type { KeyStore } from "../keystore/adapters.js";
import { isCallId, parseCallSignal } from "../calls/signals.js";
import type { CallSignal } from "../calls/signals.js";
import { EncryptionError } from "../utils/errors.js";
import type { MediaKey } from "./mediaCipher.js";

const PROTOCOL_VERSION = 3;
export const RECORD_VERSION = 1;

export const encoder = new TextEncoder();
export const decoder = new TextDecoder("utf-8", { fatal: true });

export interface MediaContent {
  type: "media";
  text: string;
  media: { type: MediaType; metadata: MediaMetadata; key: MediaKey };
}

/** What a user writes. */
export type MessageContent = { type: "text"; text: string } | MediaContent;

/** Lets a member read one sender's group messages. Only ever sent inside a 1:1 message. */
export interface GroupKeyContent {
  type: "system";
  kind: "group-key";
  groupId: string;
  sessionId: string;
  sessionKey: string;
}

/** Tells a sender what happened to their messages. */
export interface ReceiptContent {
  type: "system";
  kind: "receipt";
  status: "delivered" | "read";
  messageIds: string[];
}

/** Sets up a call. Encrypted with a session of that call, see `docs/adr/0002-calls.md`. */
export interface CallContent {
  type: "system";
  kind: "call";
  callId: string;
  signal: CallSignal;
}

/** Handled inside the SDK, and never shown as a message. */
export type SystemContent = GroupKeyContent | ReceiptContent | CallContent;

/** The unencrypted fields of a message. */
interface BaseEnvelope {
  id: string;
  senderId: string;
  timestamp: number;
  type: Message["type"];
}
export type DirectEnvelope = BaseEnvelope & { receiverId: string };
export type GroupEnvelope = BaseEnvelope & { groupId: string };
type Envelope = BaseEnvelope & { receiverId?: string; groupId?: string };

/** What is actually encrypted: the content, plus a copy of the envelope to check. */
export interface Payload {
  version: number;
  envelope: Envelope;
  content: MessageContent | SystemContent;
}

export function createPayload(envelope: Envelope, content: Payload["content"]): Payload {
  return { version: PROTOCOL_VERSION, envelope, content };
}

export function encodePayload(payload: Payload): Uint8Array {
  return encoder.encode(JSON.stringify(payload));
}

/** Reject a message that was replayed or redirected under a different envelope. */
export function checkPayload(payload: Payload, envelope: Envelope): void {
  if (payload.version !== PROTOCOL_VERSION) {
    throw new EncryptionError("Unsupported message version", { messageId: envelope.id });
  }
  const inner = payload.envelope;
  const matches =
    inner.id === envelope.id &&
    inner.senderId === envelope.senderId &&
    inner.receiverId === envelope.receiverId &&
    inner.groupId === envelope.groupId &&
    inner.type === envelope.type &&
    payload.content.type === envelope.type &&
    // Databases often return 64-bit integers as strings
    inner.timestamp === Number(envelope.timestamp);
  if (!matches) {
    throw new EncryptionError("The message does not match its envelope", { messageId: envelope.id });
  }
}

export function parsePayload(plaintext: Uint8Array, envelope: Envelope): Payload {
  try {
    const payload = JSON.parse(decoder.decode(plaintext)) as Payload;
    checkPayload(payload, envelope);
    return payload;
  } catch (error) {
    if (error instanceof EncryptionError) throw error;
    throw new EncryptionError("The decrypted message is malformed", { messageId: envelope.id });
  }
}

// Encryption shows who wrote the content, not that it is well-formed: a contact can run
// changed software. Everything below checks what they sent.

const isText = (value: unknown): value is string => typeof value === "string";
const isAmount = (value: unknown) => typeof value === "number" && Number.isFinite(value) && value >= 0;
const isOptional = (value: unknown, check: (value: unknown) => boolean) => value == null || check(value);

function malformed(messageId: string): EncryptionError {
  return new EncryptionError("The content of the message is malformed", { messageId });
}

/** The type and details of a file, safe to show and to pass on as text. */
function checkMedia({ type, metadata, key }: MediaContent["media"], messageId: string): MediaContent["media"] {
  const { filename, mimeType, size, width, height, duration, thumbnail } = metadata;
  if (
    ![type, filename, mimeType, key.key, key.iv, key.hash].every(isText) ||
    !isAmount(size) ||
    ![width, height, duration].every((value) => isOptional(value, isAmount)) ||
    !isOptional(thumbnail, isText)
  ) {
    throw malformed(messageId);
  }
  // A "picture" of type text/html or SVG could run a script if the app opens it. Whatever
  // does not match its type is still delivered, as a file that browsers do not open.
  const plainType = mimeType.split(";", 1)[0]!;
  const isKnown =
    Object.values(MediaType).includes(type) && SUPPORTED_MIME_TYPES[type].includes(plainType);
  return {
    type: isKnown ? type : MediaType.DOCUMENT,
    metadata: {
      ...metadata,
      filename: filename.replace(/[/\\\0]/g, "_"), // Not a path, in case an app saves under it
      mimeType: isKnown ? plainType : "application/octet-stream",
    },
    key,
  };
}

/** System messages are handled inside the SDK, and must never be shown as a message. */
export function userContent({ content, envelope }: Payload): MessageContent {
  if (content.type === "system") {
    throw new EncryptionError("This is not a user message", { messageId: envelope.id });
  }
  if (!isText(content.text)) throw malformed(envelope.id);
  if (content.type !== "media") return content;
  if (!content.media?.metadata || !content.media.key) throw malformed(envelope.id);
  return { ...content, media: checkMedia(content.media, envelope.id) };
}

/** The content of a system message of one of the expected kinds. */
export function systemContent<Kind extends SystemContent["kind"]>(
  { content, envelope }: Payload,
  kinds: readonly Kind[]
): Extract<SystemContent, { kind: Kind }> {
  if (content.type !== "system" || !(kinds as readonly string[]).includes(content.kind)) {
    throw new EncryptionError("This is another kind of message", { messageId: envelope.id });
  }
  if (content.kind === "call") {
    const signal = parseCallSignal(content.signal);
    if (!isCallId(content.callId) || !signal) throw malformed(envelope.id);
    const { type, kind, callId } = content;
    return { type, kind, callId, signal } as Extract<SystemContent, { kind: Kind }>;
  }
  const isValid =
    content.kind === "receipt"
      ? ["delivered", "read"].includes(content.status) &&
        Array.isArray(content.messageIds) &&
        content.messageIds.every(isText)
      : [content.groupId, content.sessionId, content.sessionKey].every(isText);
  if (!isValid) throw malformed(envelope.id);
  return content as Extract<SystemContent, { kind: Kind }>;
}

export async function saveRecord(
  keyStore: KeyStore,
  userId: string,
  name: string,
  record: { version: number }
): Promise<void> {
  await keyStore.saveSecret(userId, name, encoder.encode(JSON.stringify(record)));
}

export async function loadRecord<T extends { version: number }>(
  keyStore: KeyStore,
  userId: string,
  name: string
): Promise<T | undefined> {
  const bytes = await keyStore.loadSecret(userId, name);
  if (!bytes) return undefined;
  let record: T | undefined;
  try {
    record = JSON.parse(decoder.decode(bytes)) as T;
  } catch {
    // Reported below, without the parser's message, which can quote the input
  }
  if (record?.version !== RECORD_VERSION) {
    throw new EncryptionError("A stored encryption record cannot be read", { userId });
  }
  return record;
}
