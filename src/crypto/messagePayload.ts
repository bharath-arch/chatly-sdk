import type { MediaMetadata, MediaType } from "../models/mediaTypes.js";
import type { Message } from "../models/message.js";
import type { KeyStore } from "../keystore/adapters.js";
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

/** Handled inside the SDK, and never shown as a message. */
export type SystemContent = GroupKeyContent | ReceiptContent;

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

/** System messages are handled inside the SDK, and must never be shown as a message. */
export function userContent({ content, envelope }: Payload): MessageContent {
  if (content.type === "system") {
    throw new EncryptionError("This is not a user message", { messageId: envelope.id });
  }
  return content;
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
