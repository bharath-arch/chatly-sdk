import { logger } from "../utils/logger.js";
import { KEY_SLOTS } from "./mediaServer.js";

const VERSION = 1;
const HEADER_LENGTH = 2;
const IV_LENGTH = 12;
/** The media server refuses much larger ones */
const MAX_LENGTH = 15_000;
/** A message can overtake the key that it is encrypted with */
const MAX_EARLY = 20;
const EARLY_LIFETIME = 10_000;

const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true });

export interface GroupDataOptions {
  groupId: string;
  userId: string;
  /** Give it to the media server, which passes it on to everyone in the call */
  send(data: Uint8Array): Promise<void>;
  /** The content comes from that person, who can run changed software, so check it */
  received(contactId: string, content: unknown): void;
}

interface Early {
  data: Uint8Array;
  at: number;
}

/**
 * Small messages to everyone in a group call. They go through the media server, which is
 * fast and does not use up the limits of the chat server.
 *
 * Everyone encrypts theirs with a key that is derived from the one for their media. LiveKit
 * encrypts messages as well, but does not say if one that arrives was encrypted.
 */
export class GroupData {
  /** By user ID and slot */
  private readonly keys = new Map<string, Array<Promise<CryptoKey> | undefined>>();
  private readonly early = new Map<string, Early[]>();
  /** The number of the last message of everyone, so that none counts twice */
  private readonly last = new Map<string, number>();
  private readonly work = new Map<string, Promise<void>>();
  private ownIndex = -1;
  private lastSent = 0;

  constructor(private readonly options: GroupDataOptions) {}

  setKey(userId: string, index: number, key: Uint8Array): void {
    const keys = this.keys.get(userId) ?? [];
    keys[index] = deriveKey(key);
    this.keys.set(userId, keys);
    if (userId === this.options.userId) {
      this.ownIndex = index;
      return;
    }
    const early = this.early.get(userId) ?? [];
    this.early.delete(userId);
    for (const { data, at } of early) if (Date.now() - at < EARLY_LIFETIME) this.receive(userId, data);
  }

  /** Someone left. They may come back with a new device. */
  forget(userId: string): void {
    this.keys.delete(userId);
    this.early.delete(userId);
  }

  /** Send something to everyone who has the user's key. In the order of the calls. */
  send(content: object): Promise<void> {
    const { userId } = this.options;
    return this.inTurn(userId, async () => {
      const index = this.ownIndex;
      const key = this.keys.get(userId)?.[index];
      if (!key) throw new Error("There is no key yet");
      // Grows also after the user left and came back
      this.lastSent = Math.max(this.lastSent + 1, Date.now());
      const iv = crypto.getRandomValues(new Uint8Array(IV_LENGTH));
      const sealed = await crypto.subtle.encrypt(
        { name: "AES-GCM", iv, additionalData: this.context(userId) },
        await key,
        encoder.encode(JSON.stringify({ number: this.lastSent, content }))
      );
      const data = new Uint8Array(HEADER_LENGTH + IV_LENGTH + sealed.byteLength);
      data.set([VERSION, index]);
      data.set(iv, HEADER_LENGTH);
      data.set(new Uint8Array(sealed), HEADER_LENGTH + IV_LENGTH);
      if (data.length > MAX_LENGTH) throw new RangeError("The message is too long for a call");
      await this.options.send(data);
    });
  }

  /** `contactId` is what the media server says. Decrypting proves that it is right. */
  receive(contactId: string, data: Uint8Array): void {
    if (contactId === this.options.userId || data.length > MAX_LENGTH) return;
    void this.inTurn(contactId, () => this.open(contactId, data)).catch(() => {
      logger.debug("Ignored a message in a group call that could not be decrypted");
    });
  }

  private async open(contactId: string, data: Uint8Array): Promise<void> {
    const [version, index] = data as unknown as [number | undefined, number | undefined];
    if (version !== VERSION || index === undefined || index >= KEY_SLOTS) return;
    const key = this.keys.get(contactId)?.[index];
    if (!key) {
      const early = this.early.get(contactId) ?? [];
      this.early.set(contactId, [...early, { data, at: Date.now() }].slice(-MAX_EARLY));
      return;
    }
    const opened = await crypto.subtle.decrypt(
      {
        name: "AES-GCM",
        iv: new Uint8Array(data.subarray(HEADER_LENGTH, HEADER_LENGTH + IV_LENGTH)),
        additionalData: this.context(contactId),
      },
      await key,
      new Uint8Array(data.subarray(HEADER_LENGTH + IV_LENGTH))
    );
    const { number, content } = JSON.parse(decoder.decode(opened)) as { number: unknown; content: unknown };
    if (typeof number !== "number" || number <= (this.last.get(contactId) ?? -Infinity)) return;
    this.last.set(contactId, number);
    this.options.received(contactId, content);
  }

  /** Ties a message to its sender and the group, so that it cannot be passed off as another's. */
  private context(senderId: string): Uint8Array<ArrayBuffer> {
    return encoder.encode(JSON.stringify(["chatly-call-data", this.options.groupId, senderId]));
  }

  private inTurn(userId: string, task: () => Promise<void>): Promise<void> {
    const result = (this.work.get(userId) ?? Promise.resolve()).then(task);
    this.work.set(userId, result.catch(() => {}));
    return result;
  }
}

/** Not the key of the media itself, so that a message can never be taken for a frame. */
async function deriveKey(key: Uint8Array): Promise<CryptoKey> {
  const material = await crypto.subtle.importKey("raw", new Uint8Array(key), "HKDF", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(), info: encoder.encode("chatly group call data v1") },
    material,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}
