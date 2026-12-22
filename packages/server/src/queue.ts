import type { RelayMessage } from "./protocol.js";

/**
 * Holds messages until each recipient confirms that they stored them.
 *
 * A message is identified by its sender and ID, because senders choose the IDs.
 */
export interface MessageQueue {
  /**
   * Add a message for a user. Must not resolve before it is stored as durably as you
   * need, because the sender is then told that it was sent. Adding a waiting message
   * again must change nothing. Throw `QueueFullError` to refuse it.
   */
  add(userId: string, message: RelayMessage): Promise<void>;
  /** Add a group message for every member at once. Without this, `add()` runs for each. */
  addToAll?(userIds: string[], message: RelayMessage): Promise<void>;
  /** A user's waiting messages, oldest first. */
  list(userId: string): Promise<RelayMessage[]>;
  remove(userId: string, senderId: string, messageId: string): Promise<void>;
}

export class QueueFullError extends Error {
  constructor() {
    super("The recipient's queue is full");
  }
}

/** Keeps messages in memory. Waiting messages are lost when the process stops. */
export class InMemoryQueue implements MessageQueue {
  private readonly users = new Map<string, Map<string, RelayMessage>>();
  private readonly maxPerUser: number;
  private readonly maxTotalSize: number;
  private readonly maxSizePerSender: number;
  private readonly senderSizes = new Map<string, number>();
  private totalSize = 0;
  /** How many queues hold each message, because a group message is stored only once */
  private readonly references = new Map<RelayMessage, number>();

  /**
   * Sizes are in characters of message content. `maxSizePerSender` keeps one sender from
   * using up the space for everyone.
   */
  constructor(
    options: { maxPerUser?: number; maxTotalSize?: number; maxSizePerSender?: number } = {}
  ) {
    this.maxPerUser = options.maxPerUser ?? 10_000;
    this.maxTotalSize = options.maxTotalSize ?? 256 * 1024 * 1024;
    this.maxSizePerSender = options.maxSizePerSender ?? 16 * 1024 * 1024;
  }

  async add(userId: string, message: RelayMessage): Promise<void> {
    const messages = this.users.get(userId) ?? new Map<string, RelayMessage>();
    const key = keyOf(message.senderId, message.id);
    if (messages.has(key)) return;
    const references = this.references.get(message) ?? 0;
    const size = references === 0 ? sizeOf(message) : 0;
    const senderSize = this.senderSizes.get(message.senderId) ?? 0;
    if (
      messages.size >= this.maxPerUser ||
      this.totalSize + size > this.maxTotalSize ||
      senderSize + size > this.maxSizePerSender
    ) {
      throw new QueueFullError();
    }
    messages.set(key, message);
    this.users.set(userId, messages);
    this.references.set(message, references + 1);
    this.totalSize += size;
    this.senderSizes.set(message.senderId, senderSize + size);
  }

  async list(userId: string): Promise<RelayMessage[]> {
    return [...(this.users.get(userId)?.values() ?? [])];
  }

  async remove(userId: string, senderId: string, messageId: string): Promise<void> {
    const messages = this.users.get(userId);
    const key = keyOf(senderId, messageId);
    const message = messages?.get(key);
    if (!messages || !message) return;
    messages.delete(key);
    const references = this.references.get(message)! - 1;
    if (references > 0) {
      this.references.set(message, references);
    } else {
      this.references.delete(message);
      const size = sizeOf(message);
      this.totalSize -= size;
      const senderSize = this.senderSizes.get(senderId)! - size;
      if (senderSize > 0) this.senderSizes.set(senderId, senderSize);
      else this.senderSizes.delete(senderId);
    }
    if (messages.size === 0) this.users.delete(userId);
  }
}

export function keyOf(senderId: string, messageId: string): string {
  return JSON.stringify([senderId, messageId]);
}

/** Includes a fixed amount for the fields, so that tiny messages count too. */
export function sizeOf(message: RelayMessage): number {
  return 1024 + message.ciphertext.length + (message.media?.data?.length ?? 0);
}
