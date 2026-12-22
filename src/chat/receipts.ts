import type { ReceiptContent } from "../crypto/messagePayload.js";
import type { OlmMessenger } from "../crypto/olmMessenger.js";
import { generateUUID } from "../crypto/uuid.js";
import type { Message } from "../models/message.js";
import type { GroupStoreAdapter, MessageStoreAdapter } from "../stores/adapters.js";
import { logger } from "../utils/logger.js";

/** What a recipient did with one of the user's messages. */
export interface MessageReceipt {
  messageId: string;
  /** The recipient. In a group, every member sends their own. */
  userId: string;
  /** When they sent the receipt, by their clock */
  timestamp: number;
}

export type ReceiptStatus = ReceiptContent["status"];

/** Receipts wait this long for others, so that reading a page of messages sends one. */
const BATCH_DELAY = 250;
const MAX_IDS = 200;

/** Collects receipts per contact, and sends them encrypted, like any 1:1 message. */
export class ReceiptSender {
  private readonly waiting = new Map<string, { senderId: string; status: ReceiptStatus; ids: Set<string> }>();
  private timer: ReturnType<typeof setTimeout> | undefined;

  constructor(
    private readonly userId: string,
    private readonly messenger: OlmMessenger,
    private readonly send: (message: Message) => Promise<void>
  ) {}

  add(status: ReceiptStatus, message: Message): void {
    const { senderId, id } = message;
    if (senderId === this.userId) return;
    const key = JSON.stringify([status, senderId]);
    const batch = this.waiting.get(key) ?? { senderId, status, ids: new Set() };
    batch.ids.add(id);
    this.waiting.set(key, batch);
    this.timer ??= setTimeout(() => void this.flush(), BATCH_DELAY);
  }

  /** Send what is waiting. Never throws, because a lost receipt harms nothing. */
  async flush(): Promise<void> {
    clearTimeout(this.timer);
    this.timer = undefined;
    const batches = [...this.waiting.values()];
    this.waiting.clear();
    for (const { senderId, status, ids } of batches) {
      const all = [...ids];
      for (let start = 0; start < all.length; start += MAX_IDS) {
        try {
          const envelope = {
            id: generateUUID(),
            senderId: this.userId,
            receiverId: senderId,
            timestamp: Date.now(),
            type: "system" as const,
          };
          const messageIds = all.slice(start, start + MAX_IDS);
          const ciphertext = await this.messenger.encryptSystem(envelope, {
            type: "system",
            kind: "receipt",
            status,
            messageIds,
          });
          await this.send({ ...envelope, ciphertext, iv: "" });
        } catch (error) {
          logger.warn("Could not send a receipt", error);
        }
      }
    }
  }
}

/** Decrypt a receipt, and keep only what its sender may confirm. */
export async function openReceipt(
  message: Message,
  userId: string,
  messenger: OlmMessenger,
  messages: MessageStoreAdapter,
  groups: GroupStoreAdapter
): Promise<{ status: ReceiptStatus; receipts: MessageReceipt[] }> {
  const { id, senderId, timestamp, ciphertext } = message;
  const receipts: MessageReceipt[] = [];
  let status!: ReceiptStatus;
  await messenger.receiveSystem(
    { id, senderId, receiverId: userId, timestamp, type: "system" },
    ciphertext,
    "receipt",
    async (content) => {
      status = content.status;
      for (const messageId of new Set(content.messageIds.slice(0, MAX_IDS))) {
        const original = await messages.findById(messageId);
        if (original?.senderId !== userId) continue;
        const isRecipient = original.groupId
          ? (await groups.findById(original.groupId))?.members.some((member) => member.id === senderId)
          : original.receiverId === senderId;
        if (isRecipient) receipts.push({ messageId, userId: senderId, timestamp: Number(timestamp) });
      }
    }
  );
  return { status, receipts };
}
