import { MAX_QUEUE_SIZE, MESSAGE_RETRY_DELAY, MESSAGE_RETRY_MAX_DELAY } from "../constants.js";
import { exclusively } from "../crypto/deviceKeyManager.js";
import { loadRecord, RECORD_VERSION, saveRecord } from "../crypto/messagePayload.js";
import type { KeyStore } from "../keystore/adapters.js";
import type { Message } from "../models/message.js";
import { SDKError, StorageError } from "../utils/errors.js";
import { logger } from "../utils/logger.js";

export interface OutboxHandlers {
  isConnected(): boolean;
  /** Rejects if the message is not known to have arrived */
  send(message: Message): Promise<void>;
  onSent(message: Message): void;
  onFailed(message: Message, error: unknown, willRetry: boolean): void;
}

interface Entry {
  message: Message;
  attempts: number;
  /** Resolves once the message was tried, or cannot be tried now */
  tried: Promise<void>;
  settle: () => void;
}

/** One conversation. Its messages are sent one after the other, so none overtakes another. */
interface Lane {
  entries: Entry[];
  running: boolean;
  timer: ReturnType<typeof setTimeout> | undefined;
}

interface IndexRecord {
  version: number;
  ids: string[];
}

const INDEX = "outbox";
const entrySecret = (messageId: string) => JSON.stringify(["outbox", messageId]);

const laneOf = ({ groupId, receiverId }: Message) => JSON.stringify([groupId ?? null, receiverId ?? null]);

/**
 * Messages that the server has not confirmed yet, already encrypted. They are kept in the
 * key store, so that they survive a restart, and are tried until they arrive or are
 * refused for good.
 */
export class Outbox {
  private readonly entries = new Map<string, Entry>();
  private readonly lanes = new Map<string, Lane>();
  private stopped = false;

  private constructor(
    private readonly keyStore: KeyStore,
    readonly userId: string,
    private readonly handlers: OutboxHandlers
  ) {}

  /** Load a user's unsent messages. Nothing is sent before `resume()`. */
  static async open(keyStore: KeyStore, userId: string, handlers: OutboxHandlers): Promise<Outbox> {
    const outbox = new Outbox(keyStore, userId, handlers);
    const index = await loadRecord<IndexRecord>(keyStore, userId, INDEX);
    for (const id of index?.ids ?? []) {
      const record = await loadRecord<{ version: number; message: Message }>(
        keyStore,
        userId,
        entrySecret(id)
      );
      if (record) outbox.append(record.message);
    }
    return outbox;
  }

  get size(): number {
    return this.entries.size;
  }

  /** How many were tried and failed, and will be tried again */
  get retrying(): number {
    return [...this.entries.values()].filter(({ attempts }) => attempts > 0).length;
  }

  assertNotFull(): void {
    if (this.size >= MAX_QUEUE_SIZE) {
      throw new StorageError("Too many unsent messages", true, { limit: MAX_QUEUE_SIZE });
    }
  }

  /**
   * Save a message, then send it. `saved` rejects if it could not be saved. `tried`
   * resolves once it was tried, or has to wait; the handlers hear about the result.
   */
  add(message: Message): { saved: Promise<void>; tried: Promise<void> } {
    const saved = this.save(message);
    const tried = saved.then((entry) => entry.tried);
    tried.catch(() => {}); // Reported by `saved`
    return { saved: saved.then(() => {}), tried };
  }

  private async save(message: Message): Promise<Entry> {
    // In this order, a crash in between leaves a record that nothing refers to
    await saveRecord(this.keyStore, this.userId, entrySecret(message.id), {
      version: RECORD_VERSION,
      message,
    } as { version: number });
    const entry = this.append(message);
    try {
      await this.changeIndex((ids) => [...ids, message.id]);
    } catch (error) {
      this.drop(entry);
      throw error;
    }
    const name = laneOf(message);
    if (this.lanes.get(name)?.timer) entry.settle(); // An earlier message waits for its turn
    else void this.run(name);
    return entry;
  }

  /** Try everything now, for example after connecting. */
  resume(): void {
    for (const [name, lane] of this.lanes) {
      clearTimeout(lane.timer);
      lane.timer = undefined;
      void this.run(name);
    }
  }

  /** Do not try again before `resume()`. */
  pause(): void {
    for (const lane of this.lanes.values()) this.rest(lane);
  }

  /** Stop for good. The messages stay saved. */
  stop(): void {
    this.stopped = true;
    this.pause();
  }

  private append(message: Message): Entry {
    let settle!: () => void;
    const tried = new Promise<void>((resolve) => (settle = resolve));
    const entry: Entry = { message, attempts: 0, tried, settle };
    this.entries.set(message.id, entry);
    const name = laneOf(message);
    const lane = this.lanes.get(name) ?? { entries: [], running: false, timer: undefined };
    lane.entries.push(entry);
    this.lanes.set(name, lane);
    return entry;
  }

  /** Never throws. */
  private async run(name: string): Promise<void> {
    const lane = this.lanes.get(name);
    if (!lane || lane.running) return;
    lane.running = true;
    try {
      for (let entry = lane.entries[0]; entry; entry = lane.entries[0]) {
        if (this.stopped || !this.handlers.isConnected()) return this.rest(lane);
        const { message } = entry;
        try {
          await this.handlers.send(message);
        } catch (error) {
          // An unknown error can be temporary. Only a clear refusal ends the attempts.
          const willRetry = !(error instanceof SDKError) || error.retryable;
          logger.warn("Message failed", { messageId: message.id, attempts: ++entry.attempts, willRetry });
          if (willRetry) {
            this.rest(lane);
            if (!this.stopped && this.handlers.isConnected()) this.retryLater(name, lane, entry.attempts);
          } else {
            await this.forget(entry);
          }
          this.handlers.onFailed(message, error, willRetry);
          if (willRetry) return;
          continue;
        }
        logger.debug("Message sent", { messageId: message.id });
        await this.forget(entry);
        this.handlers.onSent(message);
      }
    } finally {
      lane.running = false;
      if (lane.entries.length === 0) this.lanes.delete(name);
    }
  }

  private retryLater(name: string, lane: Lane, attempts: number): void {
    const delay = Math.min(MESSAGE_RETRY_DELAY * 2 ** (attempts - 1), MESSAGE_RETRY_MAX_DELAY);
    lane.timer = setTimeout(() => {
      lane.timer = undefined;
      void this.run(name);
    }, delay);
  }

  /** Nothing in this lane is tried for now, so nobody should wait for it. */
  private rest(lane: Lane): void {
    clearTimeout(lane.timer);
    lane.timer = undefined;
    for (const { settle } of lane.entries) settle();
  }

  private drop(entry: Entry): void {
    const { message } = entry;
    this.entries.delete(message.id);
    const lane = this.lanes.get(laneOf(message));
    if (lane) lane.entries = lane.entries.filter((other) => other !== entry);
    entry.settle();
  }

  private async forget(entry: Entry): Promise<void> {
    this.drop(entry);
    try {
      await this.changeIndex((ids) => ids.filter((id) => id !== entry.message.id));
      await this.keyStore.deleteSecret(this.userId, entrySecret(entry.message.id));
    } catch (error) {
      // It is sent again after a restart. The recipient recognises the ID.
      logger.error("Could not remove a sent message from the outbox", error);
    }
  }

  /** Changes only what is needed, because another browser tab can have added messages. */
  private changeIndex(change: (ids: string[]) => string[]): Promise<void> {
    return exclusively(this.keyStore, JSON.stringify([INDEX, this.userId]), async () => {
      const index = await loadRecord<IndexRecord>(this.keyStore, this.userId, INDEX);
      const ids = change(index?.ids ?? []);
      await saveRecord(this.keyStore, this.userId, INDEX, { version: RECORD_VERSION, ids } as IndexRecord);
    });
  }
}
