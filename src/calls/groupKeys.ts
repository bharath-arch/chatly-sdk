import { logger } from "../utils/logger.js";
import { KEY_SLOTS } from "./mediaServer.js";

const GROUP_KEY_BYTES = 32;
/** How long to wait until others got a new key before using it. Someone slow must not hold it up */
const DELIVERY_TIMEOUT = 3_000;
/** People often come at the same time, so one new key is made for all of them */
const COLLECT_DELAY = 300;

export interface GroupKeysOptions {
  userId: string;
  /** Send a key to someone, end-to-end encrypted. Rejects if that is not possible */
  send(contactId: string, index: number, key: Uint8Array): Promise<void>;
  /** Someone cannot hear the user, for example because their identity changed */
  failed(contactId: string, error: unknown): void;
  /** Use a key in the media connection */
  use(userId: string, index: number, key: Uint8Array): Promise<void>;
}

/**
 * The user's own key in a group call. Everyone has a random one, which encrypts what they
 * send, and which only the people in the call get.
 *
 * It is replaced when someone comes, so that they cannot decrypt what was said before, and
 * when someone goes, so that they cannot decrypt what is said afterwards.
 */
export class GroupKeys {
  private index = 0;
  private key = newKey();
  /** Those who the key that is used now was sent to */
  private holders = new Set<string>();
  private wanted = new Set<string>();
  /** Those who came again, and so lost what they had */
  private readonly newcomers = new Set<string>();
  /** Those who did not get the key that is used now */
  private failed = new Set<string>();
  private work: Promise<void> | undefined;
  private isStopped = false;

  constructor(private readonly options: GroupKeysOptions) {}

  /** Use the first key, which nobody else has. Nothing may be sent before. */
  async start(): Promise<void> {
    await this.options.use(this.options.userId, this.index, this.key);
  }

  /** Someone connected. They get a key with the next `update()`, even if they had one. */
  arrived(contactId: string): void {
    this.newcomers.add(contactId);
  }

  /**
   * Say who may hear the user from now on. Resolves when nobody else can. Also tries again
   * to reach those who did not get the key, so call it from time to time.
   */
  update(contactIds: Iterable<string>): Promise<void> {
    this.wanted = new Set(contactIds);
    this.wanted.delete(this.options.userId);
    if (this.work) return this.work; // It looks at `wanted` again before it ends
    this.retry();
    if (this.isCurrent) return Promise.resolve();
    this.work = this.replace();
    return this.work;
  }

  stop(): void {
    this.isStopped = true;
  }

  private get isCurrent(): boolean {
    return (
      this.holders.size === this.wanted.size &&
      [...this.wanted].every((id) => this.holders.has(id) && !this.newcomers.has(id))
    );
  }

  private async replace(): Promise<void> {
    try {
      while (!this.isStopped) {
        await wait(COLLECT_DELAY);
        if (this.isCurrent || this.isStopped) return;
        const index = (this.index + 1) % KEY_SLOTS;
        const key = newKey();
        const recipients = new Set(this.wanted);
        for (const id of recipients) this.newcomers.delete(id);
        const failed = new Set<string>();
        const sent = Promise.all([...recipients].map((id) => this.send(id, index, key, failed)));
        await Promise.race([sent, wait(DELIVERY_TIMEOUT)]);
        if (this.isStopped) return;
        await this.options.use(this.options.userId, index, key);
        Object.assign(this, { index, key, holders: recipients, failed });
      }
    } finally {
      // Here and not in `finally()` of the promise, so that no update falls in between
      this.work = undefined;
    }
  }

  /** The key was made for them too, so they can still get it. */
  private retry(): void {
    const { index, key, failed } = this;
    for (const id of [...failed]) {
      failed.delete(id);
      if (this.wanted.has(id) && this.holders.has(id)) void this.send(id, index, key, failed);
    }
  }

  private async send(contactId: string, index: number, key: Uint8Array, failed: Set<string>): Promise<void> {
    try {
      await this.options.send(contactId, index, key);
    } catch (error) {
      logger.warn("Could not send a key for a group call", error);
      failed.add(contactId);
      this.options.failed(contactId, error);
    }
  }
}

function newKey(): Uint8Array {
  return crypto.getRandomValues(new Uint8Array(GROUP_KEY_BYTES));
}

function wait(delay: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, delay));
}
