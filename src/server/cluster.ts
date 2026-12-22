/**
 * Connects several servers. `user:<id>` channels tell the servers that a user is connected
 * to that something happened, and `presence:<id>` channels carry "online" or "offline".
 */
export interface Cluster {
  /** Resolves once everything that is published from now on arrives */
  subscribe(channel: string, listener: (data: string) => void): Promise<void>;
  unsubscribe(channel: string): Promise<void>;
  publish(channel: string, data: string): Promise<void>;
  /**
   * Say that a user is connected to this server, for the next `ttl` ms unless repeated.
   * Must publish "online" on the presence channel if they were not connected anywhere.
   */
  join(userId: string, ttl: number): Promise<void>;
  /** The opposite. Must publish "offline" if they are not connected anywhere else. */
  leave(userId: string): Promise<void>;
  isOnline(userId: string): Promise<boolean>;
  /** Called when events may have been missed, such as after losing the connection */
  onResync(listener: () => void): void;
}

/**
 * Brings something outside, such as a subscription, in line with what is wanted now. Runs
 * one step at a time per key, so that quick changes cannot finish in the wrong order.
 */
export class Reconciler {
  private readonly running = new Map<string, Promise<void>>();
  private readonly active = new Set<string>();

  constructor(
    private readonly isWanted: (key: string) => boolean,
    private readonly start: (key: string) => Promise<void>,
    private readonly stop: (key: string) => Promise<void>
  ) {}

  update(key: string): Promise<void> {
    const step = (this.running.get(key) ?? Promise.resolve()).then(async () => {
      const wanted = this.isWanted(key);
      if (wanted === this.active.has(key)) return;
      if (wanted) {
        await this.start(key);
        this.active.add(key);
      } else {
        await this.stop(key);
        this.active.delete(key);
      }
    });
    const settled = step.catch(() => {}).then(() => {
      if (this.running.get(key) === settled) this.running.delete(key);
    });
    this.running.set(key, settled);
    return step;
  }

  async idle(): Promise<void> {
    while (this.running.size > 0) await Promise.all(this.running.values());
  }
}
