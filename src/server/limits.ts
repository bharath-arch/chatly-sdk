import { isIP } from "node:net";

/** All limits. Set one to `Infinity` to turn it off. */
export interface RateLimits {
  /** Messages per second that a user may send, over all their connections. Default: 10 */
  messagesPerSecond: number;
  /** How many a user may send at once after a quiet period. Default: 100 */
  messageBurst: number;
  /** The same in bytes of message content. Default: 512 KiB, at once 8 MiB */
  bytesPerSecond: number;
  byteBurst: number;
  /**
   * Other requests per second on one connection. Going over slows the connection down
   * and does not close it. Default: 100, at once 600, which is enough to start a group of
   * 256
   */
  requestsPerSecond: number;
  requestBurst: number;
  /** New contacts per second, by claiming their keys. Default: 1, at once 300 */
  claimsPerSecond: number;
  claimBurst: number;
  /** Connections that a user may have open. Default: 10 */
  connectionsPerUser: number;
  /** New connections per second from one address. Default: 1, at once 60 */
  connectsPerSecond: number;
  connectBurst: number;
}

const DEFAULT_LIMITS: RateLimits = {
  messagesPerSecond: 10,
  messageBurst: 100,
  bytesPerSecond: 512 * 1024,
  byteBurst: 8 * 1024 * 1024,
  requestsPerSecond: 100,
  requestBurst: 600,
  claimsPerSecond: 1,
  claimBurst: 300,
  connectionsPerUser: 10,
  connectsPerSecond: 1,
  connectBurst: 60,
};

export function resolveLimits(limits: Partial<RateLimits> = {}): RateLimits {
  const resolved = { ...DEFAULT_LIMITS };
  for (const name of Object.keys(limits) as Array<keyof RateLimits>) {
    const value = limits[name];
    if (value === undefined) continue;
    // A typo or a NaN must not quietly turn a limit off
    if (!(name in DEFAULT_LIMITS)) throw new TypeError(`Unknown limit: ${name}`);
    if (typeof value !== "number" || !(value > 0)) {
      throw new TypeError(`The limit ${name} must be a number above 0`);
    }
    resolved[name] = value;
  }
  return resolved;
}

/** Allows `burst` at once, and refills at `perSecond`. */
export class TokenBucket {
  private tokens: number;
  private updated = performance.now();

  constructor(
    private readonly perSecond: number,
    private readonly burst: number
  ) {
    this.tokens = burst;
  }

  /** Milliseconds until `cost` is available; 0 if it is now. */
  wait(cost: number): number {
    if (this.burst === Infinity || this.perSecond === Infinity) return 0;
    this.refill();
    // Something larger than the whole bucket would otherwise wait forever
    const missing = Math.min(cost, this.burst) - this.tokens;
    return missing <= 0 ? 0 : Math.ceil((missing / this.perSecond) * 1000);
  }

  take(cost: number): void {
    this.refill();
    this.tokens = Math.max(0, this.tokens - cost);
  }

  /** Whether it is as good as new, so that it need not be remembered. */
  get isFull(): boolean {
    this.refill();
    return this.tokens >= this.burst;
  }

  private refill(): void {
    if (this.burst === Infinity) return;
    const now = performance.now();
    this.tokens = Math.min(this.burst, this.tokens + ((now - this.updated) / 1000) * this.perSecond);
    this.updated = now;
  }
}

/** One set of buckets per key, such as a user. Kept when a user disconnects. */
export class Buckets<T extends TokenBucket[]> {
  private readonly buckets = new Map<string, T>();

  constructor(private readonly create: () => T) {}

  get(key: string): T {
    let buckets = this.buckets.get(key);
    if (!buckets) this.buckets.set(key, (buckets = this.create()));
    return buckets;
  }

  /** Forget the keys that have been quiet for a while. */
  prune(): void {
    for (const [key, buckets] of this.buckets) {
      if (buckets.every((bucket) => bucket.isFull)) this.buckets.delete(key);
    }
  }

  get size(): number {
    return this.buckets.size;
  }
}

/**
 * What to count connections by. An IPv6 user usually has a whole /64 network, so counting
 * single addresses would not limit them.
 */
export function addressKey(address: string): string {
  const plain = address.replace(/^::ffff:(?=\d+\.)/i, "").replace(/%.*$/, "");
  if (isIP(plain) !== 6) return plain;
  const [head = "", tail] = plain.toLowerCase().split("::");
  const start = head === "" ? [] : head.split(":");
  const end = !tail ? [] : tail.split(":");
  const groups =
    tail === undefined ? start : [...start, ...Array(8 - start.length - end.length).fill("0"), ...end];
  return `${groups.slice(0, 4).map((group) => group.replace(/^0+(?=.)/, "")).join(":")}::/64`;
}

/** Whether an address is local, which usually means that a reverse proxy connected. */
export function isLocalAddress(address: string): boolean {
  const plain = address.replace(/^::ffff:(?=\d+\.)/i, "").toLowerCase();
  return (
    /^(127\.|10\.|192\.168\.|169\.254\.|172\.(1[6-9]|2\d|3[01])\.)/.test(plain) ||
    plain === "::1" ||
    /^f[cd][0-9a-f]{2}:/.test(plain) ||
    /^fe[89ab][0-9a-f]:/.test(plain)
  );
}
