import { Buckets, TokenBucket } from "./limits.js";
import type { ClaimedKeys, DeviceKeys, KeyRequest, SignedKey } from "./protocol.js";

/**
 * Where users' public encryption keys are stored. It has the same shape as
 * `KeyDirectoryAdapter` in chatly-sdk, so an adapter written for that works here.
 */
export interface KeyDirectory {
  getDeviceKeys(userId: string): Promise<DeviceKeys | undefined>;
  /** If `identityKey` changes, delete the user's one-time keys in the same transaction. */
  putDeviceKeys(keys: DeviceKeys): Promise<void>;
  /** Must fail if `identityKey` is not the user's current one. */
  addOneTimeKeys(userId: string, identityKey: string, keys: SignedKey[]): Promise<void>;
  countOneTimeKeys(userId: string): Promise<number>;
  /** Must be atomic: two callers must never receive the same one-time key. */
  claimKeys(userId: string): Promise<ClaimedKeys | undefined>;
}

/** A refusal that is safe to explain to the client. */
export class RequestRefused extends Error {
  constructor(
    readonly code: "invalid" | "forbidden" | "locked" | "rate-limited",
    message: string,
    readonly retryAfter?: number
  ) {
    super(message);
  }
}

/** A device keeps 50, so this leaves room for a repeated upload. */
const MAX_ONE_TIME_KEYS = 200;
/** Ask for more when this many or fewer are left */
const LOW_ONE_TIME_KEYS = 10;
// Starting a session needs one key per contact, and a new one only after a reinstall
const CLAIMS_PER_CONTACT = 5;
const CLAIMS_PER_CONTACT_REFILL = 1 / 3600;

/** Answers key requests for signed-in users. */
export class KeyService {
  private readonly claims: Buckets<[TokenBucket]>;
  private readonly claimsPerContact = new Buckets<[TokenBucket]>(() => [
    new TokenBucket(CLAIMS_PER_CONTACT_REFILL, CLAIMS_PER_CONTACT),
  ]);

  constructor(
    private readonly directory: KeyDirectory,
    limits: { claimsPerSecond: number; claimBurst: number },
    /** Called when a user should upload more one-time keys */
    private readonly onLow: (userId: string) => void
  ) {
    this.claims = new Buckets(() => [new TokenBucket(limits.claimsPerSecond, limits.claimBurst)]);
  }

  /** `userId` is who is asking. They can change their own keys only. */
  async handle(userId: string, request: KeyRequest): Promise<unknown> {
    switch (request.action) {
      case "get-keys":
        return this.directory.getDeviceKeys(request.userId);
      case "put-keys":
        if (request.keys.userId !== userId) {
          throw new RequestRefused("forbidden", "You can only publish your own keys");
        }
        return this.directory.putDeviceKeys(request.keys);
      case "add-one-time-keys": {
        const count = await this.directory.countOneTimeKeys(userId);
        if (count + request.keys.length > MAX_ONE_TIME_KEYS) {
          throw new RequestRefused("forbidden", "Too many one-time keys");
        }
        return this.directory.addOneTimeKeys(userId, request.identityKey, request.keys);
      }
      case "count-one-time-keys":
        return this.directory.countOneTimeKeys(userId);
      case "claim-keys":
        return this.claim(userId, request.userId);
    }
  }

  /** Report whether a user is low on one-time keys, or has not published any. */
  async check(userId: string): Promise<void> {
    if ((await this.directory.countOneTimeKeys(userId)) <= LOW_ONE_TIME_KEYS) this.onLow(userId);
  }

  prune(): void {
    this.claims.prune();
    this.claimsPerContact.prune();
  }

  private async claim(userId: string, contactId: string): Promise<ClaimedKeys | undefined> {
    const [claims] = this.claims.get(userId);
    const retryAfter = claims.wait(1);
    if (retryAfter > 0) {
      throw new RequestRefused("rate-limited", "Too many new contacts", retryAfter);
    }
    claims.take(1);

    // Without its one-time keys, a contact can still be reached with the fallback key. So
    // someone who keeps asking gets that, and cannot use up the keys that others need.
    const [perContact] = this.claimsPerContact.get(JSON.stringify([userId, contactId]));
    if (perContact.wait(1) > 0) {
      const deviceKeys = await this.directory.getDeviceKeys(contactId);
      return deviceKeys && { deviceKeys };
    }
    const claimed = await this.directory.claimKeys(contactId);
    if (claimed?.oneTimeKey) {
      perContact.take(1);
      await this.check(contactId);
    }
    return claimed;
  }
}
