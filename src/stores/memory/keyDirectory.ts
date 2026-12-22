import type { ClaimedKeys, DeviceKeys, SignedKey } from "../../models/deviceKeys.js";
import { StorageError } from "../../utils/errors.js";
import type { KeyDirectoryAdapter } from "../adapters.js";

interface Entry {
  deviceKeys: DeviceKeys;
  oneTimeKeys: SignedKey[];
}

/** For tests and demos. */
export class InMemoryKeyDirectory implements KeyDirectoryAdapter {
  private entries = new Map<string, Entry>();

  async getDeviceKeys(userId: string): Promise<DeviceKeys | undefined> {
    return structuredClone(this.entries.get(userId)?.deviceKeys);
  }

  async putDeviceKeys(keys: DeviceKeys): Promise<void> {
    const current = this.entries.get(keys.userId);
    const sameIdentity = current?.deviceKeys.identityKey === keys.identityKey;
    this.entries.set(keys.userId, {
      deviceKeys: structuredClone(keys),
      oneTimeKeys: sameIdentity ? current.oneTimeKeys : [],
    });
  }

  async addOneTimeKeys(userId: string, identityKey: string, keys: SignedKey[]): Promise<void> {
    const entry = this.entries.get(userId);
    if (entry?.deviceKeys.identityKey !== identityKey) {
      throw new StorageError("One-time keys do not belong to the current identity", false, { userId });
    }
    entry.oneTimeKeys.push(...structuredClone(keys));
  }

  async countOneTimeKeys(userId: string): Promise<number> {
    return this.entries.get(userId)?.oneTimeKeys.length ?? 0;
  }

  async claimKeys(userId: string): Promise<ClaimedKeys | undefined> {
    const entry = this.entries.get(userId);
    if (!entry) return undefined;
    const deviceKeys = structuredClone(entry.deviceKeys);
    const oneTimeKey = entry.oneTimeKeys.shift();
    return oneTimeKey ? { deviceKeys, oneTimeKey } : { deviceKeys };
  }
}
