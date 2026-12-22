import type { LocalIdentity } from "../models/user.js";
import type { KeyStore } from "./adapters.js";

/**
 * Keeps identities in memory only. For tests and demos: every key is lost when
 * the process exits, and messages encrypted to it can no longer be read.
 */
export class InMemoryKeyStore implements KeyStore {
  private identities = new Map<string, LocalIdentity>();

  async save(identity: LocalIdentity): Promise<void> {
    this.identities.set(identity.userId, { ...identity });
  }

  async load(userId: string): Promise<LocalIdentity | undefined> {
    const identity = this.identities.get(userId);
    return identity && { ...identity };
  }

  async delete(userId: string): Promise<void> {
    this.identities.delete(userId);
  }
}
