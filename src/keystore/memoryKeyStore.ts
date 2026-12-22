import type { LocalIdentity } from "../models/user.js";
import type { KeyStore } from "./adapters.js";

/**
 * Keeps identities in memory only. For tests and demos: every key is lost when
 * the process exits, and messages encrypted to it can no longer be read.
 */
export class InMemoryKeyStore implements KeyStore {
  private identities = new Map<string, LocalIdentity>();
  private secrets = new Map<string, Map<string, Uint8Array>>();

  async save(identity: LocalIdentity): Promise<void> {
    this.identities.set(identity.userId, { ...identity });
  }

  async load(userId: string): Promise<LocalIdentity | undefined> {
    const identity = this.identities.get(userId);
    return identity && { ...identity };
  }

  async delete(userId: string): Promise<void> {
    this.identities.delete(userId);
    this.secrets.delete(userId);
  }

  async saveSecret(userId: string, name: string, secret: Uint8Array): Promise<void> {
    const secrets = this.secrets.get(userId) ?? new Map<string, Uint8Array>();
    this.secrets.set(userId, secrets.set(name, new Uint8Array(secret)));
  }

  async loadSecret(userId: string, name: string): Promise<Uint8Array | undefined> {
    const secret = this.secrets.get(userId)?.get(name);
    return secret && new Uint8Array(secret);
  }

  async deleteSecret(userId: string, name: string): Promise<void> {
    this.secrets.get(userId)?.delete(name);
  }
}
