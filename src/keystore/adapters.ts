import type { LocalIdentity } from "../models/user.js";

/**
 * Holds private identities and other private state on the user's own device.
 *
 * Implementations must not send either anywhere else, must not log them, and must
 * protect them at rest. `load()` and `loadSecret()` return `undefined` only when
 * nothing is stored; if something is stored but cannot be read, they must throw.
 */
export interface KeyStore {
  save(identity: LocalIdentity): Promise<void>;
  load(userId: string): Promise<LocalIdentity | undefined>;
  /** Delete the identity and every secret of a user. */
  delete(userId: string): Promise<void>;

  /**
   * Store a named private record for a user, replacing any previous one. This is
   * called often, and must not resolve before the record is durable: losing the
   * latest encryption state can reuse message keys.
   */
  saveSecret(userId: string, name: string, secret: Uint8Array): Promise<void>;
  loadSecret(userId: string, name: string): Promise<Uint8Array | undefined>;
  deleteSecret(userId: string, name: string): Promise<void>;
}
