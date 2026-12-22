import type { LocalIdentity } from "../models/user.js";

/**
 * Holds private identities on the user's own device.
 *
 * Implementations must not send identities anywhere else, must not log them, and
 * must protect them at rest. `load()` returns `undefined` only when no identity
 * exists; if one exists but cannot be read, it must throw.
 */
export interface KeyStore {
  save(identity: LocalIdentity): Promise<void>;
  load(userId: string): Promise<LocalIdentity | undefined>;
  delete(userId: string): Promise<void>;
}
