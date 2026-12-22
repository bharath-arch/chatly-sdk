/**
 * Public information about a user. Safe to store on a server and share with
 * other users.
 */
export interface UserProfile {
  id: string;
  username: string;
  identityKey: string;
  publicKey: string;
}

export interface StoredUser extends UserProfile {
  createdAt: number;
}

/**
 * A user's private key material. It belongs in a `KeyStore` on the user's own
 * device and must never be sent to a server.
 *
 * This deliberately does not extend `UserProfile`, so passing it where a profile
 * is expected (for example, to a `UserStoreAdapter`) is a compile error.
 */
export interface LocalIdentity {
  userId: string;
  publicKey: string;
  privateKey: string;
}

/**
 * The 2.x user shape, which mixed public and private data. Only used to migrate
 * existing data with `splitLegacyUser()`.
 */
export interface LegacyUser extends UserProfile {
  privateKey: string;
}

/**
 * Copy only the public fields. Types are erased at runtime, so this is what stops
 * an object that still carries a `privateKey` from reaching a store.
 */
export function toUserProfile(user: UserProfile): UserProfile {
  return {
    id: user.id,
    username: user.username,
    identityKey: user.identityKey,
    publicKey: user.publicKey,
  };
}

/**
 * Split a 2.x user into its public profile and its private identity.
 */
export function splitLegacyUser(user: LegacyUser): {
  profile: UserProfile;
  identity: LocalIdentity;
} {
  return {
    profile: toUserProfile(user),
    identity: {
      userId: user.id,
      publicKey: user.publicKey,
      privateKey: user.privateKey,
    },
  };
}
