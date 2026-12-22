/** A public key, signed by the signing key of the device that owns it. */
export interface SignedKey {
  key: string;
  signature: string;
}

/**
 * The public encryption keys of a user's device. Safe to store on a server.
 *
 * The signatures prove that the keys belong together, not who owns them: a dishonest
 * server could publish a complete set of its own. Only comparing keys with the other
 * person detects that.
 */
export interface DeviceKeys {
  userId: string;
  /** Curve25519 key, used to start sessions */
  identityKey: string;
  /** Ed25519 key that signs everything else here */
  signingKey: string;
  signature: string;
  /** Handed out when no one-time keys are left */
  fallbackKey: SignedKey;
}

/** What someone needs to start a session with a user. */
export interface ClaimedKeys {
  deviceKeys: DeviceKeys;
  /** Absent when the user has none left */
  oneTimeKey?: SignedKey;
}
