import type { LocalIdentity } from "../models/user.js";
import { EncryptionError } from "../utils/errors.js";

/** Associated data that ties an encrypted identity to its owner and format. */
export function identityAad(userId: string): Uint8Array<ArrayBuffer> {
  return new TextEncoder().encode(JSON.stringify(["chatly-keystore", 1, userId]));
}

/** Associated data that ties an encrypted secret to its owner, name and format. */
export function secretAad(userId: string, name: string): Uint8Array<ArrayBuffer> {
  return new TextEncoder().encode(JSON.stringify(["chatly-keystore-secret", 1, userId, name]));
}

export function encodeIdentity(identity: LocalIdentity): Uint8Array<ArrayBuffer> {
  const { userId, publicKey, privateKey } = identity;
  return new TextEncoder().encode(JSON.stringify({ userId, publicKey, privateKey }));
}

export function decodeIdentity(bytes: Uint8Array, userId: string): LocalIdentity {
  const value = JSON.parse(new TextDecoder().decode(bytes)) as Partial<LocalIdentity>;
  if (
    value.userId !== userId ||
    typeof value.publicKey !== "string" ||
    typeof value.privateKey !== "string"
  ) {
    throw new EncryptionError("Stored identity is malformed", { userId });
  }
  return { userId, publicKey: value.publicKey, privateKey: value.privateKey };
}
