/**
 * Reads messages that 2.x wrote. Nothing is ever encrypted with this: its keys never
 * change, and those of groups are not even secret.
 */
import { agree } from "./keys.js";
import type { KeyPair } from "./keys.js";
import { base64ToBytes } from "./utils.js";

const PBKDF2_ITERATIONS = 100_000;
const SALT_LENGTH = 16;

async function deriveKey(
  secret: Uint8Array<ArrayBuffer>,
  salt: Uint8Array<ArrayBuffer>
): Promise<CryptoKey> {
  const material = await crypto.subtle.importKey("raw", secret, "PBKDF2", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", hash: "SHA-256", salt, iterations: PBKDF2_ITERATIONS },
    material,
    { name: "AES-GCM", length: 256 },
    false,
    ["decrypt"]
  );
}

function compareBytes(a: Uint8Array, b: Uint8Array): number {
  const length = Math.min(a.length, b.length);
  for (let i = 0; i < length; i++) {
    if (a[i] !== b[i]) return a[i]! - b[i]!;
  }
  return a.length - b.length;
}

/** The one key that two users had for all their messages. */
export async function legacyDirectKey(local: KeyPair, remotePublicKey: string): Promise<CryptoKey> {
  const [first, second] = [base64ToBytes(local.publicKey), base64ToBytes(remotePublicKey)].sort(compareBytes);
  const both = new Uint8Array(first!.length + second!.length);
  both.set(first!);
  both.set(second!, first!.length);
  const salt = new Uint8Array(await crypto.subtle.digest("SHA-256", both)).slice(0, SALT_LENGTH);
  return deriveKey(await agree(local, remotePublicKey), salt);
}

/** Made from the group ID alone, so anyone who knows the ID has it. */
export function legacyGroupKey(groupId: string): Promise<CryptoKey> {
  const id = new TextEncoder().encode(groupId);
  return deriveKey(id, id);
}

export async function decryptLegacy(ciphertext: string, iv: string, key: CryptoKey): Promise<string> {
  const plaintext = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: base64ToBytes(iv) },
    key,
    base64ToBytes(ciphertext)
  );
  return new TextDecoder().decode(plaintext);
}
