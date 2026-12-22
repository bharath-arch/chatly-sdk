import { EncryptionError } from "../utils/errors.js";
import { base64ToBytes, bytesToBase64 } from "./utils.js";

/** Everything needed to decrypt a file. Secret: send it only inside an encrypted message. */
export interface MediaKey {
  key: string;
  iv: string;
  /** SHA-256 of the ciphertext */
  hash: string;
}

/** Which message a file belongs to, so that it cannot be moved to another one. */
export interface MediaContext {
  messageId: string;
  senderId: string;
  /** The receiver of a 1:1 message, or the group */
  recipientId: string;
}

function associatedData({ messageId, senderId, recipientId }: MediaContext): Uint8Array<ArrayBuffer> {
  return new TextEncoder().encode(
    JSON.stringify(["chatly-media", 1, messageId, senderId, recipientId])
  );
}

export async function sha256(data: Uint8Array<ArrayBuffer>): Promise<string> {
  return bytesToBase64(await crypto.subtle.digest("SHA-256", data));
}

/** Encrypt a file with AES-256-GCM under a new random key that is never used again. */
export async function encryptMedia(
  data: string,
  context: MediaContext
): Promise<{ ciphertext: string; mediaKey: MediaKey }> {
  const rawKey = crypto.getRandomValues(new Uint8Array(32));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await crypto.subtle.importKey("raw", rawKey, "AES-GCM", false, ["encrypt"]);
  const ciphertext = new Uint8Array(
    await crypto.subtle.encrypt(
      { name: "AES-GCM", iv, additionalData: associatedData(context) },
      key,
      new TextEncoder().encode(data)
    )
  );
  return {
    ciphertext: bytesToBase64(ciphertext),
    mediaKey: {
      key: bytesToBase64(rawKey),
      iv: bytesToBase64(iv),
      hash: await sha256(ciphertext),
    },
  };
}

export async function decryptMedia(
  ciphertext: string,
  mediaKey: MediaKey,
  context: MediaContext
): Promise<string> {
  try {
    const bytes = base64ToBytes(ciphertext);
    if ((await sha256(bytes)) !== mediaKey.hash) throw new Error("hash mismatch");
    const rawKey = base64ToBytes(mediaKey.key);
    const key = await crypto.subtle.importKey("raw", rawKey, "AES-GCM", false, ["decrypt"]);
    const plaintext = await crypto.subtle.decrypt(
      {
        name: "AES-GCM",
        iv: base64ToBytes(mediaKey.iv),
        additionalData: associatedData(context),
      },
      key,
      bytes
    );
    return new TextDecoder().decode(plaintext);
  } catch {
    throw new EncryptionError("Could not decrypt media: the file was altered or replaced", {
      messageId: context.messageId,
    });
  }
}
