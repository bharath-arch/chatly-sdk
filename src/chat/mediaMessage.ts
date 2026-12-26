import { decryptMedia, encryptMedia } from "../crypto/mediaCipher.js";
import type { MediaContext } from "../crypto/mediaCipher.js";
import type { MediaContent, MessageContent } from "../crypto/messagePayload.js";
import { generateUUID } from "../crypto/uuid.js";
import type { MediaAttachment } from "../models/mediaTypes.js";
import type { StorageProvider } from "../storage/adapters.js";
import { EncryptionError, StorageError } from "../utils/errors.js";

/**
 * Encrypt a file under its own random key, and the message that carries that key. The
 * attachment holds ciphertext and placeholders only.
 */
export async function sealMedia(
  text: string,
  media: MediaAttachment,
  context: MediaContext,
  folder: string,
  storageProvider: StorageProvider | undefined,
  encryptMessage: (content: MediaContent) => Promise<string>
): Promise<{ ciphertext: string; media: MediaAttachment }> {
  const { ciphertext: data, mediaKey } = await encryptMedia(media.data ?? "", context);
  // Before uploading, so that a recipient without keys fails here
  const ciphertext = await encryptMessage({
    type: "media",
    text,
    media: { type: media.type, metadata: media.metadata, key: mediaKey },
  });

  const attachment: MediaAttachment = {
    type: media.type,
    data,
    metadata: { filename: "encrypted", mimeType: "application/octet-stream", size: data.length },
  };
  if (storageProvider) {
    const path = `${folder}/${generateUUID()}`;
    const uploaded = await storageProvider.upload(data, path, "application/octet-stream");
    attachment.storage = storageProvider.name as "local" | "s3";
    attachment.storageKey = uploaded.storageKey;
    // Not `uploaded.url`: it can be a path on this device, and nothing needs it
    attachment.data = undefined; // Stored remotely instead
  }
  return { ciphertext, media: attachment };
}

export async function openMedia(
  content: MessageContent,
  media: MediaAttachment,
  context: MediaContext,
  storageProvider: StorageProvider | undefined
): Promise<{ text: string; media: MediaAttachment }> {
  if (content.type !== "media") {
    throw new EncryptionError("The message does not match its envelope", {
      messageId: context.messageId,
    });
  }
  const encrypted = await loadMedia(context.messageId, media, storageProvider);
  const { type, metadata, key } = content.media;
  const data = await decryptMedia(encrypted, key, context);
  // The rest of `media` was not encrypted, so a link in it could be anyone's
  const { url: _url, ...rest } = media;
  return { text: content.text, media: { ...rest, type, metadata, data } };
}

export async function loadMedia(
  messageId: string,
  media: MediaAttachment,
  storageProvider: StorageProvider | undefined
): Promise<string> {
  if (media.data) return media.data;
  if (media.storageKey && storageProvider) return storageProvider.download(media.storageKey);
  throw new StorageError("The media file is missing", false, { messageId });
}
