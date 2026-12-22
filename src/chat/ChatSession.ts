import type { UserProfile } from "../models/user.js";
import type { Message } from "../models/message.js";
import type { MediaAttachment } from "../models/mediaTypes.js";
import { decryptLegacy, legacyDirectKey } from "../crypto/legacy.js";
import { isOlmCiphertext, OlmMessenger } from "../crypto/olmMessenger.js";
import type { DirectEnvelope, MessageContent } from "../crypto/messagePayload.js";
import { generateUUID } from "../crypto/uuid.js";
import type { StorageProvider } from "../storage/adapters.js";
import type { KeyStore } from "../keystore/adapters.js";
import type { KeyDirectoryAdapter } from "../stores/adapters.js";
import { EncryptionError, SessionError } from "../utils/errors.js";
import { loadMedia, openMedia, sealMedia } from "./mediaMessage.js";

export interface ChatSessionOptions {
  /** The time for the next message. Default: `Date.now`. */
  now?: () => number;
  keyStore: KeyStore;
  keyDirectory: KeyDirectoryAdapter;
  storageProvider?: StorageProvider | undefined;
  /** See `ChatSDKConfig.readLegacyMessages` */
  readLegacyMessages?: boolean | undefined;
}

/**
 * A 1:1 chat. Messages are encrypted with Olm, so each has its own key and is bound to
 * its ID, sender, recipient and time.
 */
export class ChatSession {
  private readonly messenger: OlmMessenger;

  constructor(
    public readonly id: string,
    public readonly userA: UserProfile,
    public readonly userB: UserProfile,
    private readonly options: ChatSessionOptions
  ) {
    this.messenger = new OlmMessenger(options.keyStore, options.keyDirectory);
  }

  /**
   * Check that a participant's private identity is on this device, and that the other
   * one still has the identity seen before.
   */
  async initialize(): Promise<void> {
    let found = false;
    for (const user of [this.userA, this.userB]) {
      if (await this.options.keyStore.load(user.id)) {
        found = true;
        await this.messenger.checkIdentity(user.id, this.otherParticipant(user.id).id);
      }
    }
    if (!found) {
      throw new SessionError("Neither participant has a private identity on this device", {
        sessionId: this.id,
      });
    }
  }

  /**
   * Encrypt a message for this session
   */
  async encrypt(plaintext: string, senderId: string): Promise<Message> {
    const envelope = this.createEnvelope(senderId, "text");
    const ciphertext = await this.messenger.encrypt(envelope, { type: "text", text: plaintext });
    return { ...envelope, ciphertext, iv: "" };
  }

  /**
   * Encrypt a media message for this session. The file gets its own random key, which
   * travels with its name and details inside the encrypted message.
   */
  async encryptMedia(
    plaintext: string,
    media: MediaAttachment,
    senderId: string
  ): Promise<Message> {
    const envelope = this.createEnvelope(senderId, "media");
    const sealed = await sealMedia(
      plaintext,
      media,
      mediaContext(envelope),
      this.id,
      this.options.storageProvider,
      (content) => this.messenger.encrypt(envelope, content)
    );
    return { ...envelope, ...sealed, iv: "" };
  }

  /**
   * Decrypt a message in this session. Can be repeated: the device keeps an encrypted
   * copy, because Olm can decrypt each message only once.
   */
  async decrypt(message: Message, user: UserProfile): Promise<string> {
    if (!isOlmCiphertext(message.ciphertext)) {
      const secret = await this.legacySecret(message, user);
      return this.openLegacy(message.id, message.ciphertext, message.iv, secret);
    }
    return (await this.open(message, user)).text;
  }

  /**
   * Decrypt a media message in this session
   */
  async decryptMedia(
    message: Message,
    user: UserProfile
  ): Promise<{ text: string; media: MediaAttachment }> {
    const { media } = message;
    if (!media) {
      throw new SessionError("Message does not contain media", { messageId: message.id });
    }
    if (!isOlmCiphertext(message.ciphertext)) {
      const secret = await this.legacySecret(message, user);
      const text = await this.openLegacy(message.id, message.ciphertext, message.iv, secret);
      const encrypted = await loadMedia(message.id, media, this.options.storageProvider);
      const data = await this.openLegacy(message.id, encrypted, media.iv ?? message.iv, secret);
      return { text, media: { ...media, data } };
    }

    return openMedia(
      await this.open(message, user),
      media,
      mediaContext(this.envelopeOf(message, user)),
      this.options.storageProvider
    );
  }

  private open(message: Message, user: UserProfile): Promise<MessageContent> {
    return this.messenger.decrypt(user.id, this.envelopeOf(message, user), message.ciphertext);
  }

  private createEnvelope(senderId: string, type: "text" | "media"): DirectEnvelope {
    return {
      id: generateUUID(),
      senderId,
      receiverId: this.otherParticipant(senderId).id,
      timestamp: this.options.now?.() ?? Date.now(),
      type,
    };
  }

  /** The envelope of a message between the two participants; anything else is refused. */
  private envelopeOf(message: Message, user: UserProfile): DirectEnvelope {
    const { id, senderId, timestamp, type } = message;
    this.otherParticipant(user.id);
    const receiverId = this.otherParticipant(senderId).id;
    if (message.receiverId !== receiverId) {
      throw new SessionError("Message does not belong to this session", {
        sessionId: this.id,
        messageId: id,
      });
    }
    // Custom message stores may not keep the type, which the payload also carries
    return { id, senderId, receiverId, timestamp, type: type ?? (message.media ? "media" : "text") };
  }

  private otherParticipant(userId: string): UserProfile {
    if (userId === this.userA.id) return this.userB;
    if (userId === this.userB.id) return this.userA;
    throw new SessionError("User is not a participant in this session", {
      sessionId: this.id,
      userId,
    });
  }

  /** The static 2.x key. Only for reading old messages; nothing is encrypted with it. */
  private async legacySecret(message: Message, user: UserProfile): Promise<CryptoKey> {
    const remote = this.otherParticipant(user.id);
    if (!this.options.readLegacyMessages) {
      throw new EncryptionError(
        "This message uses the 2.x format. Set readLegacyMessages to read old messages.",
        { sessionId: this.id, messageId: message.id }
      );
    }
    const identity = await this.options.keyStore.load(user.id);
    if (!identity) {
      throw new SessionError("No private identity for this user on this device", {
        sessionId: this.id,
        userId: user.id,
      });
    }
    return legacyDirectKey(identity, remote.publicKey);
  }

  private async openLegacy(messageId: string, ciphertext: string, iv: string, secret: CryptoKey): Promise<string> {
    try {
      return await decryptLegacy(ciphertext, iv, secret);
    } catch {
      throw new EncryptionError(
        "Could not decrypt message: it was altered, encrypted with a different key, " +
          "or uses the legacy key scheme, which is no longer supported",
        { sessionId: this.id, messageId }
      );
    }
  }
}

function mediaContext({ id, senderId, receiverId }: DirectEnvelope) {
  return { messageId: id, senderId, recipientId: receiverId };
}
