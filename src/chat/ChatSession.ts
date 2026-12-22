import type { LocalIdentity, UserProfile } from "../models/user.js";
import type { Message } from "../models/message.js";
import type { MediaAttachment } from "../models/mediaTypes.js";
import { deriveSharedSecret, deriveLegacySharedSecret, encryptMessage, decryptMessage } from "../crypto/e2e.js";
import type { KeyPair } from "../crypto/keys.js";
import { generateUUID } from "../crypto/uuid.js";
import type { StorageProvider } from "../storage/adapters.js";
import type { KeyStore } from "../keystore/adapters.js";
import { SessionError } from "../utils/errors.js";
import { logger } from "../utils/logger.js";

export class ChatSession {
  private sharedSecret: Buffer | null = null;
  private ephemeralKeyPair: KeyPair | null = null;

  constructor(
    public readonly id: string,
    public readonly userA: UserProfile,
    public readonly userB: UserProfile,
    private readonly keyStore: KeyStore,
    private storageProvider?: StorageProvider
  ) {}

  /**
   * Initialize the session by deriving the shared secret from whichever
   * participant's private identity is on this device (ECDH gives both sides the
   * same secret).
   */
  async initialize(): Promise<void> {
    const identityA = await this.keyStore.load(this.userA.id);
    if (identityA) {
      this.sharedSecret = deriveSharedSecret(identityA, this.userB.publicKey);
      return;
    }
    await this.initializeForUser(this.userB);
  }

  /**
   * Initialize from a specific user's perspective (useful when decrypting)
   */
  async initializeForUser(user: UserProfile): Promise<void> {
    const remote = this.otherParticipant(user);
    const identity = await this.loadIdentity(user);
    this.sharedSecret = deriveSharedSecret(identity, remote.publicKey);
  }

  private otherParticipant(user: UserProfile): UserProfile {
    if (user.id === this.userA.id) return this.userB;
    if (user.id === this.userB.id) return this.userA;
    throw new SessionError("User is not a participant in this session", {
      sessionId: this.id,
      userId: user.id,
    });
  }

  private async loadIdentity(user: UserProfile): Promise<LocalIdentity> {
    const identity = await this.keyStore.load(user.id);
    if (!identity) {
      throw new SessionError("No private identity for this user on this device", {
        sessionId: this.id,
        userId: user.id,
      });
    }
    return identity;
  }

  /**
   * Encrypt a message for this session
   */
  async encrypt(plaintext: string, senderId: string): Promise<Message> {
    if (!this.sharedSecret) {
      await this.initialize();
    }

    if (!this.sharedSecret) {
      throw new Error("Failed to initialize session");
    }

    const { ciphertext, iv } = encryptMessage(plaintext, this.sharedSecret);

    return {
      id: generateUUID(),
      senderId,
      receiverId: senderId === this.userA.id ? this.userB.id : this.userA.id,
      ciphertext,
      iv,
      timestamp: Date.now(),
      type: "text",
    };
  }

  /**
   * Encrypt a media message for this session
   */
  async encryptMedia(
    plaintext: string,
    media: MediaAttachment,
    senderId: string
  ): Promise<Message> {
    if (!this.sharedSecret) {
      await this.initialize();
    }

    if (!this.sharedSecret) {
      throw new Error("Failed to initialize session");
    }

    // Encrypt the message text (could be caption)
    const { ciphertext, iv } = encryptMessage(plaintext, this.sharedSecret);

    // Encrypt the media data with its own IV
    const { ciphertext: encryptedMediaData, iv: mediaIv } = encryptMessage(
      media.data || "",
      this.sharedSecret
    );

    // Create encrypted media attachment
    const encryptedMedia: MediaAttachment = {
      ...media,
      data: encryptedMediaData,
      iv: mediaIv,
    };

    // If storage provider is available, upload the encrypted data
    if (this.storageProvider) {
      const filename = `${this.id}/${generateUUID()}-${media.metadata.filename}`;
      const uploadResult = await this.storageProvider.upload(
        encryptedMediaData,
        filename,
        media.metadata.mimeType
      );
      
      encryptedMedia.storage = this.storageProvider.name as 'local' | 's3';
      encryptedMedia.storageKey = uploadResult.storageKey;
      encryptedMedia.url = uploadResult.url;
      encryptedMedia.data = undefined; // Remove data from attachment if stored remotely
    }

    return {
      id: generateUUID(),
      senderId,
      receiverId: senderId === this.userA.id ? this.userB.id : this.userA.id,
      ciphertext,
      iv,
      timestamp: Date.now(),
      type: "media",
      media: encryptedMedia,
    };
  }

  /**
   * Decrypt a message in this session
   */
  async decrypt(message: Message, user: UserProfile): Promise<string> {
    this.otherParticipant(user); // Rejects users outside this session
    if (!this.sharedSecret) {
      await this.initializeForUser(user);
    }

    if (!this.sharedSecret) {
      throw new Error("Failed to initialize session");
    }

    try {
      return decryptMessage(message.ciphertext, message.iv, this.sharedSecret);
    } catch (error) {
      // Fallback for legacy messages (before salt logic)
      const legacySecret = await this.deriveLegacySecret(user);
      try {
        return decryptMessage(message.ciphertext, message.iv, legacySecret);
      } catch (innerError) {
        throw error; // Throw original error if fallback also fails
      }
    }
  }

  private async deriveLegacySecret(user: UserProfile): Promise<Buffer> {
    logger.debug(`[ChatSession] Deriving legacy secret for user ${user.id}`);
    const remote = this.otherParticipant(user);
    return deriveLegacySharedSecret(await this.loadIdentity(user), remote.publicKey);
  }

  /**
   * Decrypt a media message in this session
   */
  async decryptMedia(message: Message, user: UserProfile): Promise<{ text: string; media: MediaAttachment }> {
    if (!message.media) {
      throw new Error("Message does not contain media");
    }

    this.otherParticipant(user); // Rejects users outside this session
    if (!this.sharedSecret) {
      await this.initializeForUser(user);
    }

    if (!this.sharedSecret) {
      throw new Error("Failed to initialize session");
    }

    // Decrypt the message text
    const text = decryptMessage(message.ciphertext, message.iv, this.sharedSecret);

    let encryptedMediaData = message.media.data;

    // If data is missing but storageKey is present, download it
    if (!encryptedMediaData && message.media.storageKey && this.storageProvider) {
      encryptedMediaData = await this.storageProvider.download(message.media.storageKey);
    }

    // Decrypt the media data using its own IV
    if (!message.media.iv && !encryptedMediaData) {
        throw new Error("Media data or IV missing");
    }

    let decryptedMediaData: string;
    try {
      decryptedMediaData = decryptMessage(
        encryptedMediaData || "",
        message.media.iv || message.iv,
        this.sharedSecret
      );
    } catch (error) {
      // Fallback for legacy media
      const legacySecret = await this.deriveLegacySecret(user);
      try {
        decryptedMediaData = decryptMessage(
          encryptedMediaData || "",
          message.media.iv || message.iv,
          legacySecret
        );
      } catch (innerError) {
        throw error;
      }
    }

    // Create decrypted media attachment
    const decryptedMedia: MediaAttachment = {
      ...message.media,
      data: decryptedMediaData,
    };

    return { text, media: decryptedMedia };
  }
}
