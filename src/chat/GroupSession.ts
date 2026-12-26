import type { Group } from "../models/group.js";
import type { Message } from "../models/message.js";
import type { MediaAttachment } from "../models/mediaTypes.js";
import type { UserProfile } from "../models/user.js";
import { decryptLegacy, legacyGroupKey } from "../crypto/legacy.js";
import { GroupMessenger, isMegolmCiphertext } from "../crypto/groupMessenger.js";
import type { FindMessage } from "../crypto/groupMessenger.js";
import type { GroupEnvelope, MessageContent } from "../crypto/messagePayload.js";
import { generateUUID } from "../crypto/uuid.js";
import { EncryptionError, SessionError } from "../utils/errors.js";
import type { ChatSessionOptions } from "./ChatSession.js";
import { GroupMembers } from "./groupMembers.js";
import type { GroupMembersOptions } from "./groupMembers.js";
import { loadMedia, openMedia, sealMedia } from "./mediaMessage.js";

export interface GroupSessionOptions extends ChatSessionOptions, GroupMembersOptions {
  /** Load the group's current members before each send. Without it, `group` is used. */
  findGroup?: (id: string) => Promise<Group | undefined>;
  /** Find an earlier message, which may hold the key for a later one */
  findMessage?: FindMessage;
}

/**
 * A group chat. Messages are encrypted with Megolm under a random key per sender, which
 * is replaced when the members change.
 */
export class GroupSession {
  private readonly messenger: GroupMessenger;

  constructor(
    public group: Group,
    private readonly options: GroupSessionOptions
  ) {
    this.messenger = new GroupMessenger(options.keyStore, options.keyDirectory);
  }

  /**
   * Encrypt a message for this group
   */
  async encrypt(plaintext: string, senderId: string): Promise<Message> {
    const members = await this.currentMembers(senderId);
    const envelope = this.createEnvelope(senderId, "text");
    const ciphertext = await this.messenger.encrypt(
      envelope,
      { type: "text", text: plaintext },
      members
    );
    return { ...envelope, ciphertext, iv: "" };
  }

  /**
   * Encrypt a media message for this group. The file gets its own random key, which
   * travels with its name and details inside the encrypted message.
   */
  async encryptMedia(
    plaintext: string,
    media: MediaAttachment,
    senderId: string
  ): Promise<Message> {
    const members = await this.currentMembers(senderId);
    const envelope = this.createEnvelope(senderId, "media");
    const sealed = await sealMedia(
      plaintext,
      media,
      mediaContext(envelope),
      `groups/${this.group.id}`,
      this.options.storageProvider,
      (content) => this.messenger.encrypt(envelope, content, members)
    );
    return { ...envelope, ...sealed, iv: "" };
  }

  /**
   * Record that a message from `encrypt()` or `encryptMedia()` was sent. Optional: until
   * then, messages repeat the encrypted group key and are larger. `ChatSDK` calls it.
   */
  async confirmSent(message: Message): Promise<void> {
    await this.messenger.confirmSent(this.envelopeOf(message), message.ciphertext);
  }

  /**
   * Decrypt a message in this group, as one of its members
   */
  async decrypt(message: Message, user: UserProfile): Promise<string> {
    if (!isMegolmCiphertext(message.ciphertext)) {
      return this.openLegacy(message.id, message.ciphertext, message.iv, await this.legacyKey(message));
    }
    return (await this.open(message, user)).text;
  }

  /**
   * Decrypt a media message in this group, as one of its members
   */
  async decryptMedia(
    message: Message,
    user: UserProfile
  ): Promise<{ text: string; media: MediaAttachment }> {
    const { media } = message;
    if (!media) {
      throw new SessionError("Message does not contain media", { messageId: message.id });
    }
    const { storageProvider } = this.options;
    if (!isMegolmCiphertext(message.ciphertext)) {
      const key = await this.legacyKey(message);
      const text = await this.openLegacy(message.id, message.ciphertext, message.iv, key);
      const encrypted = await loadMedia(message.id, media, storageProvider);
      const data = await this.openLegacy(message.id, encrypted, media.iv ?? message.iv, key);
      return { text, media: { ...media, data } };
    }
    const context = mediaContext(this.envelopeOf(message));
    return openMedia(await this.open(message, user), media, context, storageProvider);
  }

  private open(message: Message, user: UserProfile): Promise<MessageContent> {
    return this.messenger.decrypt(
      user.id,
      this.envelopeOf(message),
      message.ciphertext,
      this.options.findMessage,
      (senderId) => this.isMember(senderId, user.id)
    );
  }

  /** Now, or when this user last wrote: a message can arrive after its sender has left. */
  private async isMember(senderId: string, userId: string): Promise<boolean> {
    const includes = ({ members }: Group) => members.some(({ id }) => id === senderId);
    if (includes(this.group)) return true;
    const current = await this.options.findGroup?.(this.group.id);
    if (current && includes(current)) return true;
    return new GroupMembers(this.options.keyStore, userId, this.group.id).knows(senderId);
  }

  /** Read on every send, because someone may have joined or left since the last one. */
  private async currentMembers(senderId: string): Promise<string[]> {
    if (this.options.findGroup) {
      const group = await this.options.findGroup(this.group.id);
      if (!group) throw new SessionError("Group not found", { groupId: this.group.id });
      this.group = group;
    }
    const members = this.group.members.map(({ id }) => id);
    if (!members.includes(senderId)) {
      throw new SessionError("The sender is not a member of this group", {
        groupId: this.group.id,
        userId: senderId,
      });
    }
    await new GroupMembers(this.options.keyStore, senderId, this.group.id).check(members, this.options);
    return members;
  }

  private createEnvelope(senderId: string, type: "text" | "media"): GroupEnvelope {
    const timestamp = this.options.now?.() ?? Date.now();
    return { id: generateUUID(), senderId, groupId: this.group.id, timestamp, type };
  }

  private envelopeOf(message: Message): GroupEnvelope {
    const { id, senderId, groupId, timestamp, type } = message;
    if (groupId !== this.group.id) {
      throw new SessionError("Message does not belong to this group", {
        groupId: this.group.id,
        messageId: id,
      });
    }
    // Custom message stores may not keep the type, which the payload also carries
    return { id, senderId, groupId, timestamp, type: type ?? (message.media ? "media" : "text") };
  }

  /** The 2.x key. Anyone who knows the group ID has it, so it is only for old messages. */
  private async legacyKey(message: Message): Promise<CryptoKey> {
    if (!this.options.readLegacyMessages) {
      throw new EncryptionError(
        "This message uses the 2.x format. Set readLegacyMessages to read old messages.",
        { groupId: this.group.id, messageId: message.id }
      );
    }
    return legacyGroupKey(this.group.id);
  }

  private async openLegacy(messageId: string, ciphertext: string, iv: string, key: CryptoKey): Promise<string> {
    try {
      return await decryptLegacy(ciphertext, iv, key);
    } catch {
      throw new EncryptionError("Could not decrypt message: it was altered", {
        groupId: this.group.id,
        messageId,
      });
    }
  }
}

function mediaContext({ id, senderId, groupId }: GroupEnvelope) {
  return { messageId: id, senderId, recipientId: groupId };
}
