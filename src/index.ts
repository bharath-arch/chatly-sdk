import { EventEmitter } from 'events';
import { toUserProfile } from "./models/user.js";
import type { LocalIdentity, StoredUser, UserProfile } from "./models/user.js";
import type { Message } from "./models/message.js";
import type { Group } from "./models/group.js";
import type { MediaAttachment } from "./models/mediaTypes.js";
import type {
  KeyDirectoryAdapter,
  UserStoreAdapter,
  MessageStoreAdapter,
  GroupStoreAdapter,
} from "./stores/adapters.js";
import type { TransportAdapter } from "./transport/adapters.js";
import type { StorageProvider } from "./storage/adapters.js";
import { ChatSession } from "./chat/ChatSession.js";
import { GroupSession } from "./chat/GroupSession.js";
import type { KeyStore } from "./keystore/adapters.js";
import { generateIdentityKeyPair, isMatchingKeyPair } from "./crypto/keys.js";
import { DeviceKeyManager } from "./crypto/deviceKeyManager.js";
import type { PublishKeysOptions } from "./crypto/deviceKeyManager.js";
import { OlmMessenger } from "./crypto/olmMessenger.js";
import { generateUUID } from "./crypto/uuid.js";
import { logger, LogLevel } from "./utils/logger.js";
import { validateUsername, validateMessage, validateGroupName, validateGroupMembers } from "./utils/validation.js";
import { GroupMembers } from "./chat/groupMembers.js";
import type { GroupMembersChange } from "./chat/groupMembers.js";
import { ConfigError, IdentityChangedError, SDKError, SessionError, StorageError, TransportError, ValidationError } from "./utils/errors.js";
import { MessageQueue } from "./utils/messageQueue.js";
import { EVENTS, ConnectionState } from "./constants.js";

export interface ChatSDKConfig {
  /** Public user profiles; usually backed by your server */
  userStore: UserStoreAdapter;
  /** Private identities; must stay on the user's device */
  keyStore: KeyStore;
  /** Signed public encryption keys; usually backed by your server */
  keyDirectory: KeyDirectoryAdapter;
  messageStore: MessageStoreAdapter;
  groupStore: GroupStoreAdapter;
  storageProvider?: StorageProvider;
  /**
   * Also decrypt messages in the 2.x format. Off by default, because they can be forged:
   * 2.x kept private keys on the server, and derived group keys from the group ID. Turn
   * it on only if you have 2.x history to show. New messages never use that format.
   */
  readLegacyMessages?: boolean;
  /**
   * Asked before a group message is encrypted for people who joined since the last one.
   * The server decides who is in a group, so a dishonest one could add someone. Return
   * false to refuse; `sendMessage()` then throws. Without this, new members are accepted,
   * and `group:members-changed` reports them.
   */
  confirmNewMembers?: (change: GroupMembersChange) => boolean | Promise<boolean>;
  transport?: TransportAdapter;
  logLevel?: LogLevel;
}

/**
 * Main ChatSDK class - WhatsApp-style chat SDK (beta)
 * Extends EventEmitter to provide event-driven architecture
 * 
 * Events:
 * - message:sent - Emitted when a message is sent
 * - message:received - Emitted when a message is received
 * - message:failed - Emitted when a message fails to send
 * - connection:state - Emitted when connection state changes
 * - session:created - Emitted when a session is created
 * - group:created - Emitted when a group is created
 * - group:updated - Emitted when a member is added or removed
 * - group:members-changed - Emitted when someone else changed the members, on the next message
 * - user:created - Emitted when a user is created
 * - error - Emitted when an error occurs
 */
export class ChatSDK extends EventEmitter {
  private config: ChatSDKConfig;
  private currentUser: UserProfile | null = null;
  private messageQueue: MessageQueue;

  constructor(config: ChatSDKConfig) {
    super();
    if (!config.keyStore) {
      throw new ConfigError("ChatSDK needs a keyStore to hold private keys on this device");
    }
    if (!config.keyDirectory) {
      throw new ConfigError("ChatSDK needs a keyDirectory to exchange public encryption keys");
    }
    this.config = config;
    this.messageQueue = new MessageQueue();

    // Set log level
    if (config.logLevel !== undefined) {
      logger.setLevel(config.logLevel);
    }

    // Set up transport event handlers if transport is provided
    if (this.config.transport) {
      this.setupTransportHandlers();
    }

    logger.info('ChatSDK initialized');
  }

  private setupTransportHandlers(): void {
    if (!this.config.transport) return;

    // Handle incoming messages
    this.config.transport.onMessage(async (message: Message) => {
      logger.debug('Message received via transport', { messageId: message.id });
      const stored = await this.storeReceived(message);
      this.emit(EVENTS.MESSAGE_RECEIVED, message);
      return stored;
    });

    // Handle connection state changes
    if (this.config.transport.onConnectionStateChange) {
      this.config.transport.onConnectionStateChange((state: ConnectionState) => {
        logger.info('Connection state changed', { state });
        this.emit(EVENTS.CONNECTION_STATE_CHANGED, state);

        // Process queued messages when reconnected
        if (state === ConnectionState.CONNECTED) {
          void this.processMessageQueue(); // Reports failures per message
        }
      });
    }

    // The server is running out of keys for this user, or has none yet
    this.config.transport.onKeysLow?.(() => {
      this.publishKeys().catch(() => {}); // Already logged and emitted
    });

    // Handle transport errors
    if (this.config.transport.onError) {
      this.config.transport.onError((error: Error) => {
        logger.error('Transport error', error);
        this.emit(EVENTS.ERROR, error);
      });
    }
  }

  /** Returns whether the message is stored. Never throws. */
  private async storeReceived(message: Message): Promise<boolean> {
    const { messageStore } = this.config;
    try {
      // It can already be there: delivered twice, or saved by the sender in a shared store
      if (!(await messageStore.findById(message.id))) {
        await messageStore.create(message);
      }
      return true;
    } catch (error) {
      logger.error('Failed to store received message', error);
      return false;
    }
  }

  private async processMessageQueue(): Promise<void> {
    const pending = this.messageQueue.getPendingMessages();
    const retryable = this.messageQueue.getRetryableMessages();
    const toSend = [...pending, ...retryable];

    logger.info('Processing message queue', { count: toSend.length });

    for (const queued of toSend) {
      try {
        await this.config.transport!.send(queued.message);
        this.messageQueue.markSent(queued.message.id);
        this.emit(EVENTS.MESSAGE_SENT, queued.message);
      } catch (error) {
        this.messageQueue.markFailed(
          queued.message.id,
          error instanceof Error ? error : new Error(String(error))
        );
        this.emit(EVENTS.MESSAGE_FAILED, queued.message, error);
      }
    }
  }

  /**
   * Create a new user with generated identity keys. The private key goes to the
   * key store; only the public profile is stored, emitted and returned.
   */
  async createUser(username: string): Promise<UserProfile> {
    validateUsername(username);

    const keyPair = generateIdentityKeyPair();
    const user: UserProfile = {
      id: generateUUID(),
      username,
      identityKey: keyPair.publicKey,
      publicKey: keyPair.publicKey,
    };

    try {
      // Private key first: a published public key without one is unusable.
      await this.config.keyStore.save({ userId: user.id, ...keyPair });
      try {
        await this.config.userStore.create(user);
      } catch (error) {
        await this.config.keyStore.delete(user.id).catch((cleanupError) => {
          logger.warn('Could not remove unused identity', {
            userId: user.id,
            errorType: cleanupError instanceof Error ? cleanupError.name : typeof cleanupError,
          });
        });
        throw error;
      }
      // The user exists from here on, so a failure must not make creation fail. Sending
      // reports missing keys, and publishKeys() retries.
      try {
        await new DeviceKeyManager(this.config.keyStore, this.config.keyDirectory).publish(user.id);
      } catch (error) {
        logger.warn('Encryption keys not published yet; publishKeys() does it once connected', {
          userId: user.id,
          errorType: error instanceof Error ? error.name : typeof error,
        });
      }
      logger.info('User created', { userId: user.id });
      this.emit(EVENTS.USER_CREATED, user);
      return user;
    } catch (error) {
      const storageError = new StorageError(
        'Failed to create user',
        true,
        { username, error: error instanceof Error ? error.message : String(error) }
      );
      logger.error('User creation failed', storageError);
      this.emit(EVENTS.ERROR, storageError);
      throw storageError;
    }
  }

  /**
   * Import an existing user. Pass `identity` when the user belongs to this device,
   * so that it can be used to encrypt and decrypt.
   *
   * To import a 2.x user, separate the private key first with `splitLegacyUser()`.
   */
  async importUser(userData: StoredUser, identity?: LocalIdentity): Promise<UserProfile> {
    if ('privateKey' in userData) {
      // Dropping the key silently would lose it, so make the caller decide.
      throw new ValidationError(
        'importUser() takes a public profile. Use splitLegacyUser() to separate the private key.',
        { userId: userData.id }
      );
    }
    if (
      identity &&
      (identity.userId !== userData.id ||
        identity.publicKey !== userData.publicKey ||
        !isMatchingKeyPair(identity))
    ) {
      throw new ValidationError('Identity does not match the user profile', { userId: userData.id });
    }

    const profile = toUserProfile(userData);
    try {
      if (identity) {
        await this.config.keyStore.save(identity);
      }
      await this.config.userStore.save({ ...profile, createdAt: userData.createdAt });
      logger.info('User imported', { userId: profile.id });
      return profile;
    } catch (error) {
      const storageError = new StorageError(
        'Failed to import user',
        true,
        { userId: userData.id, error: error instanceof Error ? error.message : String(error) }
      );
      logger.error('User import failed', storageError);
      this.emit(EVENTS.ERROR, storageError);
      throw storageError;
    }
  }

  /**
   * Set the current active user
   */
  async setCurrentUser(user: UserProfile): Promise<void> {
    this.currentUser = toUserProfile(user);
    logger.info('Current user set', { userId: user.id });

    if (this.config.transport) {
      try {
        await this.config.transport.connect(user.id);
      } catch (error) {
        const transportError = new TransportError(
          'Failed to connect transport',
          true,
          { userId: user.id, error: error instanceof Error ? error.message : String(error) }
        );
        logger.error('Transport connection failed', transportError);
        this.emit(EVENTS.ERROR, transportError);
        throw transportError;
      }
    }
  }

  /**
   * Publish the current user's public encryption keys, so that others can start an
   * encrypted chat while this user is offline. `createUser()` does this once; call it
   * again on every start and from time to time while running, to replace used keys.
   *
   * Returns the number of one-time keys uploaded.
   */
  async publishKeys(options: PublishKeysOptions = {}): Promise<number> {
    const { keyDirectory, keyStore } = this.config;
    if (!this.currentUser) {
      throw new SessionError('No current user set. Call setCurrentUser() first.');
    }

    const userId = this.currentUser.id;
    try {
      if (!(await keyStore.load(userId))) {
        throw new SessionError('No private identity for this user on this device', { userId });
      }
      const uploaded = await new DeviceKeyManager(keyStore, keyDirectory).publish(userId, options);
      logger.info('Encryption keys published', { userId, uploaded });
      return uploaded;
    } catch (error) {
      const publishError = error instanceof SDKError
        ? error
        : new StorageError(
            'Failed to publish encryption keys',
            true,
            { userId, error: error instanceof Error ? error.message : String(error) }
          );
      logger.error('Publishing encryption keys failed', publishError);
      this.emit(EVENTS.ERROR, publishError);
      throw publishError;
    }
  }

  /**
   * Accept a contact's new encryption identity after an `IdentityChangedError`. Do this
   * only when the user confirms it, ideally after checking with the contact another way.
   */
  async trustNewIdentity(contactId: string): Promise<void> {
    const { messenger, userId } = this.contacts();
    await messenger.trustIdentity(userId, contactId);
    logger.info('New identity accepted', { contactId });
  }

  /**
   * The safety number for a chat with a contact: 60 digits, the same on both devices.
   * Show it as text or as a QR code. If it differs, someone may be in between.
   */
  async getSafetyNumber(contactId: string): Promise<string> {
    const { messenger, userId } = this.contacts();
    return messenger.safetyNumber(userId, contactId);
  }

  /**
   * Mark a contact as verified. Pass the number scanned from *their* device, or the one
   * you showed once the user confirms that both are the same. Throws a `ValidationError`
   * if it does not match.
   * A match also accepts the contact's new identity, if they have one.
   */
  async verifyContact(contactId: string, safetyNumber: string): Promise<void> {
    const { messenger, userId } = this.contacts();
    await messenger.verify(userId, contactId, safetyNumber);
    logger.info('Contact verified', { contactId });
  }

  /** Whether the user verified this contact's current identity. */
  async isContactVerified(contactId: string): Promise<boolean> {
    const { messenger, userId } = this.contacts();
    return messenger.isVerified(userId, contactId);
  }

  /** Undo `verifyContact()`. */
  async clearVerification(contactId: string): Promise<void> {
    const { messenger, userId } = this.contacts();
    await messenger.clearVerification(userId, contactId);
  }

  private contacts(): { messenger: OlmMessenger; userId: string } {
    if (!this.currentUser) {
      throw new SessionError('No current user set. Call setCurrentUser() first.');
    }
    const { keyStore, keyDirectory } = this.config;
    return { messenger: new OlmMessenger(keyStore, keyDirectory), userId: this.currentUser.id };
  }

  private createChatSession(userA: UserProfile, userB: UserProfile): ChatSession {
    // The same ID regardless of user order
    const [first, second] = [userA.id, userB.id].sort();
    const { keyStore, keyDirectory, storageProvider, readLegacyMessages } = this.config;
    return new ChatSession(`${first}-${second}`, toUserProfile(userA), toUserProfile(userB), {
      keyStore,
      keyDirectory,
      storageProvider,
      readLegacyMessages,
    });
  }

  /**
   * Get the current active user
   */
  getCurrentUser(): UserProfile | null {
    return this.currentUser;
  }

  /**
   * Start a 1:1 chat session between two users
   */
  async startSession(userA: UserProfile, userB: UserProfile): Promise<ChatSession> {
    const session = this.createChatSession(userA, userB);
    const sessionId = session.id;

    try {
      await session.initialize();
      logger.info('Chat session created', { sessionId, userIds: [userA.id, userB.id] });
      this.emit(EVENTS.SESSION_CREATED, session);
      return session;
    } catch (error) {
      if (error instanceof IdentityChangedError) {
        this.emit(EVENTS.ERROR, error);
        throw error;
      }
      const sessionError = new SessionError(
        'Failed to create chat session',
        { sessionId, error: error instanceof Error ? error.message : String(error) }
      );
      logger.error('Session creation failed', sessionError);
      this.emit(EVENTS.ERROR, sessionError);
      throw sessionError;
    }
  }

  /**
   * Create a new group with members
   */
  async createGroup(name: string, members: UserProfile[]): Promise<GroupSession> {
    validateGroupName(name);
    validateGroupMembers(members.length);

    const group: Group = {
      id: generateUUID(),
      name,
      members: members.map(toUserProfile),
      createdAt: Date.now(),
    };

    try {
      await this.config.groupStore.create(group);
      await this.membersOf(group.id)?.start(group.members.map(({ id }) => id));
      const session = this.createGroupSession(group);
      logger.info('Group created', { groupId: group.id, memberCount: members.length });
      this.emit(EVENTS.GROUP_CREATED, session);
      return session;
    } catch (error) {
      const storageError = new StorageError(
        'Failed to create group',
        true,
        { groupName: name, error: error instanceof Error ? error.message : String(error) }
      );
      logger.error('Group creation failed', storageError);
      this.emit(EVENTS.ERROR, storageError);
      throw storageError;
    }
  }

  /**
   * Add a member to a group. They can read messages sent from now on, not earlier ones.
   * Your server must check that the caller may do this.
   */
  async addGroupMember(groupId: string, user: UserProfile): Promise<GroupSession> {
    return this.updateMembers(groupId, (members) => {
      if (members.some(({ id }) => id === user.id)) {
        throw new ValidationError('User is already a member of this group', { groupId, userId: user.id });
      }
      validateGroupMembers(members.length + 1);
      return [...members, toUserProfile(user)];
    });
  }

  /**
   * Remove a member from a group. They keep what they already received, but get no key
   * for messages sent from now on. Your server must check that the caller may do this.
   */
  async removeGroupMember(groupId: string, userId: string): Promise<GroupSession> {
    return this.updateMembers(groupId, (members) => {
      const remaining = members.filter(({ id }) => id !== userId);
      if (remaining.length === members.length) {
        throw new ValidationError('User is not a member of this group', { groupId, userId });
      }
      return remaining;
    });
  }

  private async updateMembers(
    groupId: string,
    change: (members: UserProfile[]) => UserProfile[]
  ): Promise<GroupSession> {
    try {
      const group = await this.config.groupStore.findById(groupId);
      if (!group) {
        throw new SessionError(`Group not found: ${groupId}`, { groupId });
      }
      const updated: Group = { ...group, members: change(group.members) };
      await this.config.groupStore.save(updated);
      // Only this user's own change; others stay to be reported
      const idsOf = (list: UserProfile[]) => list.map(({ id }) => id);
      const [before, after] = [idsOf(group.members), idsOf(updated.members)];
      await this.membersOf(groupId)?.apply({
        added: after.filter((id) => !before.includes(id)),
        removed: before.filter((id) => !after.includes(id)),
      });
      const session = this.createGroupSession(updated);
      logger.info('Group members changed', { groupId, memberCount: updated.members.length });
      this.emit(EVENTS.GROUP_UPDATED, session);
      return session;
    } catch (error) {
      const updateError = error instanceof SDKError
        ? error
        : new StorageError(
            'Failed to update group',
            true,
            { groupId, error: error instanceof Error ? error.message : String(error) }
          );
      logger.error('Group update failed', updateError);
      this.emit(EVENTS.ERROR, updateError);
      throw updateError;
    }
  }

  private membersOf(groupId: string): GroupMembers | undefined {
    return this.currentUser
      ? new GroupMembers(this.config.keyStore, this.currentUser.id, groupId)
      : undefined;
  }

  private createGroupSession(group: Group): GroupSession {
    const { keyStore, keyDirectory, storageProvider, readLegacyMessages } = this.config;
    return new GroupSession(group, {
      keyStore,
      keyDirectory,
      storageProvider,
      readLegacyMessages,
      confirmNewMembers: this.config.confirmNewMembers,
      onMembersChanged: (change) => void this.emit(EVENTS.GROUP_MEMBERS_CHANGED, change),
      findGroup: (id) => this.config.groupStore.findById(id),
      findMessage: (id) => this.config.messageStore.findById(id),
    });
  }

  /**
   * Tell a group session that its message is on its way. A failure is harmless: later
   * messages just stay larger.
   */
  private async confirmSent(session: ChatSession | GroupSession, message: Message): Promise<void> {
    if (!(session instanceof GroupSession)) return;
    try {
      await session.confirmSent(message);
    } catch (error) {
      logger.warn('Could not record a sent group message', {
        messageId: message.id,
        errorType: error instanceof Error ? error.name : typeof error,
      });
    }
  }

  /**
   * Load an existing group by ID
   */
  async loadGroup(id: string): Promise<GroupSession> {
    try {
      const group = await this.config.groupStore.findById(id);
      if (!group) {
        throw new SessionError(`Group not found: ${id}`, { groupId: id });
      }

      const session = this.createGroupSession(group);
      logger.debug('Group loaded', { groupId: id });
      return session;
    } catch (error) {
      if (error instanceof SessionError) {
        this.emit(EVENTS.ERROR, error);
        throw error;
      }
      const storageError = new StorageError(
        'Failed to load group',
        true,
        { groupId: id, error: error instanceof Error ? error.message : String(error) }
      );
      logger.error('Group load failed', storageError);
      this.emit(EVENTS.ERROR, storageError);
      throw storageError;
    }
  }

  /**
   * Send a message in a chat session (1:1 or group)
   */
  async sendMessage(
    session: ChatSession | GroupSession,
    plaintext: string
  ): Promise<Message> {
    if (!this.currentUser) {
      throw new SessionError("No current user set. Call setCurrentUser() first.");
    }

    validateMessage(plaintext);

    let message: Message;
    try {
      if (session instanceof ChatSession) {
        message = await session.encrypt(plaintext, this.currentUser.id);
      } else {
        message = await session.encrypt(plaintext, this.currentUser.id);
      }

      // Store the message
      await this.config.messageStore.create(message);
      logger.debug('Message stored', { messageId: message.id });

      // Send via transport if available
      if (this.config.transport) {
        if (this.config.transport.isConnected()) {
          try {
            await this.config.transport.send(message);
            logger.debug('Message sent via transport', { messageId: message.id });
            await this.confirmSent(session, message);
            this.emit(EVENTS.MESSAGE_SENT, message);
          } catch (error) {
            // Queue message for retry
            this.messageQueue.enqueue(message);
            this.messageQueue.markFailed(
              message.id,
              error instanceof Error ? error : new Error(String(error))
            );
            logger.warn('Message send failed, queued for retry', { messageId: message.id });
            this.emit(EVENTS.MESSAGE_FAILED, message, error);
          }
        } else {
          // Queue message if offline
          this.messageQueue.enqueue(message);
          logger.info('Message queued (offline)', { messageId: message.id });
        }
      } else {
        await this.confirmSent(session, message);
      }

      return message;
    } catch (error) {
      const sendError = error instanceof Error ? error : new Error(String(error));
      logger.error('Failed to send message', sendError);
      this.emit(EVENTS.ERROR, sendError);
      throw sendError;
    }
  }

  /**
   * Send a media message in a chat session (1:1 or group)
   */
  async sendMediaMessage(
    session: ChatSession | GroupSession,
    caption: string,
    media: MediaAttachment
  ): Promise<Message> {
    if (!this.currentUser) {
      throw new SessionError("No current user set. Call setCurrentUser() first.");
    }

    let message: Message;
    try {
      if (session instanceof ChatSession) {
        message = await session.encryptMedia(caption, media, this.currentUser.id);
      } else {
        message = await session.encryptMedia(caption, media, this.currentUser.id);
      }

      // Store the message
      await this.config.messageStore.create(message);
      logger.debug('Media message stored', { messageId: message.id, mediaType: media.type });

      // Send via transport if available
      if (this.config.transport) {
        if (this.config.transport.isConnected()) {
          try {
            await this.config.transport.send(message);
            logger.debug('Media message sent via transport', { messageId: message.id });
            await this.confirmSent(session, message);
            this.emit(EVENTS.MESSAGE_SENT, message);
          } catch (error) {
            // Queue message for retry
            this.messageQueue.enqueue(message);
            this.messageQueue.markFailed(
              message.id,
              error instanceof Error ? error : new Error(String(error))
            );
            logger.warn('Media message send failed, queued for retry', { messageId: message.id });
            this.emit(EVENTS.MESSAGE_FAILED, message, error);
          }
        } else {
          // Queue message if offline
          this.messageQueue.enqueue(message);
          logger.info('Media message queued (offline)', { messageId: message.id });
        }
      } else {
        await this.confirmSent(session, message);
      }

      return message;
    } catch (error) {
      const sendError = error instanceof Error ? error : new Error(String(error));
      logger.error('Failed to send media message', sendError);
      this.emit(EVENTS.ERROR, sendError);
      throw sendError;
    }
  }

  /**
   * Decrypt a message
   */
  async decryptMessage(message: Message, user: UserProfile): Promise<string> {
    try {
      if (message.groupId) {
        // Group message
        const group = await this.config.groupStore.findById(message.groupId);
        if (!group) {
          throw new SessionError(`Group not found: ${message.groupId}`, { groupId: message.groupId });
        }
        return await this.createGroupSession(group).decrypt(message, user);
      } else {
        // 1:1 message - need to find the session
        const otherUserId =
          message.senderId === user.id ? message.receiverId : message.senderId;
        if (!otherUserId) {
          throw new SessionError("Invalid message: missing receiver/sender");
        }

        const otherUser = await this.config.userStore.findById(otherUserId);
        if (!otherUser) {
          throw new SessionError(`User not found: ${otherUserId}`, { userId: otherUserId });
        }

        return await this.createChatSession(user, otherUser).decrypt(message, user);
      }
    } catch (error) {
      const decryptError = error instanceof Error ? error : new Error(String(error));
      logger.error('Failed to decrypt message', decryptError);
      this.emit(EVENTS.ERROR, decryptError);
      throw decryptError;
    }
  }

  /**
   * Decrypt a media message
   */
  async decryptMediaMessage(
    message: Message,
    user: UserProfile
  ): Promise<{ text: string; media: MediaAttachment }> {
    if (!message.media) {
      throw new SessionError("Message does not contain media");
    }

    try {
      if (message.groupId) {
        // Group media message
        const group = await this.config.groupStore.findById(message.groupId);
        if (!group) {
          throw new SessionError(`Group not found: ${message.groupId}`, { groupId: message.groupId });
        }
        return await this.createGroupSession(group).decryptMedia(message, user);
      } else {
        // 1:1 media message
        const otherUserId =
          message.senderId === user.id ? message.receiverId : message.senderId;
        if (!otherUserId) {
          throw new SessionError("Invalid message: missing receiver/sender");
        }

        const otherUser = await this.config.userStore.findById(otherUserId);
        if (!otherUser) {
          throw new SessionError(`User not found: ${otherUserId}`, { userId: otherUserId });
        }

        return await this.createChatSession(user, otherUser).decryptMedia(message, user);
      }
    } catch (error) {
      const decryptError = error instanceof Error ? error : new Error(String(error));
      logger.error('Failed to decrypt media message', decryptError);
      this.emit(EVENTS.ERROR, decryptError);
      throw decryptError;
    }
  }

  /**
   * Get messages for a user
   */
  async getMessagesForUser(userId: string): Promise<Message[]> {
    try {
      return await this.config.messageStore.listByUser(userId);
    } catch (error) {
      const storageError = new StorageError(
        'Failed to get messages for user',
        true,
        { userId, error: error instanceof Error ? error.message : String(error) }
      );
      logger.error('Get messages failed', storageError);
      this.emit(EVENTS.ERROR, storageError);
      throw storageError;
    }
  }

  /**
   * Get messages for a group
   */
  async getMessagesForGroup(groupId: string): Promise<Message[]> {
    try {
      return await this.config.messageStore.listByGroup(groupId);
    } catch (error) {
      const storageError = new StorageError(
        'Failed to get messages for group',
        true,
        { groupId, error: error instanceof Error ? error.message : String(error) }
      );
      logger.error('Get messages failed', storageError);
      this.emit(EVENTS.ERROR, storageError);
      throw storageError;
    }
  }

  // ========== Public Accessor Methods ==========

  /**
   * Get the transport adapter
   */
  getTransport(): TransportAdapter | undefined {
    return this.config.transport;
  }

  /**
   * Get all users
   */
  async listUsers(): Promise<UserProfile[]> {
    try {
      return await this.config.userStore.list();
    } catch (error) {
      const storageError = new StorageError(
        'Failed to list users',
        true,
        { error: error instanceof Error ? error.message : String(error) }
      );
      logger.error('List users failed', storageError);
      this.emit(EVENTS.ERROR, storageError);
      throw storageError;
    }
  }

  /**
   * Get user by ID
   */
  async getUserById(userId: string): Promise<UserProfile | undefined> {
    try {
      return await this.config.userStore.findById(userId);
    } catch (error) {
      const storageError = new StorageError(
        'Failed to get user',
        true,
        { userId, error: error instanceof Error ? error.message : String(error) }
      );
      logger.error('Get user failed', storageError);
      this.emit(EVENTS.ERROR, storageError);
      throw storageError;
    }
  }

  /**
   * Get all groups
   */
  async listGroups(): Promise<Group[]> {
    try {
      return await this.config.groupStore.list();
    } catch (error) {
      const storageError = new StorageError(
        'Failed to list groups',
        true,
        { error: error instanceof Error ? error.message : String(error) }
      );
      logger.error('List groups failed', storageError);
      this.emit(EVENTS.ERROR, storageError);
      throw storageError;
    }
  }

  /**
   * Get connection state
   */
  getConnectionState(): ConnectionState {
    if (!this.config.transport) {
      return ConnectionState.DISCONNECTED;
    }
    return this.config.transport.getConnectionState();
  }

  /**
   * Check if connected
   */
  isConnected(): boolean {
    if (!this.config.transport) {
      return false;
    }
    return this.config.transport.isConnected();
  }

  /**
   * Disconnect transport
   */
  async disconnect(): Promise<void> {
    if (this.config.transport) {
      await this.config.transport.disconnect();
      logger.info('Transport disconnected');
    }
  }

  /**
   * Reconnect transport
   */
  async reconnect(): Promise<void> {
    if (this.config.transport) {
      await this.config.transport.reconnect();
      logger.info('Transport reconnected');
    }
  }

  /**
   * Get message queue status
   */
  getQueueStatus(): {
    size: number;
    pending: number;
    retryable: number;
  } {
    return {
      size: this.messageQueue.size(),
      pending: this.messageQueue.getPendingMessages().length,
      retryable: this.messageQueue.getRetryableMessages().length,
    };
  }
}

// Export adapters and implementations
export * from "./stores/adapters.js";
export * from "./stores/memory/userStore.js";
export * from "./stores/memory/messageStore.js";
export * from "./stores/memory/groupStore.js";
export * from "./stores/memory/keyDirectory.js";
export * from "./keystore/adapters.js";
export * from "./keystore/memoryKeyStore.js";
export * from "./keystore/encryptedFileKeyStore.js";
export * from "./keystore/indexedDBKeyStore.js";
export * from "./transport/adapters.js";
export * from "./transport/memoryTransport.js";
export * from "./transport/websocketClient.js";
export * from "./transport/serverKeyDirectory.js";
export * from "./models/user.js";
export * from "./models/deviceKeys.js";
export type { PublishKeysOptions } from "./crypto/deviceKeyManager.js";
export * from "./models/message.js";
export * from "./models/group.js";
export * from "./models/mediaTypes.js";
export * from "./chat/ChatSession.js";
export * from "./chat/GroupSession.js";
export type { GroupMembersChange, GroupMembersOptions } from "./chat/groupMembers.js";
export * from "./utils/errors.js";
export * from "./utils/logger.js";
export * from "./utils/validation.js";
export * from "./utils/mediaUtils.js";
export * from "./storage/adapters.js";
export * from "./storage/localStorage.js";
export * from "./storage/s3Storage.js";
export * from "./constants.js";
