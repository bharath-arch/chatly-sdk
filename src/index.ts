/**
 * The main package. Runs in Node.js and browsers. Start with {@link ChatSDK}.
 *
 * @module chatly-sdk
 */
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
import type { CallSignal } from "./calls/signals.js";
import { generateIdentityKeyPair, isMatchingKeyPair } from "./crypto/keys.js";
import { DeviceKeyManager } from "./crypto/deviceKeyManager.js";
import type { PublishKeysOptions } from "./crypto/deviceKeyManager.js";
import { OlmMessenger } from "./crypto/olmMessenger.js";
import { generateUUID } from "./crypto/uuid.js";
import { logger, LogLevel } from "./utils/logger.js";
import { validateUsername, validateReceivedMessage, validateMessage, validateGroupName, validateGroupMembers } from "./utils/validation.js";
import { GroupMembers } from "./chat/groupMembers.js";
import type { GroupMembersChange } from "./chat/groupMembers.js";
import { ConfigError, IdentityChangedError, NetworkError, SDKError, SessionError, StorageError, TransportError, ValidationError } from "./utils/errors.js";
import { Outbox } from "./chat/outbox.js";
import { readReceipt, ReceiptSender } from "./chat/receipts.js";
import { GroupMessenger } from "./crypto/groupMessenger.js";
import { EVENTS, ConnectionState } from "./constants.js";

/** How far ahead another clock may be before its time is ignored */
const MAX_CLOCK_DIFFERENCE = 5 * 60 * 1000;
const MAX_REMEMBERED = 10_000;

// With the sender, so that nobody can suppress someone else's message by reusing its ID
const receivedKey = ({ senderId, id }: Message) => JSON.stringify([senderId, id]);

function remember(set: Set<string>, key: string): void {
  set.add(key);
  if (set.size > MAX_REMEMBERED) set.delete(set.values().next().value!);
}

/** @internal */
export interface ReceivedCallSignal {
  callId: string;
  /** Who sent it. Proven by the encryption, not by the server */
  contactId: string;
  signal: CallSignal;
}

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
   * and `group:members-changed` reports them. Do not send to the same group in here: that
   * message would wait for this one.
   */
  confirmNewMembers?: (change: GroupMembersChange) => boolean | Promise<boolean>;
  transport?: TransportAdapter;
  /**
   * Tell senders when their message was decrypted on this device. Default: true. Needs a
   * transport. Read receipts are separate, see `markAsRead()`.
   */
  deliveryReceipts?: boolean;
  logLevel?: LogLevel;
}

/**
 * Main ChatSDK class - WhatsApp-style chat SDK
 * Extends EventEmitter to provide event-driven architecture
 * 
 * Events:
 * - message:sent - Emitted when a message is sent
 * - message:received - Emitted when a message is received
 * - message:failed - Emitted when sending fails, with whether it will be tried again
 * - message:delivered - Emitted when a recipient's device decrypted a message
 * - message:read - Emitted when a recipient read a message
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
  /** Set while there is a user and a transport */
  private outbox: Outbox | undefined;
  private receipts: ReceiptSender | undefined;
  private callHandler: ((received: ReceivedCallSignal) => void) | undefined;
  /** Who the transport is connected as */
  private connectedAs: string | undefined;
  private readonly turns = new Map<string, Promise<void>>();
  /** The latest timestamp per group or contact */
  private readonly latest = new Map<string, number>();
  /** Messages received since the start, to recognise repeated ones */
  private readonly received = new Set<string>();
  /** Of those, the ones that were not decrypted yet */
  private readonly unconfirmed = new Set<string>();

  constructor(config: ChatSDKConfig) {
    super();
    if (!config.keyStore) {
      throw new ConfigError("ChatSDK needs a keyStore to hold private keys on this device");
    }
    if (!config.keyDirectory) {
      throw new ConfigError("ChatSDK needs a keyDirectory to exchange public encryption keys");
    }
    this.config = config;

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
      try {
        validateReceivedMessage(message);
      } catch (error) {
        logger.warn('Dropped a message from the server', error);
        return true; // Delivering it again would not help
      }
      logger.debug('Message received via transport', { messageId: message.id });
      if (message.type === 'system') return this.receiveSystem(message);
      const key = receivedKey(message);
      // Sent twice, because the sender did not hear that it arrived
      if (this.received.has(key)) return true;
      const stored = await this.storeReceived(message);
      if (stored) remember(this.received, key);
      remember(this.unconfirmed, key);
      this.noteTimestamp(message);
      this.emit(EVENTS.MESSAGE_RECEIVED, message);
      return stored;
    });

    // Handle connection state changes
    if (this.config.transport.onConnectionStateChange) {
      this.config.transport.onConnectionStateChange((state: ConnectionState) => {
        logger.info('Connection state changed', { state });
        this.emit(EVENTS.CONNECTION_STATE_CHANGED, state);
        if (state === ConnectionState.CONNECTED) this.connected();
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

  private openOutbox(userId: string, transport: TransportAdapter): Promise<Outbox> {
    return Outbox.open(this.config.keyStore, userId, {
      // While switching users, the transport can still be connected as the previous one
      isConnected: () => this.connectedAs === userId && transport.isConnected(),
      send: async (message) => {
        await transport.send(message);
        await this.confirmSent(message);
      },
      onSent: (message) => {
        if (message.type !== 'system') this.emit(EVENTS.MESSAGE_SENT, message);
      },
      onFailed: (message, error, willRetry) => {
        if (message.type !== 'system') this.emit(EVENTS.MESSAGE_FAILED, message, error, { willRetry });
      },
    });
  }

  private connected(): void {
    this.connectedAs = this.currentUser?.id;
    this.outbox?.resume();
  }

  /** Returns whether the server can forget the message. Never throws. */
  private async receiveSystem(message: Message): Promise<boolean> {
    const { currentUser } = this;
    if (!currentUser || message.receiverId !== currentUser.id) return true;
    const { messageStore, groupStore } = this.config;
    const { id, senderId, timestamp, ciphertext } = message;
    /** Runs once the message is used up, so that a handler cannot make it arrive again */
    let report = () => {};
    try {
      await this.contacts().messenger.receiveSystem(
        { id, senderId, receiverId: currentUser.id, timestamp, type: 'system' },
        ciphertext,
        ['receipt', 'call'],
        async (content) => {
          if (content.kind === 'call') {
            const { callId, signal } = content;
            report = () => this.callHandler?.({ callId, contactId: senderId, signal });
            return;
          }
          const receipts = await readReceipt(content, message, currentUser.id, messageStore, groupStore);
          const event = content.status === 'read' ? EVENTS.MESSAGE_READ : EVENTS.MESSAGE_DELIVERED;
          report = () => receipts.forEach((receipt) => this.emit(event, receipt));
        }
      );
    } catch (error) {
      logger.warn('Could not read a system message', error);
      // Trying again only helps if a store or the server failed
      return error instanceof SDKError && !error.retryable;
    }
    try {
      report();
    } catch (error) {
      logger.error('A handler of a system message failed', error);
    }
    return true;
  }

  /**
   * Used by `chatly-sdk/calls`. `lockName` is set if several tabs share the key store.
   *
   * @internal
   */
  callContext(): { userId: string; lockName: string | undefined } {
    return { userId: this.requireUser(), lockName: this.config.keyStore.lockName };
  }

  /**
   * Used by `chatly-sdk/calls`. The members of a group who may get keys. Someone new is
   * left out if `confirmNewMembers` refuses them, and added to `refused`, so that the app is
   * not asked again. Rejects if the user is not a member.
   *
   * @internal
   */
  async callMembers(userId: string, groupId: string, refused: Set<string>): Promise<string[]> {
    if (this.requireUser() !== userId) throw new SessionError('Another user is signed in now', { userId });
    const group = await this.config.groupStore.findById(groupId);
    const memberIds = group?.members.map(({ id }) => id) ?? [];
    if (!memberIds.includes(userId)) throw new SessionError('You are not a member of this group', { groupId });
    const { keyStore, confirmNewMembers } = this.config;
    const members = new GroupMembers(keyStore, userId, groupId);
    const accepted = () => memberIds.filter((id) => !refused.has(id));
    try {
      await members.check(accepted(), {
        confirmNewMembers: confirmNewMembers && (async (change) => {
          const isConfirmed = (await confirmNewMembers(change)) === true;
          if (!isConfirmed) for (const id of change.added) refused.add(id);
          return isConfirmed;
        }),
        onMembersChanged: (change) => void this.emit(EVENTS.GROUP_MEMBERS_CHANGED, change),
      });
    } catch (error) {
      // Refused. Everyone else can still take part
      if (!(error instanceof SessionError)) throw error;
    }
    return accepted();
  }

  /**
   * Used by `chatly-sdk/calls`.
   *
   * @internal
   */
  async isGroupMember(groupId: string, contactId: string): Promise<boolean> {
    const group = await this.config.groupStore.findById(groupId);
    return group?.members.some(({ id }) => id === contactId) ?? false;
  }

  /**
   * Used by `chatly-sdk/calls`. Replaces the handler. It gets signals of any contact that
   * the server lets through, in the order they arrive.
   *
   * @internal
   */
  onCallSignal(handler: ((received: ReceivedCallSignal) => void) | undefined): void {
    this.callHandler = handler;
  }

  /**
   * Used by `chatly-sdk/calls`. Sends a signal now or rejects. It does not go through the
   * outbox: it must not wait for messages, and is worthless after a restart. With
   * `identityKey`, it is not sent to anyone who has another one.
   *
   * @internal
   */
  async sendCallSignal(userId: string, contactId: string, callId: string, signal: CallSignal, identityKey?: string): Promise<void> {
    if (this.requireUser() !== userId) {
      throw new SessionError('Another user is signed in now', { userId });
    }
    if (contactId === userId) throw new ValidationError('You cannot call yourself', { userId });
    const { transport } = this.config;
    // While switching users, the transport can still be connected as the previous one
    const isConnected = () => this.connectedAs === userId && transport?.isConnected() === true;
    if (!isConnected()) throw new NetworkError('Not connected, so calls are not possible');
    const envelope = {
      id: generateUUID(),
      senderId: userId,
      receiverId: contactId,
      timestamp: Date.now(),
      type: 'system' as const,
    };
    const ciphertext = await this.contacts().messenger.encryptSignal(envelope, {
      type: 'system',
      kind: 'call',
      callId,
      signal,
    });
    // After encrypting, because it is certain only now which identity can read it
    if (identityKey !== undefined && !(await this.hasCallIdentity(userId, contactId, identityKey))) {
      throw new SessionError('This is not the person who was let into the call', { contactId });
    }
    if (!isConnected()) throw new NetworkError('The connection closed before the signal was sent');
    await transport!.send({ ...envelope, ciphertext, iv: '' });
  }

  /**
   * Used by `chatly-sdk/calls`. Whether signals of a contact are encrypted with this
   * identity, once at least one was exchanged.
   *
   * @internal
   */
  async hasCallIdentity(userId: string, contactId: string, identityKey: string): Promise<boolean> {
    return (await this.contacts().messenger.knownIdentity(userId, contactId))?.identityKey === identityKey;
  }

  /**
   * Used by `chatly-sdk/calls`. The identity key of a contact, also if the user never wrote
   * to them.
   *
   * @internal
   */
  async callIdentity(userId: string, contactId: string): Promise<string | undefined> {
    return (await this.contacts().messenger.identityOf(userId, contactId))?.identityKey;
  }

  /**
   * Used by `chatly-sdk/calls`. The names in a group, by user ID.
   *
   * @internal
   */
  async callNames(groupId: string): Promise<Map<string, string>> {
    const group = await this.config.groupStore.findById(groupId);
    return new Map(group?.members.map(({ id, username }) => [id, username]));
  }

  /**
   * Used by `chatly-sdk/calls`. Forgets the keys of a call that is over.
   *
   * @internal
   */
  async endCallSession(userId: string, contactId: string, callId: string): Promise<void> {
    const { keyStore, keyDirectory } = this.config;
    await new OlmMessenger(keyStore, keyDirectory).endCall(userId, contactId, callId);
  }

  /**
   * The time for a new message: later than every message seen in the conversation, so that
   * a reply sorts after what it answers even if this device's clock is behind.
   */
  private nextTimestamp(conversation: string): number {
    const time = Math.max(Date.now(), (this.latest.get(conversation) ?? 0) + 1);
    this.latest.set(conversation, time);
    return time;
  }

  private noteTimestamp({ groupId, senderId, timestamp }: Message): void {
    const conversation = groupId ?? senderId;
    const time = Number(timestamp);
    // One wrong clock must not push everyone's messages far into the future
    if (time > Date.now() + MAX_CLOCK_DIFFERENCE) return;
    this.latest.set(conversation, Math.max(time, this.latest.get(conversation) ?? 0));
  }

  /** Confirm delivery once a message can be read here, and only the first time. */
  private confirmDelivery(message: Message, user: UserProfile): void {
    if (user.id !== this.currentUser?.id || !this.unconfirmed.delete(receivedKey(message))) return;
    if (this.config.deliveryReceipts !== false) this.receipts?.add('delivered', message);
  }

  /**
   * Create a new user with generated identity keys. The private key goes to the
   * key store; only the public profile is stored, emitted and returned.
   */
  async createUser(username: string): Promise<UserProfile> {
    validateUsername(username);

    const keyPair = await generateIdentityKeyPair();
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
        !(await isMatchingKeyPair(identity)))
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
    const profile = toUserProfile(user);
    const { transport, keyStore, keyDirectory } = this.config;
    if (transport && this.outbox?.userId !== user.id) {
      // Loaded before switching, so that nothing is sent as the wrong user in between
      const outbox = await this.openOutbox(user.id, transport);
      this.outbox?.stop();
      this.outbox = outbox;
      this.receipts = new ReceiptSender(user.id, new OlmMessenger(keyStore, keyDirectory), async (message) => {
        outbox.assertNotFull();
        await outbox.add(message).saved;
      });
      this.connectedAs = undefined;
    }
    this.currentUser = profile;
    logger.info('Current user set', { userId: user.id });

    if (transport) {
      try {
        await transport.connect(user.id);
        this.connected();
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
    // Whoever the current user is talking to
    const contactId = userA.id === this.currentUser?.id ? userB.id : userA.id;
    return new ChatSession(`${first}-${second}`, toUserProfile(userA), toUserProfile(userB), {
      now: () => this.nextTimestamp(contactId),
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
      now: () => this.nextTimestamp(group.id),
      confirmNewMembers: this.config.confirmNewMembers,
      onMembersChanged: (change) => void this.emit(EVENTS.GROUP_MEMBERS_CHANGED, change),
      findGroup: (id) => this.config.groupStore.findById(id),
      findMessage: (id) => this.config.messageStore.findById(id),
    });
  }

  /**
   * Record that a group message is on its way. A failure is harmless: later messages just
   * stay larger.
   */
  private async confirmSent(message: Message): Promise<void> {
    if (message.groupId === undefined) return;
    try {
      const { keyStore, keyDirectory } = this.config;
      const { id, senderId, groupId, timestamp, type } = message;
      await new GroupMessenger(keyStore, keyDirectory).confirmSent(
        { id, senderId, groupId, timestamp, type },
        message.ciphertext
      );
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
   * Send a message in a chat session (1:1 or group).
   *
   * Resolves once the message is saved, and was sent if possible. If not, it is kept in
   * the key store and sent as soon as it can be, also after a restart. Messages of one
   * conversation arrive in the order of these calls.
   */
  async sendMessage(
    session: ChatSession | GroupSession,
    plaintext: string
  ): Promise<Message> {
    const userId = this.requireUser();
    validateMessage(plaintext);
    return this.submit(session, (inTurn) => inTurn(() => session.encrypt(plaintext, userId)));
  }

  /**
   * Send a media message in a chat session (1:1 or group). It takes its place in the
   * conversation once the file is uploaded, so that text does not wait for a large file.
   */
  async sendMediaMessage(
    session: ChatSession | GroupSession,
    caption: string,
    media: MediaAttachment
  ): Promise<Message> {
    const userId = this.requireUser();
    return this.submit(session, async (inTurn) => {
      const message = await session.encryptMedia(caption, media, userId);
      return inTurn(async () => message);
    });
  }

  private requireUser(): string {
    if (!this.currentUser) {
      throw new SessionError("No current user set. Call setCurrentUser() first.");
    }
    return this.currentUser.id;
  }

  /** `create` must pass the last step to `inTurn`, which keeps the order of the calls. */
  private async submit(
    session: ChatSession | GroupSession,
    create: (inTurn: (last: () => Promise<Message>) => Promise<Message>) => Promise<Message>
  ): Promise<Message> {
    const { outbox } = this;
    let sending: Promise<void> | undefined;
    try {
      outbox?.assertNotFull(); // Before encrypting, so that the message is refused as a whole
      const message = await create((last) =>
        this.inTurn(session instanceof ChatSession ? session.id : session.group.id, async () => {
          const message = await last();
          await this.config.messageStore.create(message);
          logger.debug('Message stored', { messageId: message.id });
          const saved = outbox?.add(message);
          sending = saved?.tried;
          await saved?.saved;
          return message;
        })
      );
      if (outbox) await sending;
      else await this.confirmSent(message);
      return message;
    } catch (error) {
      const sendError = error instanceof Error ? error : new Error(String(error));
      logger.error('Failed to send message', sendError);
      this.emit(EVENTS.ERROR, sendError);
      throw sendError;
    }
  }

  /** Run one task at a time per conversation, in the order of the calls. */
  private inTurn<T>(conversation: string, task: () => Promise<T>): Promise<T> {
    const result = (this.turns.get(conversation) ?? Promise.resolve()).then(task);
    const settled = result.then(() => {}, () => {}).then(() => {
      if (this.turns.get(conversation) === settled) this.turns.delete(conversation);
    });
    this.turns.set(conversation, settled);
    return result;
  }

  /**
   * Tell the senders that the user has read their messages. Call it when the messages are
   * shown, or not at all if the user turned read receipts off.
   */
  markAsRead(messages: Message | Message[]): void {
    this.requireUser();
    for (const message of [messages].flat()) this.receipts?.add('read', message);
  }

  /**
   * Decrypt a message
   */
  async decryptMessage(message: Message, user: UserProfile): Promise<string> {
    try {
      validateReceivedMessage(message);
      if (message.groupId) {
        // Group message
        const group = await this.config.groupStore.findById(message.groupId);
        if (!group) {
          throw new SessionError(`Group not found: ${message.groupId}`, { groupId: message.groupId });
        }
        const text = await this.createGroupSession(group).decrypt(message, user);
        this.confirmDelivery(message, user);
        return text;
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

        const text = await this.createChatSession(user, otherUser).decrypt(message, user);
        this.confirmDelivery(message, user);
        return text;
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
    if (!message?.media) {
      throw new SessionError("Message does not contain media");
    }

    try {
      validateReceivedMessage(message);
      if (message.groupId) {
        // Group media message
        const group = await this.config.groupStore.findById(message.groupId);
        if (!group) {
          throw new SessionError(`Group not found: ${message.groupId}`, { groupId: message.groupId });
        }
        const opened = await this.createGroupSession(group).decryptMedia(message, user);
        this.confirmDelivery(message, user);
        return opened;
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

        const opened = await this.createChatSession(user, otherUser).decryptMedia(message, user);
        this.confirmDelivery(message, user);
        return opened;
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
      await this.receipts?.flush();
      this.connectedAs = undefined;
      this.outbox?.pause();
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
      this.connected();
      logger.info('Transport reconnected');
    }
  }

  /**
   * Messages, including receipts, that the server has not confirmed yet. `pending` were
   * not tried yet, and `retryable` failed and will be tried again.
   */
  getQueueStatus(): {
    size: number;
    pending: number;
    retryable: number;
  } {
    const { size = 0, retrying = 0 } = this.outbox ?? {};
    return { size, pending: size - retrying, retryable: retrying };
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
export * from "./keystore/indexedDBKeyStore.js";
export * from "./transport/adapters.js";
export * from "./transport/memoryTransport.js";
export * from "./transport/websocketClient.js";
export * from "./transport/serverKeyDirectory.js";
export * from "./transport/serverIceServers.js";
export * from "./transport/serverGroupCalls.js";
export * from "./models/user.js";
export * from "./models/deviceKeys.js";
export type { PublishKeysOptions } from "./crypto/deviceKeyManager.js";
export type { FindMessage } from "./crypto/groupMessenger.js";
export * from "./models/message.js";
export * from "./models/group.js";
export * from "./models/mediaTypes.js";
export * from "./chat/ChatSession.js";
export * from "./chat/GroupSession.js";
export type { GroupMembersChange, GroupMembersOptions } from "./chat/groupMembers.js";
export type { MessageReceipt } from "./chat/receipts.js";
export * from "./utils/errors.js";
export * from "./utils/logger.js";
export * from "./utils/validation.js";
export * from "./utils/mediaUtils.js";
export * from "./storage/adapters.js";
export * from "./constants.js";
