import type { KeyStore } from "../keystore/adapters.js";
import type { KeyDirectoryAdapter } from "../stores/adapters.js";
import { EncryptionError, SessionError } from "../utils/errors.js";
import { exclusively } from "./deviceKeyManager.js";
import {
  createPayload,
  decoder,
  encodePayload,
  encoder,
  loadRecord,
  parsePayload,
  RECORD_VERSION,
  saveRecord,
  userContent,
} from "./messagePayload.js";
import type { DirectEnvelope, GroupEnvelope, MessageContent } from "./messagePayload.js";
import { OlmMessenger } from "./olmMessenger.js";
import { generateUUID } from "./uuid.js";
import { base64ToBytes, bytesToBase64 } from "./utils.js";
import { loadVodozemac, MegolmInboundSession, MegolmOutboundSession } from "./vodozemac/index.js";

// Megolm does not recover from a leaked key by itself, so a key is replaced after this
// many messages or this long, as well as when the members change.
const MAX_MESSAGES = 100;
const MAX_AGE = 7 * 24 * 60 * 60 * 1000;

const WIRE_PREFIX = "chatly3g.";

/**
 * The `ciphertext` field of a group message. Everything but `message` is unauthenticated
 * routing data: changing it can only make decryption fail.
 */
interface WireMessage {
  sessionId: string;
  /** Megolm ciphertext, in base64 */
  message: string;
  /** Identifies the 1:1 messages in `keys` */
  keyShare: { id: string; timestamp: number };
  /** The group key for each member, encrypted 1:1 */
  keys?: Record<string, string>;
  /** The earlier message that has `keys`, once it is known to have been sent */
  keyMessageId?: string;
}

/** The key this device encrypts with in one group. Private. */
interface OutboundRecord {
  version: number;
  session: string;
  createdAt: number;
  /** Who has the key, and the identity it was encrypted for */
  members: Record<string, string>;
  keyShare: { id: string; timestamp: number };
  keys?: Record<string, string>;
  keyMessageId?: string;
}

/** One sender's key for one group, as a member received it. Private. */
interface InboundRecord {
  version: number;
  session: string;
}

export type FindMessage = (
  id: string
) => Promise<{ senderId: string; groupId?: string; ciphertext: string } | undefined>;

const outboundSecret = (groupId: string) => JSON.stringify(["megolm-out", groupId]);
const inboundSecret = (groupId: string, senderId: string, sessionId: string) =>
  JSON.stringify(["megolm-in", groupId, senderId, sessionId]);

/** Whether a ciphertext uses the current group format, as opposed to the 2.x one. */
export function isMegolmCiphertext(ciphertext: string): boolean {
  // Comes from the server, so it can be anything
  return typeof ciphertext === "string" && ciphertext.startsWith(WIRE_PREFIX);
}

function toWire(message: WireMessage): string {
  return WIRE_PREFIX + bytesToBase64(encoder.encode(JSON.stringify(message)));
}

function fromWire(ciphertext: string, messageId: string): WireMessage {
  try {
    if (!isMegolmCiphertext(ciphertext)) throw new Error("unknown format");
    const wire = JSON.parse(
      decoder.decode(base64ToBytes(ciphertext.slice(WIRE_PREFIX.length)))
    ) as WireMessage;
    if (
      typeof wire.sessionId !== "string" ||
      typeof wire.message !== "string" ||
      typeof wire.keyShare.id !== "string"
    ) {
      throw new Error("missing fields");
    }
    return wire;
  } catch {
    throw new EncryptionError("Malformed ciphertext", { messageId });
  }
}

/** Look up a user ID as data, so that an ID such as "constructor" finds nothing. */
function own(record: Record<string, string> | undefined, userId: string): string | undefined {
  return record && Object.hasOwn(record, userId) ? record[userId] : undefined;
}

/**
 * Encrypts and decrypts group messages with Megolm. Every sender has their own random
 * key per group, and gives it to each member inside a 1:1 Olm message. Those travel in
 * the group messages themselves, so the server needs no extra channel.
 */
export class GroupMessenger {
  private readonly direct: OlmMessenger;

  constructor(
    private readonly keyStore: KeyStore,
    directory: KeyDirectoryAdapter
  ) {
    this.direct = new OlmMessenger(keyStore, directory);
  }

  /** Encrypt for the given members, and return the message's `ciphertext` field. */
  async encrypt(
    envelope: GroupEnvelope,
    content: MessageContent,
    memberIds: string[]
  ): Promise<string> {
    const { senderId: userId, groupId } = envelope;
    await loadVodozemac();
    return this.inGroup(userId, groupId, async () => {
      const others = [...new Set(memberIds)].filter((id) => id !== userId);
      const saved = await loadRecord<OutboundRecord>(this.keyStore, userId, outboundSecret(groupId));
      const record =
        saved && (await this.isUsable(userId, saved, others))
          ? saved
          : await this.createKey(userId, groupId, others);

      const session = MegolmOutboundSession.fromSecretState(encoder.encode(record.session));
      try {
        const message = session.encrypt(encodePayload(createPayload(envelope, content)));
        const { keyShare, keys, keyMessageId } = record;
        // Saved before the message leaves: sending from an old state reuses a key
        await saveRecord(this.keyStore, userId, outboundSecret(groupId), {
          ...record,
          session: decoder.decode(session.exportSecretState()),
        } as OutboundRecord);
        return toWire({
          sessionId: session.id,
          message: bytesToBase64(message),
          keyShare,
          ...(keyMessageId === undefined ? { keys: keys ?? {} } : { keyMessageId }),
        });
      } finally {
        session.free();
      }
    });
  }

  /**
   * Record that a message was sent. Until then every message repeats the encrypted keys,
   * so that a failed send cannot leave the members without them.
   */
  async confirmSent(envelope: GroupEnvelope, ciphertext: string): Promise<void> {
    const { senderId: userId, groupId, id } = envelope;
    const wire = fromWire(ciphertext, id);
    if (!wire.keys) return;
    await this.inGroup(userId, groupId, async () => {
      const record = await loadRecord<OutboundRecord>(this.keyStore, userId, outboundSecret(groupId));
      if (!record?.keys || record.keyShare.id !== wire.keyShare.id) return;
      const { keys: _sent, ...rest } = record;
      await saveRecord(this.keyStore, userId, outboundSecret(groupId), {
        ...rest,
        keyMessageId: id,
      } as OutboundRecord);
    });
  }

  /**
   * Decrypt a group message for a member. Can be repeated. `isMember` is asked before the
   * first message with a new key: anyone can encrypt a key for this user, and a dishonest
   * server would deliver it.
   */
  async decrypt(
    userId: string,
    envelope: GroupEnvelope,
    ciphertext: string,
    findMessage: FindMessage | undefined,
    isMember: (userId: string) => Promise<boolean>
  ): Promise<MessageContent> {
    const { senderId, groupId, id } = envelope;
    await loadVodozemac();
    const wire = fromWire(ciphertext, id);
    return this.inGroup(userId, groupId, async () => {
      const name = inboundSecret(groupId, senderId, wire.sessionId);
      let record = await loadRecord<InboundRecord>(this.keyStore, userId, name);
      if (!record) {
        if (senderId !== userId && !(await isMember(senderId))) {
          throw new SessionError("The sender is not a member of this group", { groupId, messageId: id, senderId });
        }
        await this.receiveKey(userId, envelope, wire, name, findMessage);
        record = await loadRecord<InboundRecord>(this.keyStore, userId, name);
      }
      const session = MegolmInboundSession.fromSecretState(encoder.encode(record!.session));
      try {
        // Megolm itself allows replays; the envelope inside the payload rules them out
        const { plaintext } = session.decrypt(base64ToBytes(wire.message));
        return userContent(parsePayload(plaintext, envelope));
      } finally {
        session.free();
      }
    });
  }

  private async isUsable(
    userId: string,
    record: OutboundRecord,
    others: string[]
  ): Promise<boolean> {
    const age = Date.now() - record.createdAt;
    if (age < 0 || age >= MAX_AGE) return false;
    if (Object.keys(record.members).length !== others.length) return false;

    const session = MegolmOutboundSession.fromSecretState(encoder.encode(record.session));
    const messages = session.messageIndex;
    session.free();
    if (messages >= MAX_MESSAGES) return false;

    for (const id of others) {
      const known = await this.direct.knownIdentity(userId, id);
      if (!known || own(record.members, id) !== known.identityKey) return false;
    }
    return true;
  }

  /** Create a random key, and encrypt it for every other member. */
  private async createKey(
    userId: string,
    groupId: string,
    others: string[]
  ): Promise<OutboundRecord> {
    // Fails if anyone's identity changed: the user decides, as in a 1:1 chat
    await Promise.all(others.map((id) => this.direct.checkIdentity(userId, id)));

    const session = MegolmOutboundSession.create();
    try {
      const sessionId = session.id;
      const sessionKey = session.exportSessionKey();
      const keyShare = { id: generateUUID(), timestamp: Date.now() };
      const keys: [string, string][] = [];
      const members: [string, string][] = [];
      for (const receiverId of others) {
        const key = await this.direct.encryptSystem(
          { ...keyShare, senderId: userId, receiverId, type: "system" },
          { type: "system", kind: "group-key", groupId, sessionId, sessionKey }
        );
        keys.push([receiverId, key]);
        members.push([receiverId, (await this.direct.knownIdentity(userId, receiverId))!.identityKey]);
      }
      // The sender reads their own messages like any other member
      await this.saveInbound(userId, inboundSecret(groupId, userId, sessionId), sessionKey);
      return {
        version: RECORD_VERSION,
        session: decoder.decode(session.exportSecretState()),
        createdAt: Date.now(),
        members: Object.fromEntries(members),
        keyShare,
        keys: Object.fromEntries(keys),
      };
    } finally {
      session.free();
    }
  }

  private async receiveKey(
    userId: string,
    envelope: GroupEnvelope,
    wire: WireMessage,
    name: string,
    findMessage: FindMessage | undefined
  ): Promise<void> {
    const { senderId, groupId, id: messageId } = envelope;
    if (senderId === userId) {
      throw new SessionError(
        "This message was not sent from this installation, so it cannot be read here",
        { messageId }
      );
    }

    let key = own(wire.keys, userId);
    if (!key && wire.keyMessageId !== undefined && findMessage) {
      const source = await findMessage(wire.keyMessageId);
      if (source && source.senderId === senderId && source.groupId === groupId) {
        const other = fromWire(source.ciphertext, wire.keyMessageId);
        if (other.sessionId === wire.sessionId) key = own(other.keys, userId);
      }
    }
    if (!key) {
      throw new SessionError(
        "No key for this group message: it was sent before this user joined or after they left, " +
          "or an earlier message is missing",
        { messageId, groupId }
      );
    }

    const direct: DirectEnvelope = {
      id: wire.keyShare.id,
      timestamp: wire.keyShare.timestamp,
      senderId,
      receiverId: userId,
      type: "system",
    };
    await this.direct.receiveSystem(direct, key, ["group-key"], async (content) => {
      if (content.groupId !== groupId || content.sessionId !== wire.sessionId) {
        throw new EncryptionError("The group key belongs to another group or session", { messageId });
      }
      await this.saveInbound(userId, name, content.sessionKey, wire.sessionId);
    });
  }

  private async saveInbound(
    userId: string,
    name: string,
    sessionKey: string,
    expectedId?: string
  ): Promise<void> {
    const session = MegolmInboundSession.fromSessionKey(sessionKey);
    try {
      if (expectedId !== undefined && session.id !== expectedId) {
        throw new EncryptionError("The group key does not match its session");
      }
      await saveRecord(this.keyStore, userId, name, {
        version: RECORD_VERSION,
        session: decoder.decode(session.exportSecretState()),
      } as InboundRecord);
    } finally {
      session.free();
    }
  }

  /** One task at a time per user and group. Nested 1:1 work takes the user's own lock. */
  private inGroup<T>(userId: string, groupId: string, task: () => Promise<T>): Promise<T> {
    return exclusively(this.keyStore, JSON.stringify(["group", userId, groupId]), task);
  }
}
