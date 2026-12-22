import type { KeyStore } from "../keystore/adapters.js";
import type { MediaMetadata, MediaType } from "../models/mediaTypes.js";
import type { Message } from "../models/message.js";
import type { KeyDirectoryAdapter } from "../stores/adapters.js";
import { EncryptionError, IdentityChangedError, SessionError } from "../utils/errors.js";
import { logger } from "../utils/logger.js";
import { DeviceKeyManager, exclusively } from "./deviceKeyManager.js";
import type { MediaKey } from "./mediaCipher.js";
import { sha256 } from "./mediaCipher.js";
import { base64ToBuffer, bufferToBase64 } from "./utils.js";
import { loadVodozemac, OlmSession } from "./vodozemac/index.js";
import type { OlmMessage } from "./vodozemac/index.js";

const PROTOCOL_VERSION = 3;
const RECORD_VERSION = 1;
/** Both sides can start a session at the same time, so a few are kept per contact. */
const MAX_SESSIONS = 5;

// The format marker is part of the ciphertext field, because custom message stores may
// not keep new fields. "." is not a base64 character, so 2.x messages never match.
const WIRE_FORMAT = /^chatly3\.([01])\.([A-Za-z0-9+/]+={0,2})$/;

export type MessageContent =
  | { type: "text"; text: string }
  | {
      type: "media";
      text: string;
      media: { type: MediaType; metadata: MediaMetadata; key: MediaKey };
    };

/** The unencrypted fields of a 1:1 message. */
export type Envelope = Pick<Message, "id" | "timestamp" | "type"> & {
  senderId: string;
  receiverId: string;
};

/** What is actually encrypted: the content, plus a copy of the envelope to check. */
interface Payload {
  version: number;
  envelope: Envelope;
  content: MessageContent;
}

/** A contact's identity as first seen, and the sessions with them, latest first. */
interface PeerRecord {
  version: number;
  identityKey: string;
  signingKey: string;
  /** Private */
  sessions: string[];
}

/** A message kept on this device, because the ratchet can decrypt it only once. */
interface ArchivedMessage {
  version: number;
  ciphertextHash: string;
  payload: Payload;
}

const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true });

const peerSecret = (peerId: string) => JSON.stringify(["olm-peer", peerId]);
// The sender is included so that nobody can block another person's message by reusing its ID
const messageSecret = ({ senderId, id }: Envelope) => JSON.stringify(["message", senderId, id]);

/** Whether a ciphertext uses the current format, as opposed to the 2.x one. */
export function isOlmCiphertext(ciphertext: string): boolean {
  return ciphertext.startsWith("chatly3.");
}

function toWire(message: OlmMessage): string {
  return `chatly3.${message.type}.${bufferToBase64(Buffer.from(message.ciphertext))}`;
}

function fromWire(ciphertext: string, messageId: string): OlmMessage {
  const match = WIRE_FORMAT.exec(ciphertext);
  if (!match) throw new EncryptionError("Malformed ciphertext", { messageId });
  return { type: match[1] === "0" ? 0 : 1, ciphertext: new Uint8Array(base64ToBuffer(match[2]!)) };
}

/** Reject a message that was replayed or redirected under a different envelope. */
function checkPayload(payload: Payload, envelope: Envelope): MessageContent {
  if (payload.version !== PROTOCOL_VERSION) {
    throw new EncryptionError("Unsupported message version", { messageId: envelope.id });
  }
  const inner = payload.envelope;
  const matches =
    inner.id === envelope.id &&
    inner.senderId === envelope.senderId &&
    inner.receiverId === envelope.receiverId &&
    inner.type === envelope.type &&
    payload.content.type === envelope.type &&
    // Databases often return 64-bit integers as strings
    inner.timestamp === Number(envelope.timestamp);
  if (!matches) {
    throw new EncryptionError("The message does not match its envelope", { messageId: envelope.id });
  }
  return payload.content;
}

/**
 * Encrypts and decrypts 1:1 messages with Olm, and keeps the state on this device.
 *
 * Everything for one local user runs one at a time, because each step loads, advances
 * and saves a ratchet.
 */
export class OlmMessenger {
  private readonly deviceKeys: DeviceKeyManager;

  constructor(
    private readonly keyStore: KeyStore,
    private readonly directory: KeyDirectoryAdapter
  ) {
    this.deviceKeys = new DeviceKeyManager(keyStore, directory);
  }

  /** Encrypt content, and return the value for the message's `ciphertext` field. */
  async encrypt(envelope: Envelope, content: MessageContent): Promise<string> {
    const { senderId: userId, receiverId: peerId } = envelope;
    await loadVodozemac();
    return exclusively(this.keyStore, userId, async () => {
      const peer = await this.loadPeer(userId, peerId);
      const saved = peer?.sessions[0];
      const { session, identity } = saved
        ? { session: OlmSession.fromSecretState(encoder.encode(saved)), identity: peer }
        : await this.startSession(userId, peerId, peer);
      try {
        const payload: Payload = { version: PROTOCOL_VERSION, envelope, content };
        const ciphertext = toWire(session.encrypt(encoder.encode(JSON.stringify(payload))));
        // Saved before the message leaves: sending from an old state reuses a key
        await this.savePeer(userId, peerId, {
          version: RECORD_VERSION,
          identityKey: identity.identityKey,
          signingKey: identity.signingKey,
          sessions: [decoder.decode(session.exportSecretState()), ...(peer?.sessions.slice(1) ?? [])],
        });
        await this.archive(userId, envelope, ciphertext, payload);
        return ciphertext;
      } finally {
        session.free();
      }
    });
  }

  /** Decrypt a message sent or received by `userId`. Safe to repeat. */
  async decrypt(userId: string, envelope: Envelope, ciphertext: string): Promise<MessageContent> {
    await loadVodozemac();
    return exclusively(this.keyStore, userId, async () => {
      const archived = await this.loadJson<ArchivedMessage>(userId, messageSecret(envelope));
      if (archived) {
        if (archived.ciphertextHash !== (await sha256(encoder.encode(ciphertext)))) {
          throw new EncryptionError("The message was altered after it was first read", {
            messageId: envelope.id,
          });
        }
        return checkPayload(archived.payload, envelope);
      }
      if (envelope.senderId === userId) {
        throw new SessionError("This message was not sent from this installation, so it cannot be read here", {
          messageId: envelope.id,
        });
      }
      return this.decryptNew(userId, envelope, ciphertext);
    });
  }

  /** Throw if a contact's published identity is no longer the one seen before. */
  async checkIdentity(userId: string, peerId: string): Promise<void> {
    const peer = await this.loadPeer(userId, peerId);
    if (!peer) return;
    let current;
    try {
      current = await this.deviceKeys.identityOf(peerId);
    } catch (error) {
      if (error instanceof EncryptionError) throw error;
      // The server could hide a change anyway, so being offline does not block chatting
      logger.warn("Could not check a contact's identity", { userId: peerId });
      return;
    }
    if (current && !sameIdentity(current, peer)) throw new IdentityChangedError(peerId);
  }

  /** Accept a contact's new identity, and start over with new sessions. */
  async trustIdentity(userId: string, peerId: string): Promise<void> {
    await loadVodozemac();
    await exclusively(this.keyStore, userId, async () => {
      const current = await this.deviceKeys.identityOf(peerId);
      if (!current) {
        throw new SessionError("This user has not published encryption keys", { userId: peerId });
      }
      const peer = await this.loadPeer(userId, peerId);
      if (peer && sameIdentity(current, peer)) return;
      await this.savePeer(userId, peerId, { version: RECORD_VERSION, ...current, sessions: [] });
    });
  }

  private async startSession(userId: string, peerId: string, peer: PeerRecord | undefined) {
    const account = await this.deviceKeys.loadAccount(userId);
    try {
      const keys = await this.deviceKeys.claim(peerId);
      if (peer && !sameIdentity(keys, peer)) throw new IdentityChangedError(peerId);
      const session = account.current.createOutboundSession(keys.identityKey, keys.oneTimeKey);
      return { session, identity: { identityKey: keys.identityKey, signingKey: keys.signingKey } };
    } finally {
      account.current.free();
    }
  }

  private async decryptNew(
    userId: string,
    envelope: Envelope,
    ciphertext: string
  ): Promise<MessageContent> {
    const peerId = envelope.senderId;
    const message = fromWire(ciphertext, envelope.id);
    const peer = await this.loadPeer(userId, peerId);

    for (const [index, state] of (peer?.sessions ?? []).entries()) {
      const session = OlmSession.fromSecretState(encoder.encode(state));
      try {
        let plaintext;
        try {
          plaintext = session.decrypt(message);
        } catch {
          continue; // Not for this session. A failed attempt does not change it.
        }
        const payload = parsePayload(plaintext, envelope);
        const others = peer!.sessions.filter((_, other) => other !== index);
        await this.archive(userId, envelope, ciphertext, payload);
        await this.savePeer(userId, peerId, {
          ...peer!,
          sessions: [decoder.decode(session.exportSecretState()), ...others],
        });
        return payload.content;
      } finally {
        session.free();
      }
    }

    if (message.type === 0) {
      return this.acceptSession(userId, envelope, ciphertext, message, peer);
    }
    throw new EncryptionError("Could not decrypt message: it was altered, or belongs to an unknown session", {
      messageId: envelope.id,
    });
  }

  private async acceptSession(
    userId: string,
    envelope: Envelope,
    ciphertext: string,
    message: OlmMessage,
    peer: PeerRecord | undefined
  ): Promise<MessageContent> {
    const peerId = envelope.senderId;
    const identity = peer ?? (await this.deviceKeys.identityOf(peerId));
    if (!identity) {
      throw new SessionError("The sender has not published encryption keys", { userId: peerId });
    }

    const account = await this.deviceKeys.loadAccount(userId);
    try {
      let accepted;
      try {
        accepted = account.current.createInboundSession(identity.identityKey, message);
      } catch (error) {
        // The usual cause is a contact who reinstalled; say so instead of "altered"
        await this.checkIdentity(userId, peerId);
        throw error;
      }
      try {
        const payload = parsePayload(accepted.plaintext, envelope);
        // In this order, a crash in between never loses the message
        await this.archive(userId, envelope, ciphertext, payload);
        await this.savePeer(userId, peerId, {
          version: RECORD_VERSION,
          identityKey: identity.identityKey,
          signingKey: identity.signingKey,
          sessions: [
            decoder.decode(accepted.session.exportSecretState()),
            ...(peer?.sessions ?? []),
          ].slice(0, MAX_SESSIONS),
        });
        await account.save();
        return payload.content;
      } finally {
        accepted.session.free();
      }
    } finally {
      account.current.free();
    }
  }

  private async archive(
    userId: string,
    envelope: Envelope,
    ciphertext: string,
    payload: Payload
  ): Promise<void> {
    const record: ArchivedMessage = {
      version: RECORD_VERSION,
      ciphertextHash: await sha256(encoder.encode(ciphertext)),
      payload,
    };
    await this.saveJson(userId, messageSecret(envelope), record);
  }

  private loadPeer(userId: string, peerId: string): Promise<PeerRecord | undefined> {
    return this.loadJson<PeerRecord>(userId, peerSecret(peerId));
  }

  private savePeer(userId: string, peerId: string, record: PeerRecord): Promise<void> {
    return this.saveJson(userId, peerSecret(peerId), record);
  }

  private async saveJson(userId: string, name: string, record: object): Promise<void> {
    await this.keyStore.saveSecret(userId, name, encoder.encode(JSON.stringify(record)));
  }

  private async loadJson<T extends { version: number }>(
    userId: string,
    name: string
  ): Promise<T | undefined> {
    const bytes = await this.keyStore.loadSecret(userId, name);
    if (!bytes) return undefined;
    let record: T | undefined;
    try {
      record = JSON.parse(decoder.decode(bytes)) as T;
    } catch {
      // Reported below, without the parser's message, which can quote the input
    }
    if (record?.version !== RECORD_VERSION) {
      throw new EncryptionError("A stored encryption record cannot be read", { userId });
    }
    return record;
  }
}

function sameIdentity(
  a: { identityKey: string; signingKey: string },
  b: { identityKey: string; signingKey: string }
): boolean {
  return a.identityKey === b.identityKey && a.signingKey === b.signingKey;
}

function parsePayload(plaintext: Uint8Array, envelope: Envelope): Payload {
  let payload: Payload;
  try {
    payload = JSON.parse(decoder.decode(plaintext)) as Payload;
    checkPayload(payload, envelope);
  } catch (error) {
    if (error instanceof EncryptionError) throw error;
    throw new EncryptionError("The decrypted message is malformed", { messageId: envelope.id });
  }
  return payload;
}
