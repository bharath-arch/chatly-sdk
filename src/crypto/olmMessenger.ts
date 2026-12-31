import { isCallId } from "../calls/signals.js";
import type { KeyStore } from "../keystore/adapters.js";
import type { KeyDirectoryAdapter } from "../stores/adapters.js";
import { EncryptionError, IdentityChangedError, SessionError, ValidationError } from "../utils/errors.js";
import { logger } from "../utils/logger.js";
import { DeviceKeyManager, exclusively } from "./deviceKeyManager.js";
import type { PublicIdentity } from "./deviceKeyManager.js";
import { sha256 } from "./mediaCipher.js";
import {
  checkPayload,
  createPayload,
  decoder,
  encodePayload,
  encoder,
  loadRecord,
  parsePayload,
  RECORD_VERSION,
  saveRecord,
  systemContent,
  userContent,
} from "./messagePayload.js";
import type { CallContent, DirectEnvelope, MessageContent, Payload, SystemContent } from "./messagePayload.js";
import { safetyNumber, sameSafetyNumber } from "./safetyNumber.js";
import { base64ToBytes, bytesToBase64 } from "./utils.js";
import { loadVodozemac, OlmSession } from "./vodozemac/index.js";
import type { OlmMessage } from "./vodozemac/index.js";

/** Both sides can start a session at the same time, so a few are kept per contact. */
const MAX_SESSIONS = 5;

// The format marker is part of the ciphertext field, because custom message stores may
// not keep new fields. "." is not a base64 character, so 2.x messages never match.
const WIRE_FORMAT = /^chatly3\.([01])\.([A-Za-z0-9+/]+={0,2})$/;

/** A contact's identity as first seen, and the sessions with them, latest first. */
interface PeerRecord {
  version: number;
  identityKey: string;
  signingKey: string;
  /** The user compared safety numbers with this contact */
  verified?: boolean;
  /** Private */
  sessions: string[];
}

/** A message kept on this device, because the ratchet can decrypt it only once. */
interface ArchivedMessage {
  version: number;
  ciphertextHash: string;
  payload: Payload;
}

/**
 * Olm sessions that carry only the signals of one call each, the newest first. In the
 * session of the chat, signals would overtake messages that wait to be sent, and their
 * keys would be dropped after a few replies.
 */
interface CallsRecord {
  version: number;
  /** `session` is private, and missing once the call is over */
  calls: Array<{ callId: string; session?: string }>;
}

/** Old calls make room for new ones, so that a contact cannot fill the key store. */
const MAX_CALLS = 8;

const callsSecret = (peerId: string) => JSON.stringify(["olm-calls", peerId]);
const peerSecret = (peerId: string) => JSON.stringify(["olm-peer", peerId]);
// The sender is included so that nobody can block another person's message by reusing its ID
const messageSecret = ({ senderId, id }: DirectEnvelope) => JSON.stringify(["message", senderId, id]);

/** Whether a ciphertext uses the current format, as opposed to the 2.x one. */
export function isOlmCiphertext(ciphertext: string): boolean {
  // Comes from the server, so it can be anything
  return typeof ciphertext === "string" && ciphertext.startsWith("chatly3.");
}

function toWire(message: OlmMessage): string {
  return `chatly3.${message.type}.${bytesToBase64(message.ciphertext)}`;
}

function fromWire(ciphertext: string, messageId: string): OlmMessage {
  const match = WIRE_FORMAT.exec(ciphertext);
  if (!match) throw new EncryptionError("Malformed ciphertext", { messageId });
  return { type: match[1] === "0" ? 0 : 1, ciphertext: base64ToBytes(match[2]!) };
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
  async encrypt(envelope: DirectEnvelope, content: MessageContent): Promise<string> {
    return this.seal(envelope, content, (ciphertext, payload) =>
      this.archive(envelope.senderId, envelope, ciphertext, payload)
    );
  }

  /** Encrypt something for the other device rather than its user. No copy is kept. */
  async encryptSystem(
    envelope: DirectEnvelope,
    content: Exclude<SystemContent, CallContent>
  ): Promise<string> {
    return this.seal(envelope, content, async () => {});
  }

  /** Encrypt a call signal. The first one of a call starts a session for it. */
  async encryptSignal(envelope: DirectEnvelope, content: CallContent): Promise<string> {
    const { senderId: userId, receiverId: peerId } = envelope;
    const { callId } = content;
    await loadVodozemac();
    return exclusively(this.keyStore, userId, async () => {
      const saved = (await this.loadCalls(userId, peerId)).find((call) => call.callId === callId);
      let session: OlmSession;
      if (saved && saved.session === undefined) throw new SessionError("This call is over", { callId });
      if (saved?.session !== undefined) {
        session = OlmSession.fromSecretState(encoder.encode(saved.session));
      } else {
        const peer = await this.loadPeer(userId, peerId);
        const started = await this.startSession(userId, peerId, peer);
        session = started.session;
        // Remembers who this is, as the first message would
        if (!peer) {
          await this.savePeer(userId, peerId, { version: RECORD_VERSION, ...started.identity, sessions: [] });
        }
      }
      try {
        const ciphertext = toWire(session.encrypt(encodePayload(createPayload(envelope, content))));
        await this.saveCall(userId, peerId, callId, session);
        return ciphertext;
      } finally {
        session.free();
      }
    });
  }

  /**
   * Forget the keys of a call that is over. Its ID is kept for a while, so that the server
   * cannot start it again by sending an old invite once more.
   */
  async endCall(userId: string, peerId: string, callId: string): Promise<void> {
    await exclusively(this.keyStore, userId, async () => {
      const calls = await this.loadCalls(userId, peerId);
      if (!calls.some((call) => call.callId === callId)) return;
      const ended = calls.map((call) => (call.callId === callId ? { callId } : call));
      await this.saveCalls(userId, peerId, ended);
    });
  }

  /**
   * Decrypt a system message of one of the expected kinds. This works once, so `keep` must save
   * what it needs; it runs before the session moves on.
   */
  async receiveSystem<Kind extends SystemContent["kind"]>(
    envelope: DirectEnvelope,
    ciphertext: string,
    kinds: readonly Kind[],
    keep: (content: Extract<SystemContent, { kind: Kind }>) => Promise<void>
  ): Promise<void> {
    await loadVodozemac();
    const userId = envelope.receiverId;
    await exclusively(this.keyStore, userId, () =>
      this.decryptNew(userId, envelope, ciphertext, async (payload) => keep(systemContent(payload, kinds)))
    );
  }

  /** The identity a contact is known by, or `undefined` before first contact. */
  async knownIdentity(userId: string, peerId: string): Promise<PublicIdentity | undefined> {
    return this.loadPeer(userId, peerId);
  }

  /** The identity that is known of someone, or else the one that they published. */
  async identityOf(userId: string, peerId: string): Promise<PublicIdentity | undefined> {
    return (await this.loadPeer(userId, peerId)) ?? (await this.publishedIdentity(peerId));
  }

  private async seal(
    envelope: DirectEnvelope,
    content: Payload["content"],
    keep: (ciphertext: string, payload: Payload) => Promise<void>
  ): Promise<string> {
    const { senderId: userId, receiverId: peerId } = envelope;
    await loadVodozemac();
    return exclusively(this.keyStore, userId, async () => {
      const peer = await this.loadPeer(userId, peerId);
      const saved = peer?.sessions[0];
      const { session, identity } = saved
        ? { session: OlmSession.fromSecretState(encoder.encode(saved)), identity: peer }
        : await this.startSession(userId, peerId, peer);
      try {
        const payload = createPayload(envelope, content);
        const ciphertext = toWire(session.encrypt(encodePayload(payload)));
        // Saved before the message leaves: sending from an old state reuses a key
        await this.savePeer(userId, peerId, {
          version: RECORD_VERSION,
          identityKey: identity.identityKey,
          signingKey: identity.signingKey,
          ...(peer?.verified && { verified: true }),
          sessions: [decoder.decode(session.exportSecretState()), ...(peer?.sessions.slice(1) ?? [])],
        });
        await keep(ciphertext, payload);
        return ciphertext;
      } finally {
        session.free();
      }
    });
  }

  /** Decrypt a message sent or received by `userId`. Safe to repeat. */
  async decrypt(userId: string, envelope: DirectEnvelope, ciphertext: string): Promise<MessageContent> {
    await loadVodozemac();
    return exclusively(this.keyStore, userId, async () => {
      const archived = await loadRecord<ArchivedMessage>(
        this.keyStore,
        userId,
        messageSecret(envelope)
      );
      if (archived) {
        if (archived.ciphertextHash !== (await sha256(encoder.encode(ciphertext)))) {
          throw new EncryptionError("The message was altered after it was first read", {
            messageId: envelope.id,
          });
        }
        checkPayload(archived.payload, envelope);
        return userContent(archived.payload);
      }
      if (envelope.senderId === userId) {
        throw new SessionError("This message was not sent from this installation, so it cannot be read here", {
          messageId: envelope.id,
        });
      }
      const payload = await this.decryptNew(userId, envelope, ciphertext, async (payload) => {
        userContent(payload); // Refuses a system or malformed message before it is used up
        await this.archive(userId, envelope, ciphertext, payload);
      });
      return userContent(payload);
    });
  }

  /** Throw if a contact's published identity is no longer the one seen before. */
  async checkIdentity(userId: string, peerId: string): Promise<void> {
    const peer = await this.loadPeer(userId, peerId);
    if (!peer) return;
    const current = await this.publishedIdentity(peerId);
    if (current && !sameIdentity(current, peer)) {
      throw new IdentityChangedError(peerId, peer.verified);
    }
  }

  /**
   * The number to compare with a contact. If they have a new identity that the user has
   * not accepted yet, it is for the new one, so that they can check before accepting.
   */
  async safetyNumber(userId: string, peerId: string): Promise<string> {
    const identity = (await this.publishedIdentity(peerId)) ?? (await this.loadPeer(userId, peerId));
    if (!identity) {
      throw new SessionError("No encryption keys are known for this user", { userId: peerId });
    }
    return this.safetyNumberFor(userId, peerId, identity);
  }

  /**
   * Mark a contact as verified, if the number from their device matches. A match with a
   * new identity also accepts it.
   */
  async verify(userId: string, peerId: string, number: string): Promise<void> {
    const published = await this.publishedIdentity(peerId);
    await exclusively(this.keyStore, userId, async () => {
      const peer = await this.loadPeer(userId, peerId);
      const matches = async (identity: PublicIdentity) =>
        sameSafetyNumber(number, await this.safetyNumberFor(userId, peerId, identity));

      if (peer && (await matches(peer))) {
        await this.savePeer(userId, peerId, { ...peer, verified: true });
      } else if (published && (await matches(published))) {
        const { identityKey, signingKey } = published;
        // Any sessions were with the old identity
        await this.savePeer(userId, peerId, {
          version: RECORD_VERSION,
          identityKey,
          signingKey,
          verified: true,
          sessions: [],
        });
      } else {
        throw new ValidationError("The safety numbers do not match", { userId: peerId });
      }
    });
  }

  async isVerified(userId: string, peerId: string): Promise<boolean> {
    return (await this.loadPeer(userId, peerId))?.verified === true;
  }

  async clearVerification(userId: string, peerId: string): Promise<void> {
    await exclusively(this.keyStore, userId, async () => {
      const peer = await this.loadPeer(userId, peerId);
      if (peer) await this.savePeer(userId, peerId, { ...peer, verified: false });
    });
  }

  private async safetyNumberFor(userId: string, peerId: string, identity: PublicIdentity) {
    return safetyNumber(
      { userId, identity: await this.deviceKeys.ownIdentity(userId) },
      { userId: peerId, identity }
    );
  }

  /** `undefined` if there is none, or the directory cannot be reached. */
  private async publishedIdentity(peerId: string): Promise<PublicIdentity | undefined> {
    try {
      return await this.deviceKeys.identityOf(peerId);
    } catch (error) {
      if (error instanceof EncryptionError) throw error;
      // The server could hide a change anyway, so being offline does not block chatting
      logger.warn("Could not check a contact's identity", { userId: peerId });
      return undefined;
    }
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
      await this.saveCalls(userId, peerId, []); // They belong to the old identity
      await this.savePeer(userId, peerId, { version: RECORD_VERSION, ...current, sessions: [] });
    });
  }

  private async startSession(userId: string, peerId: string, peer: PeerRecord | undefined) {
    const account = await this.deviceKeys.loadAccount(userId);
    try {
      const keys = await this.deviceKeys.claim(peerId);
      if (peer && !sameIdentity(keys, peer)) throw new IdentityChangedError(peerId, peer.verified);
      const session = account.current.createOutboundSession(keys.identityKey, keys.oneTimeKey);
      return { session, identity: { identityKey: keys.identityKey, signingKey: keys.signingKey } };
    } finally {
      account.current.free();
    }
  }

  private async decryptNew(
    userId: string,
    envelope: DirectEnvelope,
    ciphertext: string,
    keep: (payload: Payload) => Promise<void>
  ): Promise<Payload> {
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
        if (callIdOf(payload) !== undefined) throw wrongSession(envelope.id);
        const others = peer!.sessions.filter((_, other) => other !== index);
        await keep(payload);
        await this.savePeer(userId, peerId, {
          ...peer!,
          sessions: [decoder.decode(session.exportSecretState()), ...others],
        });
        return payload;
      } finally {
        session.free();
      }
    }

    for (const { callId, session: state } of await this.loadCalls(userId, peerId)) {
      if (state === undefined) continue;
      const session = OlmSession.fromSecretState(encoder.encode(state));
      try {
        let plaintext;
        try {
          plaintext = session.decrypt(message);
        } catch {
          continue;
        }
        const payload = parsePayload(plaintext, envelope);
        if (callIdOf(payload) !== callId) throw wrongSession(envelope.id);
        await keep(payload);
        await this.saveCall(userId, peerId, callId, session);
        return payload;
      } finally {
        session.free();
      }
    }

    if (message.type === 0) {
      return this.acceptSession(userId, envelope, message, peer, keep);
    }
    throw new EncryptionError("Could not decrypt message: it was altered, or belongs to an unknown session", {
      messageId: envelope.id,
    });
  }

  private async acceptSession(
    userId: string,
    envelope: DirectEnvelope,
    message: OlmMessage,
    peer: PeerRecord | undefined,
    keep: (payload: Payload) => Promise<void>
  ): Promise<Payload> {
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
        const callId = callIdOf(payload);
        // Only the server sending an old invite again would start a known call once more
        if (callId !== undefined && (await this.loadCalls(userId, peerId)).some((call) => call.callId === callId)) {
          throw wrongSession(envelope.id);
        }
        // In this order, a crash in between never loses the message
        await keep(payload);
        await this.savePeer(userId, peerId, {
          version: RECORD_VERSION,
          identityKey: identity.identityKey,
          signingKey: identity.signingKey,
          ...(peer?.verified && { verified: true }),
          sessions: [
            ...(callId === undefined ? [decoder.decode(accepted.session.exportSecretState())] : []),
            ...(peer?.sessions ?? []),
          ].slice(0, MAX_SESSIONS),
        });
        if (callId !== undefined) await this.saveCall(userId, peerId, callId, accepted.session);
        await account.save();
        return payload;
      } finally {
        accepted.session.free();
      }
    } finally {
      account.current.free();
    }
  }

  private async archive(
    userId: string,
    envelope: DirectEnvelope,
    ciphertext: string,
    payload: Payload
  ): Promise<void> {
    const record: ArchivedMessage = {
      version: RECORD_VERSION,
      ciphertextHash: await sha256(encoder.encode(ciphertext)),
      payload,
    };
    await saveRecord(this.keyStore, userId, messageSecret(envelope), record);
  }

  private async loadCalls(userId: string, peerId: string): Promise<CallsRecord["calls"]> {
    return (await loadRecord<CallsRecord>(this.keyStore, userId, callsSecret(peerId)))?.calls ?? [];
  }

  private async saveCalls(userId: string, peerId: string, calls: CallsRecord["calls"]): Promise<void> {
    if (calls.length === 0) return this.keyStore.deleteSecret(userId, callsSecret(peerId));
    const record: CallsRecord = { version: RECORD_VERSION, calls };
    await saveRecord(this.keyStore, userId, callsSecret(peerId), record);
  }

  /** Save the state of a call's session, and make it the newest. */
  private async saveCall(userId: string, peerId: string, callId: string, session: OlmSession): Promise<void> {
    const others = (await this.loadCalls(userId, peerId)).filter((call) => call.callId !== callId);
    const state = decoder.decode(session.exportSecretState());
    await this.saveCalls(userId, peerId, [{ callId, session: state }, ...others].slice(0, MAX_CALLS));
  }

  private loadPeer(userId: string, peerId: string): Promise<PeerRecord | undefined> {
    return loadRecord<PeerRecord>(this.keyStore, userId, peerSecret(peerId));
  }

  private savePeer(userId: string, peerId: string, record: PeerRecord): Promise<void> {
    return saveRecord(this.keyStore, userId, peerSecret(peerId), record);
  }
}

/** The call that a message is a signal of, or `undefined` if it is something else. */
function callIdOf({ content, envelope }: Payload): string | undefined {
  if (content.type !== "system" || content.kind !== "call") return undefined;
  if (!isCallId(content.callId)) {
    throw new EncryptionError("The content of the message is malformed", { messageId: envelope.id });
  }
  return content.callId;
}

function wrongSession(messageId: string): EncryptionError {
  return new EncryptionError("The message belongs to another session", { messageId });
}

function sameIdentity(a: PublicIdentity, b: PublicIdentity): boolean {
  return a.identityKey === b.identityKey && a.signingKey === b.signingKey;
}
