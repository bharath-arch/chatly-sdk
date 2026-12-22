import {
  loadVodozemac,
  MegolmInboundSession,
  MegolmOutboundSession,
  OlmAccount,
  OlmSession,
  verifySignature,
} from '../src/crypto/vodozemac/index.js';
import type { OlmMessage } from '../src/crypto/vodozemac/index.js';
import { ConfigError, EncryptionError } from '../src/utils/errors.js';

const bytes = (text: string) => new TextEncoder().encode(text);
const text = (data: Uint8Array) => new TextDecoder().decode(data);

function flip(data: Uint8Array, index: number): Uint8Array {
  const copy = data.slice();
  copy.set([copy.at(index)! ^ 1], index < 0 ? copy.length + index : index);
  return copy;
}

it('refuses to run before it is loaded', () => {
  expect(() => OlmAccount.create()).toThrow(ConfigError);
});

describe('vodozemac', () => {
  beforeAll(() => loadVodozemac());

  /** Alice starts a session with Bob, who accepts it. */
  function connect() {
    const alice = OlmAccount.create();
    const bob = OlmAccount.create();
    const oneTimeKey = bob.generateOneTimeKeys(1)[0]!;
    const aliceSession = alice.createOutboundSession(bob.identityKey, oneTimeKey);
    const first = aliceSession.encrypt(bytes('first'));
    const { session: bobSession, plaintext } = bob.createInboundSession(alice.identityKey, first);
    return { alice, bob, oneTimeKey, aliceSession, bobSession, first, plaintext };
  }

  it('can be loaded more than once', async () => {
    const account = OlmAccount.create();
    await Promise.all([loadVodozemac(), loadVodozemac()]);
    expect(account.identityKey).toHaveLength(43);
  });

  describe('accounts', () => {
    it('gives every account its own random keys', () => {
      const [a, b] = [OlmAccount.create(), OlmAccount.create()];
      expect(new Set([a.identityKey, a.signingKey, b.identityKey, b.signingKey]).size).toBe(4);
    });

    it('signs, and rejects a wrong message, key or signature', () => {
      const [alice, mallory] = [OlmAccount.create(), OlmAccount.create()];
      const signature = alice.sign(bytes('prekey'));

      expect(() => verifySignature(alice.signingKey, bytes('prekey'), signature)).not.toThrow();
      expect(() => verifySignature(alice.signingKey, bytes('other'), signature)).toThrow(EncryptionError);
      expect(() => verifySignature(mallory.signingKey, bytes('prekey'), signature)).toThrow(EncryptionError);
      expect(() => verifySignature('not a key', bytes('prekey'), signature)).toThrow(EncryptionError);
      expect(() => verifySignature(alice.signingKey, bytes('prekey'), '')).toThrow(EncryptionError);
    });

    it('returns one-time keys until they are marked as published', () => {
      const account = OlmAccount.create();
      const keys = account.generateOneTimeKeys(3);
      expect(new Set(keys).size).toBe(3);
      expect(account.generateOneTimeKeys(0).sort()).toEqual([...keys].sort());
      account.markKeysAsPublished();
      expect(account.generateOneTimeKeys(0)).toEqual([]);
    });

    it.each([-1, 1.5, NaN, 1e6])('rejects a one-time key count of %p', (count) => {
      expect(() => OlmAccount.create().generateOneTimeKeys(count)).toThrow(EncryptionError);
    });
  });

  describe('1:1 sessions', () => {
    it.each([
      ['text', 'Hello, Bob!'],
      ['empty', ''],
      ['unicode', 'Hello 👋 こんにちは'],
      ['large', 'A'.repeat(1_000_000)],
    ])('round-trips %s in both directions', (_name, content) => {
      const { aliceSession, bobSession, plaintext } = connect();
      expect(text(plaintext)).toBe('first');
      expect(aliceSession.id).toBe(bobSession.id);
      expect(text(aliceSession.decrypt(bobSession.encrypt(bytes(content))))).toBe(content);
      expect(text(bobSession.decrypt(aliceSession.encrypt(bytes(content))))).toBe(content);
    });

    it('encrypts the same plaintext differently each time', () => {
      const { aliceSession } = connect();
      expect(aliceSession.encrypt(bytes('same')).ciphertext).not.toEqual(
        aliceSession.encrypt(bytes('same')).ciphertext
      );
    });

    it('decrypts out of order, but never the same message twice', () => {
      const { aliceSession, bobSession } = connect();
      const [one, two] = [aliceSession.encrypt(bytes('1')), aliceSession.encrypt(bytes('2'))];
      expect(text(bobSession.decrypt(two))).toBe('2');
      expect(text(bobSession.decrypt(one))).toBe('1');
      expect(() => bobSession.decrypt(one)).toThrow(EncryptionError);
    });

    it('rejects tampered messages and keeps working afterwards', () => {
      const { aliceSession, bobSession } = connect();
      aliceSession.decrypt(bobSession.encrypt(bytes('reply')));
      const message = aliceSession.encrypt(bytes('secret'));

      for (let i = 0; i < message.ciphertext.length; i++) {
        const altered = { ...message, ciphertext: flip(message.ciphertext, i) };
        expect(() => bobSession.decrypt(altered)).toThrow(EncryptionError);
      }
      expect(text(bobSession.decrypt(message))).toBe('secret');
    });

    it('rejects malformed messages', () => {
      const { alice, bob, bobSession, first } = connect();
      const malformed: OlmMessage[] = [
        { type: 0, ciphertext: new Uint8Array() },
        { type: 1, ciphertext: new Uint8Array([3]) },
        { type: 1, ciphertext: first.ciphertext.slice(0, 20) },
        { type: 7 as 1, ciphertext: first.ciphertext },
      ];
      for (const message of malformed) {
        expect(() => bobSession.decrypt(message)).toThrow(EncryptionError);
        expect(() => bob.createInboundSession(alice.identityKey, message)).toThrow(EncryptionError);
      }
    });

    it('uses each one-time key once', () => {
      const { alice, bob, first } = connect();
      expect(() => bob.createInboundSession(alice.identityKey, first)).toThrow(EncryptionError);
    });

    it('rejects a session claimed by the wrong sender', () => {
      const [alice, bob, mallory] = [OlmAccount.create(), OlmAccount.create(), OlmAccount.create()];
      const session = alice.createOutboundSession(bob.identityKey, bob.generateOneTimeKeys(1)[0]!);
      const message = session.encrypt(bytes('hi'));

      expect(() => bob.createInboundSession(mallory.identityKey, message)).toThrow(EncryptionError);
      // The failed attempt must not use up the one-time key
      expect(text(bob.createInboundSession(alice.identityKey, message).plaintext)).toBe('hi');
    });

    it('cannot be read by another account', () => {
      const { alice, first } = connect();
      expect(() => OlmAccount.create().createInboundSession(alice.identityKey, first)).toThrow(EncryptionError);
    });

    it('rejects invalid and all-zero keys', () => {
      const alice = OlmAccount.create();
      const good = OlmAccount.create().identityKey;
      const zero = 'A'.repeat(43);
      for (const [identityKey, oneTimeKey] of [['', good], [good, 'nope'], [zero, zero]] as const) {
        expect(() => alice.createOutboundSession(identityKey, oneTimeKey)).toThrow(EncryptionError);
      }
    });
  });

  describe('group sessions', () => {
    it('lets only holders of the session key read messages', () => {
      const alice = MegolmOutboundSession.create();
      const bob = MegolmInboundSession.fromSessionKey(alice.exportSessionKey());
      const stranger = MegolmInboundSession.fromSessionKey(MegolmOutboundSession.create().exportSessionKey());
      const message = alice.encrypt(bytes('Hello 👋 team'));

      const decrypted = bob.decrypt(message);
      expect(text(decrypted.plaintext)).toBe('Hello 👋 team');
      expect(decrypted.messageIndex).toBe(0);
      expect(bob.id).toBe(alice.id);
      expect(() => stranger.decrypt(message)).toThrow(EncryptionError);
    });

    it('hides earlier messages from someone who joins later', () => {
      const alice = MegolmOutboundSession.create();
      const before = alice.encrypt(bytes('before'));
      const bob = MegolmInboundSession.fromSessionKey(alice.exportSessionKey());

      expect(bob.firstKnownIndex).toBe(1);
      expect(() => bob.decrypt(before)).toThrow(EncryptionError);
      expect(text(bob.decrypt(alice.encrypt(bytes('after'))).plaintext)).toBe('after');
    });

    it('reports the message index so that callers can detect replays', () => {
      const alice = MegolmOutboundSession.create();
      const bob = MegolmInboundSession.fromSessionKey(alice.exportSessionKey());
      const [one, two] = [alice.encrypt(bytes('same')), alice.encrypt(bytes('same'))];

      expect(one).not.toEqual(two);
      expect([two, one, one].map((message) => bob.decrypt(message).messageIndex)).toEqual([1, 0, 0]);
      expect(alice.messageIndex).toBe(2);
    });

    it('rejects tampered and malformed messages', () => {
      const alice = MegolmOutboundSession.create();
      const bob = MegolmInboundSession.fromSessionKey(alice.exportSessionKey());
      const message = alice.encrypt(bytes('secret'));

      for (let i = 0; i < message.length; i++) {
        expect(() => bob.decrypt(flip(message, i))).toThrow(EncryptionError);
      }
      expect(() => bob.decrypt(new Uint8Array())).toThrow(EncryptionError);
      expect(text(bob.decrypt(message).plaintext)).toBe('secret');
    });

    it('rejects an altered session key without repeating it in the error', () => {
      const key = MegolmOutboundSession.create().exportSessionKey();
      const altered = key.slice(0, 40) + (key[40] === 'A' ? 'B' : 'A') + key.slice(41);
      expect(() => MegolmInboundSession.fromSessionKey(altered)).toThrow(
        expect.objectContaining({ details: { reason: 'invalid group session key' } })
      );
    });
  });

  describe('saved state', () => {
    it('restores accounts and 1:1 sessions exactly where they were', () => {
      const alice = OlmAccount.create();
      const bob = OlmAccount.create();
      const session = alice.createOutboundSession(bob.identityKey, bob.generateOneTimeKeys(1)[0]!);
      const restoredBob = OlmAccount.fromSecretState(bob.exportSecretState());
      expect([restoredBob.identityKey, restoredBob.signingKey]).toEqual([bob.identityKey, bob.signingKey]);

      const accepted = restoredBob.createInboundSession(alice.identityKey, session.encrypt(bytes('1')));
      const [restoredSession, restoredAccepted] = [session, accepted.session].map((s) =>
        OlmSession.fromSecretState(s.exportSecretState())
      );
      expect(text(restoredAccepted!.decrypt(restoredSession!.encrypt(bytes('2'))))).toBe('2');
      expect(text(restoredSession!.decrypt(restoredAccepted!.encrypt(bytes('3'))))).toBe('3');
    });

    it('restores group sessions exactly where they were', () => {
      const alice = MegolmOutboundSession.create();
      const bob = MegolmInboundSession.fromSessionKey(alice.exportSessionKey());
      alice.encrypt(bytes('0'));

      const restoredAlice = MegolmOutboundSession.fromSecretState(alice.exportSecretState());
      const restoredBob = MegolmInboundSession.fromSecretState(bob.exportSecretState());
      expect(restoredBob.decrypt(restoredAlice.encrypt(bytes('1')))).toEqual({
        plaintext: bytes('1'),
        messageIndex: 1,
      });
    });

    it('rejects damaged state, or state of another kind', () => {
      const account = OlmAccount.create().exportSecretState();
      for (const state of [new Uint8Array(), bytes('{}'), account.slice(0, -5)]) {
        expect(() => OlmAccount.fromSecretState(state)).toThrow(EncryptionError);
      }
      expect(() => OlmSession.fromSecretState(account)).toThrow(EncryptionError);
      expect(() => MegolmOutboundSession.fromSecretState(account)).toThrow(EncryptionError);
      expect(() => MegolmInboundSession.fromSecretState(account)).toThrow(EncryptionError);
    });
  });

  it('throws when an object is used after free()', () => {
    const { alice, bob, oneTimeKey, aliceSession } = connect();
    alice.free();
    aliceSession.free();
    expect(() => alice.createOutboundSession(bob.identityKey, oneTimeKey)).toThrow(EncryptionError);
    expect(() => aliceSession.encrypt(bytes('x'))).toThrow(EncryptionError);
    expect(bob.identityKey).toHaveLength(43); // Other objects are unaffected
  });
});
