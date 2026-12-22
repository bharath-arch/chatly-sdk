import Olm from '@matrix-org/olm';
import {
  loadVodozemac, MegolmInboundSession, MegolmOutboundSession, OlmAccount, OlmSession, verifySignature,
} from '../src/crypto/vodozemac/index.js';
import { base64ToBytes, bytesToBase64 } from '../src/crypto/utils.js';

/**
 * Against libolm, the original implementation of Olm and Megolm, written by other people in
 * another language. If both sides understand each other, ours follows the protocol, and not
 * just itself.
 */

const unpadded = (bytes: Uint8Array) => bytesToBase64(bytes).replace(/=+$/, '');
const utf8 = (text: string) => new TextEncoder().encode(text);
const text = (bytes: Uint8Array) => new TextDecoder().decode(bytes);

beforeAll(async () => {
  await Olm.init();
  await loadVodozemac();
});

function libolmAccount() {
  const account = new Olm.Account();
  account.create();
  account.generate_one_time_keys(1);
  const { curve25519: identityKey, ed25519: signingKey } = JSON.parse(account.identity_keys());
  const [oneTimeKey] = Object.values(JSON.parse(account.one_time_keys()).curve25519) as string[];
  return { account, identityKey, signingKey, oneTimeKey: oneTimeKey! };
}

/** Both directions, several messages each, so that the keys are renewed on the way. */
function chat(ours: OlmSession, theirs: Olm.Session) {
  for (let round = 0; round < 5; round++) {
    for (let i = 0; i < 3; i++) {
      const sent = ours.encrypt(utf8(`to libolm ${round}.${i} 👋`));
      expect(theirs.decrypt(sent.type, unpadded(sent.ciphertext))).toBe(`to libolm ${round}.${i} 👋`);
    }
    for (let i = 0; i < 3; i++) {
      const { type, body } = theirs.encrypt(`from libolm ${round}.${i} 👋`);
      expect(text(ours.decrypt({ type, ciphertext: base64ToBytes(body) }))).toBe(`from libolm ${round}.${i} 👋`);
    }
  }
}

describe('1:1 sessions with libolm', () => {
  it('that we start', () => {
    const us = OlmAccount.create();
    const them = libolmAccount();
    const ours = us.createOutboundSession(them.identityKey, them.oneTimeKey);
    const first = ours.encrypt(utf8('hello'));
    const theirs = new Olm.Session();
    theirs.create_inbound_from(them.account, us.identityKey, unpadded(first.ciphertext));
    expect(theirs.decrypt(first.type, unpadded(first.ciphertext))).toBe('hello');
    chat(ours, theirs);
  });

  it('that they start', () => {
    const us = OlmAccount.create();
    const them = libolmAccount();
    const [oneTimeKey] = us.generateOneTimeKeys(1);
    const theirs = new Olm.Session();
    theirs.create_outbound(them.account, us.identityKey, oneTimeKey!);
    const { type, body } = theirs.encrypt('hello');
    const accepted = us.createInboundSession(them.identityKey, { type, ciphertext: base64ToBytes(body) });
    expect(text(accepted.plaintext)).toBe('hello');
    chat(accepted.session, theirs);
  });
});

describe('group sessions with libolm', () => {
  it('that we send to', () => {
    const ours = MegolmOutboundSession.create();
    const theirs = new Olm.InboundGroupSession();
    theirs.create(ours.exportSessionKey());
    expect(theirs.session_id()).toBe(ours.id);
    for (let i = 0; i < 300; i++) {
      const { plaintext, message_index } = theirs.decrypt(unpadded(ours.encrypt(utf8(`message ${i} 👋`))));
      expect([plaintext, message_index]).toEqual([`message ${i} 👋`, i]);
    }
  });

  it('that they send to', () => {
    const theirs = new Olm.OutboundGroupSession();
    theirs.create();
    const ours = MegolmInboundSession.fromSessionKey(theirs.session_key());
    expect(ours.id).toBe(theirs.session_id());
    for (let i = 0; i < 300; i++) {
      const { plaintext, messageIndex } = ours.decrypt(base64ToBytes(theirs.encrypt(`message ${i} 👋`)));
      expect([text(plaintext), messageIndex]).toEqual([`message ${i} 👋`, i]);
    }
  });
});

describe('signatures', () => {
  it('are accepted by libolm, and the other way round', () => {
    const us = OlmAccount.create();
    const them = libolmAccount();
    const utility = new Olm.Utility();
    const signature = us.sign(utf8('our keys'));
    expect(() => utility.ed25519_verify(us.signingKey, 'our keys', signature)).not.toThrow();
    expect(() => utility.ed25519_verify(us.signingKey, 'other keys', signature)).toThrow();
    const theirSignature = them.account.sign('their keys');
    expect(() => verifySignature(them.signingKey, utf8('their keys'), theirSignature)).not.toThrow();
    expect(() => verifySignature(them.signingKey, utf8('other keys'), theirSignature)).toThrow();
  });

  // RFC 8032, section 7.1, tests 1 and 3
  it.each([
    ['', 'd75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a',
      'e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b'],
    ['af82', 'fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025',
      '6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a'],
  ])('match the RFC 8032 vector for message "%s"', (message, key, signature) => {
    const from = (hex: string) => new Uint8Array(Buffer.from(hex, 'hex'));
    const check = (sig: string) => verifySignature(unpadded(from(key)), from(message), unpadded(from(sig)));
    expect(() => check(signature)).not.toThrow();
    expect(() => check(signature.replace(/^./, (c) => (c === '0' ? '1' : '0')))).toThrow();
  });
});
