import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { test } from 'node:test';

// Each copy of the SDK decides when it loads its encryption whether that is native
const { crypto: nativeCrypto } = createRequire(import.meta.url)('../build/node/native.cjs');
const { vodozemac: web } = await import('../build/node/sdk-web.mjs');
await web.loadVodozemac();
const KEY = Symbol.for('chatly-sdk.native-crypto');
let used = 0;
const counted = { ...nativeCrypto, verifySignature: (...args) => { used++; nativeCrypto.verifySignature(...args); } };
Object.defineProperty(globalThis, KEY, { value: counted, configurable: true });
const { vodozemac: native } = await import('../build/node/sdk-native.mjs');
await native.loadVodozemac();
delete globalThis[KEY];

const bytes = (text) => new TextEncoder().encode(text);
const text = (value) => new TextDecoder().decode(value);
const pairs = [['native', native, 'web', web], ['web', web, 'native', native], ['native', native, 'native', native]];

test('one copy uses native code, and the other WebAssembly', () => {
  const signer = web.OlmAccount.create();
  web.verifySignature(signer.signingKey, bytes('a'), signer.sign(bytes('a')));
  assert.equal(used, 0);
  native.verifySignature(signer.signingKey, bytes('a'), signer.sign(bytes('a')));
  assert.equal(used, 1);
});

for (const [aliceOn, a, bobOn, b] of pairs) {
  const start = () => {
    const [alice, bob] = [a.OlmAccount.create(), b.OlmAccount.create()];
    const [key] = bob.generateOneTimeKeys(1);
    bob.markKeysAsPublished();
    const session = alice.createOutboundSession(bob.identityKey, key);
    const first = session.encrypt(bytes('hello 👋'));
    return { alice, bob, session, first, received: bob.createInboundSession(alice.identityKey, first) };
  };

  test(`1:1: ${aliceOn} and ${bobOn} read each other's messages`, () => {
    const { session, received, first } = start();
    assert.equal(text(received.plaintext), 'hello 👋');
    assert.equal(received.session.id, session.id);
    for (let i = 0; i < 20; i++) {
      assert.equal(text(session.decrypt(received.session.encrypt(bytes(`to alice ${i}`)))), `to alice ${i}`);
      assert.equal(text(received.session.decrypt(session.encrypt(bytes(`to bob ${i}`)))), `to bob ${i}`);
    }
    assert.throws(() => received.session.decrypt(first), { name: 'EncryptionError' });
  });

  test(`signatures: ${bobOn} checks what ${aliceOn} signed`, () => {
    const alice = a.OlmAccount.create();
    const signature = alice.sign(bytes('mine'));
    b.verifySignature(alice.signingKey, bytes('mine'), signature);
    assert.throws(() => b.verifySignature(alice.signingKey, bytes('yours'), signature), { name: 'EncryptionError' });
  });

  test(`groups: ${bobOn} reads what ${aliceOn} sends`, () => {
    const sender = a.MegolmOutboundSession.create();
    const old = sender.encrypt(bytes('before you came'));
    const receiver = b.MegolmInboundSession.fromSessionKey(sender.exportSessionKey());
    assert.deepEqual([receiver.id, receiver.firstKnownIndex], [sender.id, 1]);
    const read = receiver.decrypt(sender.encrypt(new Uint8Array(100_000).fill(7)));
    assert.deepEqual([read.plaintext.length, read.plaintext[99_999], read.messageIndex], [100_000, 7, 1]);
    assert.throws(() => receiver.decrypt(old), { name: 'EncryptionError' });
  });

  test(`saved state: ${bobOn} continues where ${aliceOn} stopped`, () => {
    const { alice, session, received } = start();
    const account = b.OlmAccount.fromSecretState(alice.exportSecretState());
    assert.deepEqual([account.identityKey, account.signingKey], [alice.identityKey, alice.signingKey]);
    const moved = b.OlmSession.fromSecretState(session.exportSecretState());
    assert.equal(text(received.session.decrypt(moved.encrypt(bytes('still me')))), 'still me');

    const group = a.MegolmOutboundSession.create();
    const inbound = a.MegolmInboundSession.fromSessionKey(group.exportSessionKey());
    const movedGroup = b.MegolmOutboundSession.fromSecretState(group.exportSecretState());
    const movedInbound = b.MegolmInboundSession.fromSecretState(inbound.exportSecretState());
    const message = movedGroup.encrypt(bytes('to all'));
    assert.equal(text(movedInbound.decrypt(message).plaintext), 'to all');
    assert.equal(text(inbound.decrypt(message).plaintext), 'to all');
  });
}

test('refuses broken input without describing it', () => {
  const marker = bytes('{"secret-marker":1}');
  const failures = [
    () => native.OlmAccount.fromSecretState(marker),
    () => native.OlmSession.fromSecretState(marker),
    () => native.MegolmOutboundSession.fromSecretState(marker),
    () => native.MegolmInboundSession.fromSecretState(marker),
    () => native.MegolmInboundSession.fromSessionKey('secret-marker'),
    () => native.OlmAccount.create().createOutboundSession('no', 'keys'),
    () => native.OlmAccount.create().createInboundSession(native.OlmAccount.create().identityKey, { type: 1, ciphertext: marker }),
  ];
  for (const fail of failures) {
    assert.throws(fail, (error) => error.name === 'EncryptionError' && !JSON.stringify([error.message, error.details]).includes('marker'));
  }
});

test('an object that was wiped cannot be used', () => {
  const account = native.OlmAccount.create();
  account.free();
  account.free();
  assert.throws(() => account.sign(bytes('a')), { name: 'EncryptionError' });
});
