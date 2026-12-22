import { createECDH } from 'node:crypto';
import { ChatSession } from '../src/chat/ChatSession.js';
import * as e2e from '../src/crypto/e2e.js';
import { generateIdentityKeyPair } from '../src/crypto/keys.js';
import { InMemoryKeyStore } from '../src/keystore/memoryKeyStore.js';
import { MediaType } from '../src/models/mediaTypes.js';
import type { MediaAttachment } from '../src/models/mediaTypes.js';
import type { Message } from '../src/models/message.js';
import { InMemoryKeyDirectory } from '../src/stores/memory/keyDirectory.js';
import { EncryptionError } from '../src/utils/errors.js';

const media: MediaAttachment = {
  type: MediaType.IMAGE,
  data: Buffer.from('image bytes').toString('base64'),
  metadata: { filename: 'photo.png', mimeType: 'image/png', size: 11 },
};

async function setup() {
  const keyStore = new InMemoryKeyStore();
  const [alice, bob] = await Promise.all(
    ['alice', 'bob'].map(async (id) => {
      const keys = generateIdentityKeyPair();
      await keyStore.save({ userId: id, ...keys });
      return { id, username: id, identityKey: keys.publicKey, publicKey: keys.publicKey };
    })
  );
  const options = { keyStore, keyDirectory: new InMemoryKeyDirectory() };
  const session = new ChatSession('alice-bob', alice!, bob!, { ...options, readLegacyMessages: true });
  const strictSession = new ChatSession('alice-bob', alice!, bob!, options);

  const aliceIdentity = (await keyStore.load('alice'))!;
  const secret = e2e.deriveSharedSecret(aliceIdentity, bob!.publicKey);
  // What versions before the salted KDF used as the AES key
  const ecdh = createECDH('prime256v1');
  ecdh.setPrivateKey(Buffer.from(aliceIdentity.privateKey, 'base64'));
  const rawSecret = ecdh.computeSecret(Buffer.from(bob!.publicKey, 'base64'));

  return { session, strictSession, alice: alice!, bob: bob!, secret, rawSecret };
}

/** A message as 2.x wrote it. */
function legacyMessage(text: string, secret: Buffer, mediaSecret?: Buffer): Message {
  const message: Message = {
    id: 'm1',
    senderId: 'alice',
    receiverId: 'bob',
    timestamp: 1,
    type: mediaSecret ? 'media' : 'text',
    ...e2e.encryptMessage(text, secret),
  };
  if (mediaSecret) {
    const { ciphertext, iv } = e2e.encryptMessage(media.data!, mediaSecret);
    message.media = { ...media, data: ciphertext, iv };
  }
  return message;
}

function flipFirstByte(base64: string): string {
  const bytes = Buffer.from(base64, 'base64');
  bytes[0]! ^= 1;
  return bytes.toString('base64');
}

describe('reading 2.x messages', () => {
  it('reads text and media for both sides when allowed', async () => {
    const { session, alice, bob, secret } = await setup();
    for (const user of [alice, bob]) {
      expect(await session.decrypt(legacyMessage('hi 👋', secret), user)).toBe('hi 👋');
      const result = await session.decryptMedia(legacyMessage('look', secret, secret), user);
      expect(result).toMatchObject({ text: 'look', media: { data: media.data, metadata: media.metadata } });
    }
  });

  it('refuses them by default', async () => {
    const { strictSession, bob, secret } = await setup();
    await expect(strictSession.decrypt(legacyMessage('hi', secret), bob)).rejects.toThrow(/readLegacyMessages/);
    await expect(
      strictSession.decryptMedia(legacyMessage('look', secret, secret), bob)
    ).rejects.toThrow(EncryptionError);
  });

  it('rejects text and media encrypted with the raw ECDH secret', async () => {
    const { session, bob, secret, rawSecret } = await setup();
    await expect(session.decrypt(legacyMessage('old', rawSecret), bob)).rejects.toThrow(/legacy key scheme/);
    await expect(
      session.decryptMedia(legacyMessage('look', secret, rawSecret), bob)
    ).rejects.toThrow(EncryptionError);
  });

  it('rejects altered ciphertext, IV and media', async () => {
    const { session, bob, secret } = await setup();
    const text = legacyMessage('hi', secret);
    for (const altered of [
      { ...text, ciphertext: flipFirstByte(text.ciphertext) },
      { ...text, iv: flipFirstByte(text.iv) },
      { ...text, ciphertext: '' },
    ]) {
      await expect(session.decrypt(altered, bob)).rejects.toThrow(EncryptionError);
    }
    const sent = legacyMessage('look', secret, secret);
    const altered = { ...sent, media: { ...sent.media!, data: flipFirstByte(sent.media!.data!) } };
    await expect(session.decryptMedia(altered, bob)).rejects.toThrow(EncryptionError);
  });

  it('no longer offers the legacy derivation', () => {
    expect(e2e).not.toHaveProperty('deriveLegacySharedSecret');
  });
});
