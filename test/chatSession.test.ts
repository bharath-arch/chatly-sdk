import { createECDH } from 'node:crypto';
import { ChatSession } from '../src/chat/ChatSession.js';
import * as e2e from '../src/crypto/e2e.js';
import { generateIdentityKeyPair } from '../src/crypto/keys.js';
import { InMemoryKeyStore } from '../src/keystore/memoryKeyStore.js';
import { MediaType } from '../src/models/mediaTypes.js';
import type { MediaAttachment } from '../src/models/mediaTypes.js';
import type { Message } from '../src/models/message.js';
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
  const session = new ChatSession('alice-bob', alice!, bob!, keyStore);

  // What versions before the salted KDF used as the AES key
  const ecdh = createECDH('prime256v1');
  ecdh.setPrivateKey(Buffer.from((await keyStore.load('alice'))!.privateKey, 'base64'));
  const rawSecret = ecdh.computeSecret(Buffer.from(bob!.publicKey, 'base64'));

  return { session, bob: bob!, rawSecret };
}

function flipFirstByte(base64: string): string {
  const bytes = Buffer.from(base64, 'base64');
  bytes[0]! ^= 1;
  return bytes.toString('base64');
}

describe('ChatSession decryption', () => {
  it('round-trips text and media', async () => {
    const { session, bob } = await setup();
    expect(await session.decrypt(await session.encrypt('hi 👋', 'alice'), bob)).toBe('hi 👋');

    const result = await session.decryptMedia(await session.encryptMedia('look', media, 'alice'), bob);
    expect(result.text).toBe('look');
    expect(result.media.data).toBe(media.data);
  });

  it('rejects text encrypted with the raw ECDH secret', async () => {
    const { session, bob, rawSecret } = await setup();
    const message: Message = {
      ...(await session.encrypt('placeholder', 'alice')),
      ...e2e.encryptMessage('legacy', rawSecret),
    };

    await expect(session.decrypt(message, bob)).rejects.toThrow(EncryptionError);
    await expect(session.decrypt(message, bob)).rejects.toThrow(/legacy key scheme/);
  });

  it('rejects media encrypted with the raw ECDH secret', async () => {
    const { session, bob, rawSecret } = await setup();
    const message = await session.encryptMedia('look', media, 'alice');
    const legacy = e2e.encryptMessage(media.data!, rawSecret);
    message.media = { ...message.media!, data: legacy.ciphertext, iv: legacy.iv };

    await expect(session.decryptMedia(message, bob)).rejects.toThrow(EncryptionError);
  });

  it('rejects altered ciphertext, IV and media', async () => {
    const { session, bob } = await setup();
    const text = await session.encrypt('hi', 'alice');
    for (const altered of [
      { ...text, ciphertext: flipFirstByte(text.ciphertext) },
      { ...text, iv: flipFirstByte(text.iv) },
      { ...text, ciphertext: '' },
    ]) {
      await expect(session.decrypt(altered, bob)).rejects.toThrow(EncryptionError);
    }

    const sent = await session.encryptMedia('look', media, 'alice');
    const altered = { ...sent, media: { ...sent.media!, data: flipFirstByte(sent.media!.data!) } };
    await expect(session.decryptMedia(altered, bob)).rejects.toThrow(EncryptionError);
  });

  it('no longer offers the legacy derivation', () => {
    expect(e2e).not.toHaveProperty('deriveLegacySharedSecret');
  });
});
