/**
 * How 2.x encrypted messages, with Node's `crypto`. Only for tests: it writes old messages
 * that `src/crypto/legacy.ts` must be able to read, without sharing code with it.
 */
import { createCipheriv, createECDH, createHash, pbkdf2Sync, randomBytes } from 'node:crypto';

interface KeyPair {
  publicKey: string;
  privateKey: string;
}

const bytes = (base64: string) => Buffer.from(base64, 'base64');

export function generateKeyPair(): KeyPair {
  const ecdh = createECDH('prime256v1');
  ecdh.generateKeys();
  return { publicKey: ecdh.getPublicKey('base64'), privateKey: ecdh.getPrivateKey('base64') };
}

export function deriveSharedSecret(local: KeyPair, remotePublicKey: string): Buffer {
  const ecdh = createECDH('prime256v1');
  ecdh.setPrivateKey(bytes(local.privateKey));
  const [first, second] = [bytes(local.publicKey), bytes(remotePublicKey)].sort(Buffer.compare);
  const salt = createHash('sha256').update(first!).update(second!).digest().subarray(0, 16);
  return pbkdf2Sync(ecdh.computeSecret(bytes(remotePublicKey)), salt, 100000, 32, 'sha256');
}

export function deriveGroupKey(groupId: string): Buffer {
  return pbkdf2Sync(groupId, Buffer.from(groupId, 'utf8'), 100000, 32, 'sha256');
}

export function encryptMessage(plaintext: string, secret: Buffer): { ciphertext: string; iv: string } {
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', secret, iv);
  const encrypted = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final(), cipher.getAuthTag()]);
  return { ciphertext: encrypted.toString('base64'), iv: iv.toString('base64') };
}
