import { base64ToBytes, bytesToBase64 } from "./utils.js";

export interface KeyPair {
  /** 65 bytes: an uncompressed P-256 point, in base64 */
  publicKey: string;
  privateKey: string;
}

const P256 = { name: "ECDH", namedCurve: "P-256" } as const;
const KEY_SIZE = 32;

const toBase64Url = (bytes: Uint8Array) =>
  bytesToBase64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const fromBase64Url = (text: string) => base64ToBytes(text.replace(/-/g, "+").replace(/_/g, "/"));

/**
 * Generate a long-term identity key pair for a user
 */
export async function generateIdentityKeyPair(): Promise<KeyPair> {
  const { publicKey, privateKey } = await crypto.subtle.generateKey(P256, true, ["deriveBits"]);
  const { d } = await crypto.subtle.exportKey("jwk", privateKey);
  return {
    publicKey: bytesToBase64(await crypto.subtle.exportKey("raw", publicKey)),
    privateKey: bytesToBase64(fromBase64Url(d!)),
  };
}

function importPublicKey(publicKey: string): Promise<CryptoKey> {
  return crypto.subtle.importKey("raw", base64ToBytes(publicKey), P256, false, []);
}

function importPrivateKey({ publicKey, privateKey }: KeyPair): Promise<CryptoKey> {
  const point = base64ToBytes(publicKey);
  const secret = base64ToBytes(privateKey);
  // 2.x left out zero bytes at the start
  const padded = new Uint8Array(KEY_SIZE);
  padded.set(secret, KEY_SIZE - secret.length);
  const jwk = {
    kty: "EC",
    crv: "P-256",
    x: toBase64Url(point.subarray(1, 1 + KEY_SIZE)),
    y: toBase64Url(point.subarray(1 + KEY_SIZE)),
    d: toBase64Url(padded),
  };
  return crypto.subtle.importKey("jwk", jwk, P256, false, ["deriveBits"]);
}

/** The raw ECDH result. Never use it as a key directly. */
export async function agree(local: KeyPair, remotePublicKey: string): Promise<Uint8Array<ArrayBuffer>> {
  const [privateKey, publicKey] = await Promise.all([importPrivateKey(local), importPublicKey(remotePublicKey)]);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: "ECDH", public: publicKey }, privateKey, 256));
}

/**
 * Check that a private key belongs to a public key
 */
export async function isMatchingKeyPair(keyPair: KeyPair): Promise<boolean> {
  try {
    // Not every platform checks this on import, so compare what both halves agree on
    const other = await generateIdentityKeyPair();
    const [ours, theirs] = await Promise.all([
      agree(keyPair, other.publicKey),
      agree(other, keyPair.publicKey),
    ]);
    return ours.every((byte, index) => byte === theirs[index]);
  } catch {
    return false;
  }
}
